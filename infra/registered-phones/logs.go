package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"regexp"
	"slices"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/danielealbano/android-remote-control-mcp-tunneld/infra/internal/bucket"
	"github.com/danielealbano/android-remote-control-mcp-tunneld/infra/internal/dbip"
	"github.com/danielealbano/android-remote-control-mcp-tunneld/internal/report"
	"github.com/danielealbano/android-remote-control-mcp-tunneld/internal/store"
)

const (
	logsPrefix      = "tunnel-logs/"
	defaultLogBatch = 256
	defaultLogTime  = 50 * time.Second
	maxLineBytes    = 1 << 20
)

const logCrashedMsg = "reading a connection log crashed, so this run stops and neither the state nor the dashboard file is updated"

var logKey = regexp.MustCompile(`^` + regexp.QuoteMeta(logsPrefix) + `\d{4}/\d{2}/\d{2}/\d{8}T\d{6}\.\d{9}Z-[0-9a-f]+\.jsonl$`)

type sighting struct {
	name string
	addr netip.Addr
}

type logTally struct {
	listed, read, left, sightings, noCountry int
}

func (j *job) readLogs(ctx context.Context, s *state, start time.Time) (logTally, error) {
	objs, err := j.Store.ListObjects(ctx, logsPrefix)
	if err != nil {
		return logTally{}, fmt.Errorf("list the connection logs: %w", err)
	}
	t := logTally{listed: len(objs)}
	var toRead []bucket.Object
	for _, o := range objs {
		if !s.LogsReadFrom.IsZero() && !o.LastModified.IsZero() && o.LastModified.Before(s.LogsReadFrom) {
			continue
		}
		if !logKey.MatchString(o.Key) {
			j.Logger.Warn("found an object under the connection logs' folder that is not a connection log, so it is not read", "key", o.Key)
			continue
		}
		toRead = append(toRead, o)
	}
	slices.SortFunc(toRead, func(a, b bucket.Object) int {
		if c := a.LastModified.Compare(b.LastModified); c != 0 {
			return c
		}
		return cmp.Compare(a.Key, b.Key)
	})
	seen := map[sighting]time.Time{}
	next := start.Add(-clockSkew)
	for i := 0; i < len(toRead); i += j.logBatch {
		if i > 0 && j.now().Sub(start) >= j.logTime {
			t.left = len(toRead) - i
			if !toRead[i].LastModified.IsZero() {
				next = toRead[i].LastModified
			} else {
				next = s.LogsReadFrom
			}
			break
		}
		batch := toRead[i:min(i+j.logBatch, len(toRead))]
		if err := j.readLogBatch(ctx, batch, seen); err != nil {
			return logTally{}, err
		}
		t.read += len(batch)
	}
	t.sightings = len(seen)
	if len(seen) == 0 {
		s.LogsReadFrom = next
		return t, nil
	}
	addrs := make([]netip.Addr, 0, len(seen))
	for k := range seen {
		addrs = append(addrs, k.addr)
	}
	countries, skipped, err := dbip.Countries(ctx, dbip.OpenFile, j.CountryFile, addrs)
	if err != nil {
		if ctx.Err() != nil {
			return logTally{}, err
		}
		j.Logger.Warn("could not read the DB-IP country file, so the connection logs read in this run give no country and the next run reads them again",
			"file", j.CountryFile, "logs_read", t.read, "err", err)
		return t, nil
	}
	if skipped.Total() > 0 {
		j.Logger.Warn("the DB-IP country file has rows that cannot be used, so addresses that only they cover give no country",
			"file", j.CountryFile, "malformed", skipped.Malformed, "bad_address", skipped.BadAddress, "bad_range", skipped.BadRange,
			"bad_country", skipped.BadCountry)
	}
	for k, at := range seen {
		code, ok := countries[k.addr]
		if !ok {
			t.noCountry++
			continue
		}
		addCountry(s.Countries, k.name, code, at)
	}
	s.LogsReadFrom = next
	return t, nil
}

func (j *job) readLogBatch(ctx context.Context, batch []bucket.Object, seen map[sighting]time.Time) error {
	var (
		mu   sync.Mutex
		errs []error
		g    errgroup.Group
	)
	g.SetLimit(parallelReads)
	for _, o := range batch {
		g.Go(func() (err error) {
			defer func() {
				if err != nil && (ctx.Err() == nil || !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)) {
					mu.Lock()
					errs = append(errs, err)
					mu.Unlock()
				}
			}()
			rctx := report.WithScope(ctx)
			report.SetAttrs(rctx, slog.String("key", o.Key))
			defer report.RecoverWith(rctx, j.Logger, "reading a connection log", logCrashedMsg, func() {
				err = fmt.Errorf("reading the connection log %s crashed", o.Key)
			})
			part, err := j.readLog(rctx, o.Key)
			if err != nil {
				return err
			}
			mu.Lock()
			defer mu.Unlock()
			for k, at := range part {
				if first, ok := seen[k]; !ok || at.Before(first) {
					seen[k] = at
				}
			}
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		mu.Lock()
		defer mu.Unlock()
		if len(errs) == 0 {
			return err
		}
		return errors.Join(errs...)
	}
	return nil
}

func (j *job) readLog(ctx context.Context, key string) (map[sighting]time.Time, error) {
	body, err := j.Store.Get(ctx, key)
	if errors.Is(err, bucket.ErrNotFound) {
		j.Logger.Info("a connection log was removed between listing and reading it, so it is not read", "key", key)
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the connection log %s: %w", key, err)
	}
	part := map[sighting]time.Time{}
	malformed := 0
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 0, 64<<10), maxLineBytes)
	for sc.Scan() {
		line := sc.Bytes()
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var ev store.Event
		if err := json.Unmarshal(line, &ev); err != nil {
			malformed++
			continue
		}
		if ev.Event != "start" && ev.Event != "end" || ev.Type != "public" && ev.Type != "phone" {
			malformed++
			continue
		}
		if ev.Event != "start" || ev.Type != "phone" {
			continue
		}
		addr, err := netip.ParseAddr(ev.SrcIP)
		if err != nil || ev.Tunnel == "" || ev.TSStart.IsZero() {
			malformed++
			continue
		}
		k := sighting{name: ev.Tunnel, addr: addr.Unmap()}
		if first, ok := part[k]; !ok || ev.TSStart.Before(first) {
			part[k] = ev.TSStart
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read the lines of the connection log %s: %w", key, err)
	}
	if malformed > 0 {
		j.Logger.Warn("a connection log has lines that are not connection events, so they are not read", "key", key, "lines", malformed)
	}
	return part, nil
}

const unknownCountry = "unknown"

type countryCount struct {
	country string
	phones  int
}

func countByCountry(s state) []countryCount {
	per := map[string]int{}
	unknown := 0
	for name := range s.Names {
		seen := s.Countries[name]
		if len(seen) == 0 {
			unknown++
			continue
		}
		for code := range seen {
			per[code]++
		}
	}
	out := make([]countryCount, 0, len(per)+1)
	for code, n := range per {
		out = append(out, countryCount{country: code, phones: n})
	}
	slices.SortFunc(out, func(a, b countryCount) int { return cmp.Compare(a.country, b.country) })
	return append(out, countryCount{country: unknownCountry, phones: unknown})
}
