package dbip

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strings"
)

type Skipped struct {
	Malformed, BadAddress, BadRange, BadCountry int
}

func (s Skipped) Total() int { return s.Malformed + s.BadAddress + s.BadRange + s.BadCountry }

type Opener func(path string) (io.ReadCloser, error)

func OpenFile(path string) (io.ReadCloser, error) { return os.Open(path) }

func Countries(ctx context.Context, open Opener, path string, addrs []netip.Addr) (found map[netip.Addr]string, skipped Skipped, err error) {
	f, err := open(path)
	if err != nil {
		return nil, skipped, fmt.Errorf("open the DB-IP country file %s: %w", path, err)
	}
	defer func() {
		if cerr := f.Close(); cerr != nil {
			found, err = nil, errors.Join(err, fmt.Errorf("close the DB-IP country file %s: %w", path, cerr))
		}
	}()
	sorted := slices.Clone(addrs)
	slices.SortFunc(sorted, netip.Addr.Compare)
	sorted = slices.Compact(sorted)
	r := csv.NewReader(f)
	r.FieldsPerRecord = -1
	r.ReuseRecord = true
	found = make(map[netip.Addr]string, len(sorted))
	valid := 0
	for {
		if err := ctx.Err(); err != nil {
			return nil, skipped, fmt.Errorf("read the DB-IP country file %s: %w", path, err)
		}
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		var perr *csv.ParseError
		if err != nil && !errors.As(err, &perr) {
			return nil, skipped, fmt.Errorf("read the DB-IP country file %s: %w", path, err)
		}
		if err != nil || len(rec) < 3 {
			skipped.Malformed++
			continue
		}
		start, e1 := netip.ParseAddr(strings.TrimSpace(rec[0]))
		end, e2 := netip.ParseAddr(strings.TrimSpace(rec[1]))
		if e1 != nil || e2 != nil {
			skipped.BadAddress++
			continue
		}
		if start.BitLen() != end.BitLen() || end.Less(start) {
			skipped.BadRange++
			continue
		}
		code := strings.ToUpper(strings.TrimSpace(rec[2]))
		if !IsCountryCode(code) {
			skipped.BadCountry++
			continue
		}
		valid++
		i, _ := slices.BinarySearchFunc(sorted, start, netip.Addr.Compare)
		for ; i < len(sorted) && !end.Less(sorted[i]); i++ {
			if _, done := found[sorted[i]]; !done {
				found[sorted[i]] = code
			}
		}
	}
	if valid == 0 {
		return nil, skipped, fmt.Errorf("the DB-IP country file %s has no valid row", path)
	}
	return found, skipped, nil
}

func IsCountryCode(s string) bool {
	return len(s) == 2 && s[0] >= 'A' && s[0] <= 'Z' && s[1] >= 'A' && s[1] <= 'Z'
}
