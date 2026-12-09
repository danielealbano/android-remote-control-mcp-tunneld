package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/danielealbano/android-remote-control-mcp-tunneld/infra/internal/bucket"
	"github.com/danielealbano/android-remote-control-mcp-tunneld/internal/store"
)

func TestJob_Run_CountsTheCountriesThePhonesConnectedFrom(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.store.putName(t, "p1", testSince, testSince, "gts")
	h.store.putName(t, "p2", testSince.Add(time.Hour), testSince.Add(time.Hour), "gts")
	h.store.putName(t, "p3", testSince.Add(2*time.Hour), testSince.Add(2*time.Hour), "gts")
	h.store.putName(t, "early", testSince.Add(-48*time.Hour), testSince.Add(time.Hour), "gts")
	t1, t2 := testSince.Add(3*time.Hour), testSince.Add(4*time.Hour)
	public := store.Event{Schema: 1, Event: "start", Type: "public", Tunnel: "p2", TSStart: t1, SrcIP: "198.51.100.1"}
	end := phoneStart("p1", "198.51.100.2", t1)
	end.Event, end.TSEnd = "end", t2
	h.store.putLog(t, logKeyAt(t1, "0a"), testNow.Add(-30*time.Minute),
		phoneStart("p1", "192.0.2.7", t2), phoneStart("p1", "192.0.2.7", t1), phoneStart("p1", "198.51.100.9", t2),
		phoneStart("p2", "::ffff:192.0.2.8", t1), phoneStart("p2", "203.0.113.5", t1), public, end,
		phoneStart("early", "192.0.2.9", t1), phoneStart("unregistered", "2001:db8::5", t2))
	if err := h.job.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	h.assertTextfileCountries(t, 3, []countryCount{{country: "XX", phones: 2}, {country: "YY", phones: 1}, {country: unknownCountry, phones: 1}})
	want := map[string]map[string]time.Time{"p1": {"XX": t1, "YY": t2}, "p2": {"XX": t1}, "early": {"XX": t1}, "unregistered": {"YY": t2}}
	for _, s := range []state{h.bucketState(t), h.nodeState(t)} {
		if !reflect.DeepEqual(s.Countries, want) || !s.LogsReadFrom.Equal(testNow.Add(-clockSkew)) {
			t.Fatalf("state countries = %v, logs read from %s", s.Countries, s.LogsReadFrom)
		}
	}
	if !strings.Contains(h.logs.String(), "countries=2 unknown_country=1 logs_listed=1 logs_read=1 phone_addresses=6 addresses_without_country=1") {
		t.Fatalf("logs = %s", h.logs.String())
	}
}

func TestJob_Run_ReadsOnlyTheLogsUploadedSinceTheLastRunAndKeepsTheFirstTime(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	stored := testSince.Add(5 * time.Hour)
	h.store.putState(t, state{EnrolledSince: "2026-11-06", ReadFrom: testNow.Add(-2 * time.Hour), Names: map[string]time.Time{"p1": testSince},
		LogsReadFrom: testNow.Add(-2 * time.Hour), Countries: map[string]map[string]time.Time{"p1": {"XX": stored}}})
	old := logKeyAt(testSince, "0a")
	h.store.putLog(t, old, testNow.Add(-2*time.Hour-time.Nanosecond), phoneStart("p1", "198.51.100.9", testSince.Add(time.Hour)))
	fresh := logKeyAt(testSince.Add(2*time.Hour), "0a")
	h.store.putLog(t, fresh, testNow.Add(-2*time.Hour), phoneStart("p1", "192.0.2.7", testSince.Add(2*time.Hour)),
		phoneStart("p1", "192.0.2.8", testSince.Add(6*time.Hour)))
	if err := h.job.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(h.store.logReadKeys(), ","); got != fresh {
		t.Fatalf("logs read = %s, want only the one uploaded since the stored read-from time", got)
	}
	s := h.bucketState(t)
	if want := (map[string]map[string]time.Time{"p1": {"XX": testSince.Add(2 * time.Hour)}}); !reflect.DeepEqual(s.Countries, want) {
		t.Fatalf("countries = %v, want %v", s.Countries, want)
	}
	h.assertTextfileCountries(t, 1, []countryCount{{country: "XX", phones: 1}, {country: unknownCountry, phones: 0}})
}

func TestJob_Run_ReadsTheLogsInBatchesWithinItsTime(t *testing.T) {
	t.Parallel()
	h := newHarness(t, withLogBatch(2), withLogTime(0))
	uploads := make([]time.Time, 5)
	for i := range uploads {
		name := fmt.Sprintf("p%d", i)
		h.store.putName(t, name, testSince, testSince, "gts")
		uploads[i] = testNow.Add(time.Duration(i-5) * 10 * time.Minute)
		h.store.putLog(t, logKeyAt(testSince.Add(time.Duration(i)*time.Hour), "0a"), uploads[i], phoneStart(name, "192.0.2.7", testSince.Add(time.Hour)))
	}
	wantLeft := []struct {
		read, left, xx int
		from           time.Time
	}{{2, 3, 2, uploads[2]}, {2, 1, 4, uploads[4]}, {1, 0, 5, testNow.Add(-clockSkew)}}
	for run, want := range wantLeft {
		h.logs.Reset()
		if err := h.job.run(context.Background()); err != nil {
			t.Fatal(err)
		}
		if s := h.bucketState(t); !s.LogsReadFrom.Equal(want.from) {
			t.Fatalf("run %d: logs read from %s, want %s", run, s.LogsReadFrom, want.from)
		}
		h.assertTextfileCountries(t, 5, []countryCount{{country: "XX", phones: want.xx}, {country: unknownCountry, phones: 5 - want.xx}})
		stopped := fmt.Sprintf("ran out of this run's time for reading connection logs, so the next run reads on from where this one stopped\" logs_read=%d logs_left=%d",
			want.read, want.left)
		if strings.Contains(h.logs.String(), stopped) != (want.left > 0) {
			t.Fatalf("run %d: logs = %s", run, h.logs.String())
		}
	}
}

func TestJob_Run_ALogLeftWithoutAnUploadTimeKeepsTheReadFromTime(t *testing.T) {
	t.Parallel()
	h := newHarness(t, withLogBatch(1), withLogTime(0))
	stored := testNow.Add(-2 * time.Hour)
	h.store.putState(t, state{EnrolledSince: "2026-11-06", ReadFrom: stored, Names: map[string]time.Time{"p1": testSince}, LogsReadFrom: stored})
	h.store.putLog(t, logKeyAt(testSince, "0a"), time.Time{}, phoneStart("p1", "192.0.2.7", testSince))
	h.store.putLog(t, logKeyAt(testSince.Add(time.Hour), "0a"), time.Time{}, phoneStart("p1", "198.51.100.9", testSince))
	if err := h.job.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s := h.bucketState(t); !s.LogsReadFrom.Equal(stored) || len(s.Countries["p1"]) != 1 {
		t.Fatalf("state = %+v, want one log read and the read-from time kept", s)
	}
}

func TestJob_Run_AnUnreadableCountryFileReadsTheLogsAgainInTheNextRun(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.store.putName(t, "p1", testSince, testSince, "gts")
	h.store.putLog(t, logKeyAt(testSince, "0a"), testNow.Add(-30*time.Minute), phoneStart("p1", "192.0.2.7", testSince.Add(time.Hour)))
	if err := os.Remove(h.countryFile); err != nil {
		t.Fatal(err)
	}
	if err := h.job.run(context.Background()); err != nil {
		t.Fatalf("run = %v, want success without countries", err)
	}
	if s := h.bucketState(t); len(s.Countries) != 0 || !s.LogsReadFrom.IsZero() {
		t.Fatalf("state = %+v, want no countries and the logs to read again", s)
	}
	h.assertTextfile(t, 1)
	if !strings.Contains(h.logs.String(), "could not read the DB-IP country file, so the connection logs read in this run give no country and the next run reads them again") {
		t.Fatalf("logs = %s", h.logs.String())
	}
	if err := os.WriteFile(h.countryFile, []byte(testCountryRows), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.job.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	h.assertTextfileCountries(t, 1, []countryCount{{country: "XX", phones: 1}, {country: unknownCountry, phones: 0}})
}

func TestJob_Run_LogsWithoutPhoneConnectionsNeedNoCountryFile(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.store.putLog(t, logKeyAt(testSince, "0a"), testNow.Add(-30*time.Minute),
		store.Event{Schema: 1, Event: "start", Type: "public", Tunnel: "p1", TSStart: testSince, SrcIP: "192.0.2.7"})
	if err := os.Remove(h.countryFile); err != nil {
		t.Fatal(err)
	}
	if err := h.job.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s := h.bucketState(t); !s.LogsReadFrom.Equal(testNow.Add(-clockSkew)) {
		t.Fatalf("logs read from %s, want the run's read-from time", s.LogsReadFrom)
	}
	if strings.Contains(h.logs.String(), "DB-IP") {
		t.Fatalf("logs = %s, want no country file read", h.logs.String())
	}
}

func TestJob_Run_SkipsBadLinesAndObjectsInTheConnectionLogs(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	if err := os.WriteFile(h.countryFile, []byte("not,a,row\n"+testCountryRows), 0o600); err != nil {
		t.Fatal(err)
	}
	h.store.putName(t, "p1", testSince, testSince, "gts")
	h.store.putRawLog(logsPrefix+"readme.txt", testNow, "x")
	h.store.putRawLog(logsPrefix+"2026/11/06/garbage.jsonl", testNow, "x")
	noTunnel := phoneStart("", "192.0.2.7", testSince)
	noTime := phoneStart("p1", "192.0.2.7", time.Time{})
	badAddr := phoneStart("p1", "not-an-address", testSince)
	good := phoneStart("p1", "192.0.2.7", testSince.Add(time.Hour))
	lines := []string{"not json", `{"event":"other","type":"phone"}`, `{"event":"start","type":"carrier"}`, "", "   "}
	for _, ev := range []store.Event{noTunnel, noTime, badAddr, good} {
		lines = append(lines, string(mustJSON(t, ev)))
	}
	key := logKeyAt(testSince, "0a")
	h.store.putRawLog(key, testNow.Add(-time.Minute), strings.Join(lines, "\n")+"\n")
	gone := logKeyAt(testSince.Add(time.Hour), "0b")
	h.store.putRawLog(gone, testNow.Add(-time.Minute), "")
	h.store.getErr[gone] = bucket.ErrNotFound
	if err := h.job.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	h.assertTextfileCountries(t, 1, []countryCount{{country: "XX", phones: 1}, {country: unknownCountry, phones: 0}})
	for _, want := range []string{
		`msg="found an object under the connection logs' folder that is not a connection log, so it is not read" key=tunnel-logs/readme.txt`,
		"key=tunnel-logs/2026/11/06/garbage.jsonl",
		`msg="a connection log has lines that are not connection events, so they are not read" key=` + key + " lines=6",
		`msg="a connection log was removed between listing and reading it, so it is not read" key=` + gone,
		`msg="the DB-IP country file has rows that cannot be used, so addresses that only they cover give no country"`,
	} {
		if !strings.Contains(h.logs.String(), want) {
			t.Fatalf("logs = %s, want %q", h.logs.String(), want)
		}
	}
	if got := strings.Join(h.store.logReadKeys(), ","); strings.Contains(got, "readme.txt") || strings.Contains(got, "garbage") {
		t.Fatalf("logs read = %s, want no object that is not a connection log", got)
	}
}

func TestJob_Run_ALongLineIsSkippedAndTheRestOfTheLogIsRead(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.store.putName(t, "p1", testSince, testSince, "gts")
	key := logKeyAt(testSince, "0a")
	good := string(mustJSON(t, phoneStart("p1", "192.0.2.7", testSince)))
	h.store.putRawLog(key, testNow.Add(-time.Minute), strings.Repeat("x", 2<<20)+"\n"+good)
	if err := h.job.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	h.assertTextfileCountries(t, 1, []countryCount{{country: "XX", phones: 1}, {country: unknownCountry, phones: 0}})
	if !strings.Contains(h.logs.String(), `msg="a connection log has lines that are not connection events, so they are not read" key=`+key+" lines=1") {
		t.Fatalf("logs = %s", h.logs.String())
	}
	if s := h.bucketState(t); !s.LogsReadFrom.Equal(testNow.Add(-clockSkew)) {
		t.Fatalf("logs read from %s, want the run's read-from time", s.LogsReadFrom)
	}
}

func TestJob_Run_AStopDuringTheCountryLookupFailsTheRun(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.store.putName(t, "p1", testSince, testSince, "gts")
	key := logKeyAt(testSince, "0a")
	h.store.putLog(t, key, testNow.Add(-time.Minute), phoneStart("p1", "192.0.2.7", testSince))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.store.get = func(_ context.Context, k string) error {
		if k == key {
			cancel()
		}
		return nil
	}
	h.writeOldTextfile(t)
	err := h.job.run(ctx)
	if err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("run = %v, want the stop", err)
	}
	h.assertOldTextfileKept(t)
	if _, ok := h.store.stateBody(); ok {
		t.Fatal("a stopped run must not save a state")
	}
}

func TestJob_Run_ReadsLogsUpToTheParallelLimitAtOnce(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.store.putName(t, "p1", testSince, testSince, "gts")
	for i := range 3 * parallelReads {
		h.store.putLog(t, logKeyAt(testSince.Add(time.Duration(i)*time.Minute), "0a"), testNow.Add(-time.Minute), phoneStart("p1", "192.0.2.7", testSince))
	}
	var (
		mu       sync.Mutex
		inFlight int
		most     int
		release  = make(chan struct{})
		once     sync.Once
	)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	h.store.get = func(ctx context.Context, key string) error {
		if !strings.HasPrefix(key, logsPrefix) {
			return nil
		}
		mu.Lock()
		inFlight++
		most = max(most, inFlight)
		if inFlight == parallelReads {
			once.Do(func() { close(release) })
		}
		mu.Unlock()
		defer func() {
			mu.Lock()
			inFlight--
			mu.Unlock()
		}()
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return fmt.Errorf("fewer than %d log reads ran at once: %w", parallelReads, ctx.Err())
		}
	}
	if err := h.job.run(ctx); err != nil {
		t.Fatal(err)
	}
	if most != parallelReads {
		t.Fatalf("at most %d log reads ran at once, want %d", most, parallelReads)
	}
	h.assertTextfileCountries(t, 1, []countryCount{{country: "XX", phones: 1}, {country: unknownCountry, phones: 0}})
}

func TestCountByCountry(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		s    state
		want []countryCount
	}{
		{name: "no phones", s: state{}, want: []countryCount{{country: unknownCountry, phones: 0}}},
		{name: "phones in several countries, one without any, and an unregistered one left out",
			s: state{Names: map[string]time.Time{"a": testSince, "b": testSince, "c": testSince},
				Countries: map[string]map[string]time.Time{"a": {"YY": testSince, "XX": testSince}, "b": {"YY": testSince}, "z": {"XX": testSince}}},
			want: []countryCount{{country: "XX", phones: 1}, {country: "YY", phones: 2}, {country: unknownCountry, phones: 1}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := countByCountry(tc.s); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("countByCountry = %+v, want %+v", got, tc.want)
			}
		})
	}
}
