package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/danielealbano/android-remote-control-mcp-tunneld/infra/internal/bucket"
)

func envNames(typ reflect.Type) []string {
	var out []string
	for i := range typ.NumField() {
		f := typ.Field(i)
		if _, ok := f.Tag.Lookup("embed"); ok && f.Type.Kind() == reflect.Struct {
			out = append(out, envNames(f.Type)...)
			continue
		}
		for _, k := range strings.Split(f.Tag.Get("env"), ",") {
			if k != "" {
				out = append(out, k)
			}
		}
	}
	return out
}

func isolateEnv(t *testing.T) {
	t.Helper()
	for _, k := range envNames(reflect.TypeFor[countCmd]()) {
		t.Setenv(k, "")
		if err := os.Unsetenv(k); err != nil {
			t.Fatal(err)
		}
	}
}

func TestEnvNames_IncludesTheEmbeddedBucketSettings(t *testing.T) {
	t.Parallel()
	got := strings.Join(envNames(reflect.TypeFor[countCmd]()), ",")
	for _, want := range []string{"REGISTERED_PHONES_ENROLLED_SINCE", "REGISTERED_PHONES_STATE_FILE", "REGISTERED_PHONES_COUNTRY_FILE", "TUNNELD_S3_BUCKET",
		"TUNNELD_S3_FORCE_PATH_STYLE"} {
		if !strings.Contains(got, want) {
			t.Fatalf("env names = %s, want %s among them", got, want)
		}
	}
}

func TestParseArgs_TheFirstDayFromTheEnvironmentAndTheDefaultTextfile(t *testing.T) {
	isolateEnv(t)
	t.Setenv("REGISTERED_PHONES_ENROLLED_SINCE", "2026-11-06")
	var c cli
	command, err := parseArgs(&c, []string{"--s3-endpoint=http://127.0.0.1:1", "--s3-bucket=b", "--s3-access-key=k", "--s3-secret-key=s"})
	if err != nil {
		t.Fatal(err)
	}
	if command != "count" || c.Count.EnrolledSince != "2026-11-06" || c.Count.Textfile != defaultTextfile || c.Count.StateFile != defaultStateFile ||
		c.Count.CountryFile != defaultCountryFile {
		t.Fatalf("command %q, cli = %+v", command, c)
	}
	for field, want := range map[string]string{"Textfile": defaultTextfile, "StateFile": defaultStateFile, "CountryFile": defaultCountryFile} {
		f, ok := reflect.TypeFor[countCmd]().FieldByName(field)
		if !ok || f.Tag.Get("default") != want {
			t.Fatalf("the %s flag default %q must equal %q", field, f.Tag.Get("default"), want)
		}
	}
}

type registry struct {
	mu    sync.Mutex
	state []byte
}

func (g *registry) savedState() []byte {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.state
}

func registryServer(t *testing.T) (*httptest.Server, *registry) {
	t.Helper()
	g := &registry{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		write := func(code int, body string) {
			w.WriteHeader(code)
			if _, err := io.WriteString(w, body); err != nil {
				t.Errorf("write the S3 answer: %v", err)
			}
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/bucket" && r.URL.Query().Get("prefix") == "names/":
			write(http.StatusOK, `<ListBucketResult><Name>bucket</Name><IsTruncated>false</IsTruncated>`+
				`<Contents><Key>names/a</Key><LastModified>2026-11-07T10:00:01.000Z</LastModified></Contents>`+
				`<Contents><Key>names/b</Key><LastModified>2026-11-07T11:00:01.000Z</LastModified></Contents>`+
				`<Contents><Key>names/old</Key><LastModified>2026-10-15T10:00:00.000Z</LastModified></Contents></ListBucketResult>`)
		case r.Method == http.MethodGet && r.URL.Path == "/bucket" && r.URL.Query().Get("prefix") == "tunnel-logs/":
			write(http.StatusOK, `<ListBucketResult><Name>bucket</Name><IsTruncated>false</IsTruncated></ListBucketResult>`)
		case r.Method == http.MethodGet && r.URL.Path == "/bucket/names/a":
			write(http.StatusOK, `{"schema":1,"enrolled_at":"2026-11-07T10:00:00Z","ca":"letsencrypt","cert":{"serial":"01"}}`)
		case r.Method == http.MethodGet && r.URL.Path == "/bucket/names/b":
			write(http.StatusOK, `{"schema":1,"enrolled_at":"2026-11-07T11:00:00Z","ca":""}`)
		case r.Method == http.MethodGet && r.URL.Path == "/bucket/registered-phones/state.json":
			write(http.StatusNotFound, `<Error><Code>NoSuchKey</Code><Message>The specified key does not exist.</Message></Error>`)
		case r.Method == http.MethodPut && r.URL.Path == "/bucket/registered-phones/state.json":
			body, err := io.ReadAll(r.Body)
			if err != nil {
				write(http.StatusBadRequest, err.Error())
				return
			}
			g.mu.Lock()
			g.state = body
			g.mu.Unlock()
			write(http.StatusOK, "")
		default:
			write(http.StatusForbidden, "<Error><Code>AccessDenied</Code></Error>")
		}
	}))
	t.Cleanup(srv.Close)
	return srv, g
}

func cliArgs(since, textfile, endpoint string, extra ...string) []string {
	return append([]string{"--enrolled-since=" + since, "--textfile=" + textfile,
		"--state-file=" + filepath.Join(filepath.Dir(textfile), "state.json"), "--s3-endpoint=" + endpoint,
		"--s3-region=us-east-1", "--s3-bucket=bucket", "--s3-access-key=k", "--s3-secret-key=s"}, extra...)
}

func TestExecute_CountsTheRegistry(t *testing.T) {
	isolateEnv(t)
	srv, reg := registryServer(t)
	textfile := filepath.Join(t.TempDir(), "arc_registered_phones.prom")
	var logs bytes.Buffer
	code := execute(context.Background(), cliArgs("2026-11-06", textfile, srv.URL), capturedLog(&logs), withClock(func() time.Time { return testNow }))
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; logs %s", code, logs.String())
	}
	if got, err := os.ReadFile(textfile); err != nil || string(got) != metrics(1, onlyUnknown(1), testNow) {
		t.Fatalf("textfile = %q, %v", got, err)
	}
	if !strings.Contains(logs.String(), "registered=1 new=1 names_listed=3 names_read=2") {
		t.Fatalf("logs = %s", logs.String())
	}
	saved, err := decodeState(reg.savedState(), "saved in the test bucket", runStops)
	if err != nil || names(saved) != "a" {
		t.Fatalf("saved state = %+v, %v", saved, err)
	}
	if node, err := os.ReadFile(filepath.Join(filepath.Dir(textfile), "state.json")); err != nil || !bytes.Equal(node, reg.savedState()) {
		t.Fatalf("the node copy must match the bucket copy: %q, %v", node, err)
	}
}

func TestExecute_AFailureLogsAndLeavesTheDashboardFileAsItWas(t *testing.T) {
	isolateEnv(t)
	srv, _ := registryServer(t)
	tests := []struct {
		name string
		args func(textfile string) []string
		want string
	}{
		{name: "a first day that is not a date", args: func(tf string) []string { return cliArgs("2026-13-01", tf, srv.URL) },
			want: `read the first counted day \"2026-13-01\"`},
		{name: "the bucket refuses", args: func(tf string) []string { return cliArgs("2026-11-06", tf, srv.URL+"/denied") },
			want: "read the state from the bucket"},
		{name: "a required setting is missing", args: func(tf string) []string {
			return []string{"--enrolled-since=2026-11-06", "--textfile=" + tf, "--s3-endpoint=" + srv.URL, "--s3-access-key=k", "--s3-secret-key=s"}
		}, want: "read the settings: missing flags: --s3-bucket"},
		{name: "an unknown flag", args: func(tf string) []string { return cliArgs("2026-11-06", tf, srv.URL, "--colour") },
			want: "read the settings: unknown flag --colour"},
		{name: "a flag with an invalid value", args: func(tf string) []string { return cliArgs("2026-11-06", tf, srv.URL, "--s3-force-path-style=maybe") },
			want: "read the settings: --s3-force-path-style"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			textfile := filepath.Join(t.TempDir(), "arc_registered_phones.prom")
			assertFailureKeepsTheFile(t, textfile, func(logger *slog.Logger) int { return execute(context.Background(), tc.args(textfile), logger) }, tc.want)
		})
	}
}

func TestExecute_ABadSettingFromTheEnvironmentLeavesTheDashboardFileAsItWas(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
		want string
	}{
		{name: "an invalid value", env: map[string]string{"TUNNELD_S3_FORCE_PATH_STYLE": "maybe"}, want: "TUNNELD_S3_FORCE_PATH_STYLE"},
		{name: "an empty dashboard file path", env: map[string]string{"REGISTERED_PHONES_TEXTFILE": ""}, want: "the dashboard file path is empty"},
		{name: "an empty state file path", env: map[string]string{"REGISTERED_PHONES_STATE_FILE": ""}, want: "the state file path is empty"},
		{name: "an empty country file path", env: map[string]string{"REGISTERED_PHONES_COUNTRY_FILE": ""}, want: "the DB-IP country file path is empty"},
		{name: "an empty endpoint", env: map[string]string{"TUNNELD_S3_ENDPOINT": ""}, want: "the setting --s3-endpoint (TUNNELD_S3_ENDPOINT) is empty"},
		{name: "an empty bucket", env: map[string]string{"TUNNELD_S3_BUCKET": ""}, want: "the setting --s3-bucket (TUNNELD_S3_BUCKET) is empty"},
		{name: "an empty access key", env: map[string]string{"TUNNELD_S3_ACCESS_KEY": ""}, want: "the setting --s3-access-key (TUNNELD_S3_ACCESS_KEY) is empty"},
		{name: "an empty secret key", env: map[string]string{"TUNNELD_S3_SECRET_KEY": ""}, want: "the setting --s3-secret-key (TUNNELD_S3_SECRET_KEY) is empty"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			isolateEnv(t)
			textfile := filepath.Join(t.TempDir(), "arc_registered_phones.prom")
			env := map[string]string{
				"REGISTERED_PHONES_ENROLLED_SINCE": "2026-11-06", "REGISTERED_PHONES_TEXTFILE": textfile,
				"REGISTERED_PHONES_STATE_FILE": filepath.Join(filepath.Dir(textfile), "state.json"),
				"TUNNELD_S3_ENDPOINT":          "http://127.0.0.1:1", "TUNNELD_S3_BUCKET": "b", "TUNNELD_S3_ACCESS_KEY": "k", "TUNNELD_S3_SECRET_KEY": "s",
			}
			for k, v := range tc.env {
				env[k] = v
			}
			for k, v := range env {
				t.Setenv(k, v)
			}
			assertFailureKeepsTheFile(t, textfile, func(logger *slog.Logger) int { return execute(context.Background(), nil, logger) }, tc.want)
		})
	}
}

func assertFailureKeepsTheFile(t *testing.T, textfile string, run func(*slog.Logger) int, want string) {
	t.Helper()
	if err := os.WriteFile(textfile, []byte(metrics(5, onlyUnknown(5), testNow)), 0o644); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	if code := run(capturedLog(&logs)); code != 1 {
		t.Fatalf("exit code = %d, want 1; logs %s", code, logs.String())
	}
	if !strings.Contains(logs.String(), "the registered-phones count failed, so this node's dashboard file was not updated; the dashboard ignores counts more than two hours old") ||
		!strings.Contains(logs.String(), want) {
		t.Fatalf("logs = %s, want %q", logs.String(), want)
	}
	if got, err := os.ReadFile(textfile); err != nil || string(got) != metrics(5, onlyUnknown(5), testNow) {
		t.Fatalf("a failed run must leave the dashboard file as it was: %q, %v", got, err)
	}
}

func TestBucketConfig_GivesEachReadTheRunsLimit(t *testing.T) {
	t.Parallel()
	cfg, err := bucketConfig(bucket.Settings{Endpoint: "http://127.0.0.1:1", Region: "us-east-1", Bucket: "b", AccessKey: "k", SecretKey: "s"})
	if err != nil || cfg.Timeout != defaultTimeout || cfg.Bucket != "b" {
		t.Fatalf("config = %+v, %v; want the run's %s per read", cfg, err, defaultTimeout)
	}
	if _, err := bucketConfig(bucket.Settings{Region: "us-east-1"}); err == nil {
		t.Fatal("empty bucket settings must be refused")
	}
}

func TestParseArgs_TheHistoryCommand(t *testing.T) {
	isolateEnv(t)
	var c cli
	command, err := parseArgs(&c, []string{"history", "--from=2026-11-06T00:00:00Z", "--until=2026-11-08T00:00:00Z", "--label=node=n1",
		"--label=job=node", "--out=/tmp/history.om"})
	if err != nil {
		t.Fatal(err)
	}
	if command != "history" || c.History.Step != 2*time.Minute || c.History.StateFile != defaultStateFile ||
		strings.Join(c.History.Label, ",") != "node=n1,job=node" || c.History.TotalsUntil != "" {
		t.Fatalf("command %q, history = %+v", command, c.History)
	}
}

func writeStateFile(t *testing.T, s state) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, mustJSON(t, s), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestExecute_History(t *testing.T) {
	isolateEnv(t)
	statePath := writeStateFile(t, state{EnrolledSince: "2026-11-06", ReadFrom: testNow, Names: map[string]time.Time{"p1": testSince},
		Countries: map[string]map[string]time.Time{"p1": {"XX": testSince.Add(time.Hour)}}})
	out := filepath.Join(t.TempDir(), "history.om")
	var logs bytes.Buffer
	code := execute(context.Background(), []string{"history", "--state-file=" + statePath, "--from=2026-11-06T00:00:00Z", "--until=2026-11-06T03:00:00Z",
		"--step=1h", "--label=node=n1", "--out=" + out}, capturedLog(&logs))
	if code != 0 {
		t.Fatalf("exit code = %d, logs %s", code, logs.String())
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`arc_registered_phones{node="n1"} 1 1793923200`, `arc_registered_phones_by_country{country="XX",node="n1"} 1 1793926800`,
		`arc_registered_phones_by_country{country="unknown",node="n1"} 1 1793923200`, `arc_registered_phones_by_country{country="unknown",node="n1"} 0 1793926800`,
		"# EOF\n"} {
		if !strings.Contains(string(got), want) {
			t.Fatalf("history = %s, want %q", got, want)
		}
	}
	if !strings.Contains(logs.String(), "wrote the registered-phones history") {
		t.Fatalf("logs = %s", logs.String())
	}
}

func TestExecute_HistoryFailures(t *testing.T) {
	isolateEnv(t)
	statePath := writeStateFile(t, state{EnrolledSince: "2026-11-06", ReadFrom: testNow, Names: map[string]time.Time{"p1": testSince}})
	out := filepath.Join(t.TempDir(), "history.om")
	brokenState := filepath.Join(t.TempDir(), "broken.json")
	if err := os.WriteFile(brokenState, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	base := func(extra ...string) []string {
		return append([]string{"history", "--state-file=" + statePath, "--from=2026-11-06T00:00:00Z", "--until=2026-11-06T03:00:00Z", "--out=" + out}, extra...)
	}
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "a start that is not a time", args: base("--from=yesterday"), want: `read --from \"yesterday\", which must be an RFC 3339 time`},
		{name: "an end that is not a time", args: base("--until=2026-11-06"), want: "read --until"},
		{name: "a totals end that is not a time", args: base("--totals-until=soon"), want: "read --totals-until"},
		{name: "a start after the end", args: base("--from=2026-11-07T00:00:00Z"), want: "is not before the end"},
		{name: "a step that is not positive", args: base("--step=0s"), want: "the step 0s is not positive"},
		{name: "a bad label", args: base("--label=node"), want: `the label \"node\" is not name=value`},
		{name: "a missing state", args: []string{"history", "--state-file=" + filepath.Join(t.TempDir(), "none.json"), "--from=2026-11-06T00:00:00Z",
			"--until=2026-11-06T03:00:00Z", "--out=" + out}, want: "read the state"},
		{name: "a state that does not decode", args: []string{"history", "--state-file=" + brokenState, "--from=2026-11-06T00:00:00Z",
			"--until=2026-11-06T03:00:00Z", "--out=" + out}, want: "decode the state at " + brokenState + ", so no history is written"},
		{name: "an empty state path", args: []string{"history", "--state-file=", "--from=2026-11-06T00:00:00Z",
			"--until=2026-11-06T03:00:00Z", "--out=" + out}, want: "the state file path is empty"},
		{name: "an output that cannot be created", args: []string{"history", "--state-file=" + statePath, "--from=2026-11-06T00:00:00Z",
			"--until=2026-11-06T03:00:00Z", "--out=" + filepath.Join(t.TempDir(), "missing", "h.om")}, want: "create the history file"},
		{name: "no output", args: []string{"history", "--from=2026-11-06T00:00:00Z", "--until=2026-11-06T03:00:00Z"},
			want: historyFailedMsg + `" err="read the settings: missing flags: --out`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			if code := execute(context.Background(), tc.args, capturedLog(&logs)); code != 1 {
				t.Fatalf("exit code = %d, logs %s", code, logs.String())
			}
			if !strings.Contains(logs.String(), tc.want) {
				t.Fatalf("logs = %s, want %q", logs.String(), tc.want)
			}
		})
	}
}
