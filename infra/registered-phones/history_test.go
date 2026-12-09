package main

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func historyState() state {
	return state{EnrolledSince: "2026-11-06", ReadFrom: testNow,
		Names: map[string]time.Time{"a": testSince, "b": testSince.Add(90 * time.Minute)},
		Countries: map[string]map[string]time.Time{
			"a": {"XX": testSince.Add(-time.Hour)},
			"b": {"YY": testSince.Add(150 * time.Minute), "XX": testSince.Add(200 * time.Minute)},
			"z": {"XX": testSince},
		}}
}

func TestWriteHistory_Format(t *testing.T) {
	t.Parallel()
	var b strings.Builder
	err := writeHistory(&b, historyState(), historyOptions{from: testSince, until: testSince.Add(4 * time.Hour), totalsUntil: testSince.Add(2 * time.Hour),
		step: time.Hour, labels: []label{{name: "node", value: "n1"}, {name: "job", value: "node"}}})
	if err != nil {
		t.Fatal(err)
	}
	const l, x, y, u = `{job="node",node="n1"}`, `{country="XX",job="node",node="n1"}`, `{country="YY",job="node",node="n1"}`, `{country="unknown",job="node",node="n1"}`
	want := registeredHelp +
		"arc_registered_phones" + l + " 1 1793923200\n" +
		"arc_registered_phones" + l + " 1 1793926800\n" +
		byCountryHelp +
		"arc_registered_phones_by_country" + x + " 1 1793923200\n" +
		"arc_registered_phones_by_country" + x + " 1 1793926800\n" +
		"arc_registered_phones_by_country" + x + " 1 1793930400\n" +
		"arc_registered_phones_by_country" + x + " 1 1793934000\n" +
		"arc_registered_phones_by_country" + y + " 1 1793934000\n" +
		"arc_registered_phones_by_country" + u + " 0 1793923200\n" +
		"arc_registered_phones_by_country" + u + " 0 1793926800\n" +
		"arc_registered_phones_by_country" + u + " 1 1793930400\n" +
		"arc_registered_phones_by_country" + u + " 0 1793934000\n" +
		countedHelp +
		"arc_registered_phones_counted_timestamp_seconds" + l + " 1793923200 1793923200\n" +
		"arc_registered_phones_counted_timestamp_seconds" + l + " 1793926800 1793926800\n" +
		"# EOF\n"
	if b.String() != want {
		t.Fatalf("history =\n%s\nwant\n%s", b.String(), want)
	}
}

func TestWriteHistory_StartsAtTheFirstStepAndWritesTotalsForTheWholeRangeByDefault(t *testing.T) {
	t.Parallel()
	var b strings.Builder
	err := writeHistory(&b, historyState(), historyOptions{from: testSince.Add(30 * time.Minute), until: testSince.Add(2*time.Hour + time.Second), step: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	want := registeredHelp + "arc_registered_phones 1 1793926800\narc_registered_phones 2 1793930400\n" +
		byCountryHelp + `arc_registered_phones_by_country{country="XX"} 1 1793926800` + "\n" + `arc_registered_phones_by_country{country="XX"} 1 1793930400` + "\n" +
		`arc_registered_phones_by_country{country="unknown"} 0 1793926800` + "\n" + `arc_registered_phones_by_country{country="unknown"} 1 1793930400` + "\n" +
		countedHelp + "arc_registered_phones_counted_timestamp_seconds 1793926800 1793926800\narc_registered_phones_counted_timestamp_seconds 1793930400 1793930400\n" +
		"# EOF\n"
	if b.String() != want {
		t.Fatalf("history =\n%s\nwant\n%s", b.String(), want)
	}
}

func TestWriteHistory_EscapesLabelValues(t *testing.T) {
	t.Parallel()
	var b strings.Builder
	err := writeHistory(&b, state{Names: map[string]time.Time{}}, historyOptions{from: testSince, until: testSince.Add(time.Minute), step: time.Hour,
		labels: []label{{name: "instance", value: "a\"b\\c\nd"}}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `arc_registered_phones{instance="a\"b\\c\nd"} 0 1793923200`) {
		t.Fatalf("history = %s", b.String())
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestWriteHistory_AWriteErrorIsReturned(t *testing.T) {
	t.Parallel()
	err := writeHistory(failingWriter{}, historyState(), historyOptions{from: testSince, until: testSince.Add(time.Hour), step: time.Minute})
	if err == nil || !strings.Contains(err.Error(), "write the history: disk full") {
		t.Fatalf("writeHistory = %v, want the write error", err)
	}
}

func TestParseLabels(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		raw     []string
		want    []label
		wantErr string
	}{
		{name: "none", want: []label{}},
		{name: "several, one with an empty value and one with = in it", raw: []string{"node=n1", "env=", "x=a=b"},
			want: []label{{name: "node", value: "n1"}, {name: "env", value: ""}, {name: "x", value: "a=b"}}},
		{name: "no =", raw: []string{"node"}, wantErr: `the label "node" is not name=value`},
		{name: "a name starting with a digit", raw: []string{"1x=a"}, wantErr: `the label name "1x" is not a Prometheus label name`},
		{name: "a reserved name", raw: []string{"__name__=x"}, wantErr: `the label name "__name__" is not a Prometheus label name`},
		{name: "the country label", raw: []string{"country=XX"}, wantErr: "the label name country is the history's own label"},
		{name: "twice", raw: []string{"node=n1", "node=n2"}, wantErr: "the label node is given twice"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := parseLabels(tc.raw)
			if tc.wantErr != "" {
				if err == nil || err.Error() != tc.wantErr {
					t.Fatalf("parseLabels = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("parseLabels = %+v, %v, want %+v", got, err, tc.want)
			}
		})
	}
}

func TestHistoryOptions_Validate(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		o    historyOptions
		want string
	}{
		{name: "a zero step", o: historyOptions{from: testSince, until: testNow}, want: "the step 0s is not positive"},
		{name: "the same start and end", o: historyOptions{from: testSince, until: testSince, step: time.Minute}, want: "is not before the end"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if err := tc.o.validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("validate = %v, want %q", err, tc.want)
			}
			if err := writeHistory(&strings.Builder{}, state{}, tc.o); err == nil {
				t.Fatal("writeHistory must refuse the same options")
			}
		})
	}
}
