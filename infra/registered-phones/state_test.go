package main

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestMergeStates_CountriesAndTheLogsReadFromTime(t *testing.T) {
	t.Parallel()
	early, late := testNow.Add(-3*time.Hour), testNow.Add(-time.Hour)
	tests := []struct {
		name       string
		a, b, want time.Time
	}{
		{name: "neither copy has read the logs", want: time.Time{}},
		{name: "only the first copy has read them", a: late, want: late},
		{name: "only the second copy has read them", b: late, want: late},
		{name: "both have, so the later point", a: late, b: early, want: late},
		{name: "both have, the second later", a: early, b: late, want: late},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := mergeStates(state{EnrolledSince: "2026-11-06", ReadFrom: testNow, LogsReadFrom: tc.a},
				state{EnrolledSince: "2026-11-06", ReadFrom: testNow, LogsReadFrom: tc.b})
			if !m.LogsReadFrom.Equal(tc.want) {
				t.Fatalf("logs read from = %s, want %s", m.LogsReadFrom, tc.want)
			}
		})
	}
	m := mergeStates(
		state{EnrolledSince: "2026-11-06", ReadFrom: testNow, Countries: map[string]map[string]time.Time{"p1": {"XX": late, "YY": early}, "p2": {"XX": late}}},
		state{EnrolledSince: "2026-11-06", ReadFrom: testNow, Countries: map[string]map[string]time.Time{"p1": {"XX": early}, "p3": {"YY": late}}})
	want := map[string]map[string]time.Time{"p1": {"XX": early, "YY": early}, "p2": {"XX": late}, "p3": {"YY": late}}
	if !reflect.DeepEqual(m.Countries, want) {
		t.Fatalf("countries = %v, want every country of both copies at its earliest time %v", m.Countries, want)
	}
}

func TestDecodeState_RefusesABadCountryEntry(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		body string
	}{
		{name: "a country that is not a code", body: `{"enrolled_since":"2026-11-06","read_from":"2026-11-07T09:00:00Z","countries":{"p1":{"xx":"2026-11-07T09:00:00Z"}}}`},
		{name: "an empty phone name", body: `{"enrolled_since":"2026-11-06","read_from":"2026-11-07T09:00:00Z","countries":{"":{"XX":"2026-11-07T09:00:00Z"}}}`},
		{name: "no time", body: `{"enrolled_since":"2026-11-06","read_from":"2026-11-07T09:00:00Z","countries":{"p1":{"XX":"0001-01-01T00:00:00Z"}}}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := decodeState([]byte(tc.body), "in the test", runStops)
			if err == nil || !strings.Contains(err.Error(), "the state in the test has a country entry that is not a phone name, a country code and a time") ||
				!strings.HasSuffix(err.Error(), runStops) {
				t.Fatalf("decodeState = %v, want the bad country entry refused", err)
			}
		})
	}
	s, err := decodeState([]byte(`{"enrolled_since":"2026-11-06","read_from":"2026-11-07T09:00:00Z"}`), "in the test", runStops)
	if err != nil || s.Countries == nil || !s.LogsReadFrom.IsZero() {
		t.Fatalf("a state from before the countries must decode with none: %+v, %v", s, err)
	}
}
