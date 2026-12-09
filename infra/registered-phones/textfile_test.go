package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/danielealbano/android-remote-control-mcp-tunneld/infra/internal/atomicfile"
)

func TestMetrics_Format(t *testing.T) {
	t.Parallel()
	want := "# HELP arc_registered_phones Phones enrolled since the first counted day that got a certificate, renewed or not, kept even when their name record is gone.\n" +
		"# TYPE arc_registered_phones gauge\narc_registered_phones 34\n" +
		"# HELP arc_registered_phones_by_country Phones counted in arc_registered_phones by the country they connected from, by the DB-IP Country Lite file; " +
		"a phone counts in every country it connected from since the connection logs it read began, and country=\"unknown\" counts the phones with no connection on record, " +
		"or none from an address the country file covers.\n" +
		"# TYPE arc_registered_phones_by_country gauge\n" +
		"arc_registered_phones_by_country{country=\"XX\"} 30\narc_registered_phones_by_country{country=\"YY\"} 2\n" +
		"arc_registered_phones_by_country{country=\"unknown\"} 3\n" +
		"# HELP arc_registered_phones_counted_timestamp_seconds Time of the count in arc_registered_phones and arc_registered_phones_by_country.\n" +
		"# TYPE arc_registered_phones_counted_timestamp_seconds gauge\narc_registered_phones_counted_timestamp_seconds 1794052800\n"
	byCountry := []countryCount{{country: "XX", phones: 30}, {country: "YY", phones: 2}, {country: unknownCountry, phones: 3}}
	if got := metrics(34, byCountry, time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)); got != want {
		t.Fatalf("metrics = %q, want %q", got, want)
	}
}

func TestWriteTextfile_WritesTheCount(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "arc_registered_phones.prom")
	if err := writeTextfile(atomicfile.Write, path, 7, onlyUnknown(7), testNow); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != metrics(7, onlyUnknown(7), testNow) {
		t.Fatalf("textfile = %q, %v", got, err)
	}
}
