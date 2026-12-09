package dbip_test

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/danielealbano/android-remote-control-mcp-tunneld/infra/internal/dbip"
)

const testCountries = "start_ip,end_ip,country\n" +
	"not,a,row\n" +
	"198.51.100.0,198.51.100.127,YY\n" +
	" 192.0.2.0 , 192.0.2.255 , xx \n" +
	"203.0.113.0,203.0.113.9\n" +
	"2001:db8::,2001:db8:ffff:ffff:ffff:ffff:ffff:ffff,YY\n" +
	"203.0.113.10,203.0.113.0,XX\n" +
	"10.0.0.0,2001:db9::,YY\n" +
	"203.0.113.20,203.0.113.20,X1\n" +
	"203.0.113.30,203.0.113.30,\n" +
	"203.0.113.40,203.0.113.49,XX\n" +
	"203.0.113.45,203.0.113.45,YY\n" +
	"203.0.113.50,203.0.113.50,XXY\n" +
	"203.0.113.60,203.0.113.60,X\n" +
	"\"broken\n"

func writeCountries(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "dbip-country-lite.csv")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCountries(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		addr string
		want string
	}{
		{name: "the first address of a padded, lower-case row", addr: "192.0.2.0", want: "XX"},
		{name: "the last address of a range", addr: "192.0.2.255", want: "XX"},
		{name: "a range listed before a lower one", addr: "198.51.100.7", want: "YY"},
		{name: "a gap between ranges", addr: "198.51.100.200", want: ""},
		{name: "before the first range", addr: "10.0.0.1", want: ""},
		{name: "a row with two fields is skipped", addr: "203.0.113.5", want: ""},
		{name: "an IPv6 address", addr: "2001:db8:1:2::5", want: "YY"},
		{name: "an IPv6 address before any IPv6 range", addr: "::1", want: ""},
		{name: "a row whose country is not two letters is skipped", addr: "203.0.113.20", want: ""},
		{name: "a row whose country is empty is skipped", addr: "203.0.113.30", want: ""},
		{name: "a row whose country has three letters is skipped", addr: "203.0.113.50", want: ""},
		{name: "a row whose country has one letter is skipped", addr: "203.0.113.60", want: ""},
		{name: "the first of two overlapping rows wins", addr: "203.0.113.45", want: "XX"},
	}
	path := writeCountries(t, testCountries)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := netip.MustParseAddr(tc.addr)
			got, _, err := dbip.Countries(context.Background(), dbip.OpenFile, path, []netip.Addr{a, a})
			if err != nil {
				t.Fatal(err)
			}
			if code, ok := got[a]; code != tc.want || ok != (tc.want != "") {
				t.Fatalf("Countries(%s) = %q (found %v), want %q", tc.addr, code, ok, tc.want)
			}
		})
	}
}

func TestCountries_ManyAddressesInAnyOrder(t *testing.T) {
	t.Parallel()
	addrs := []netip.Addr{netip.MustParseAddr("2001:db8:1:2::5"), netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("198.51.100.200"), netip.MustParseAddr("192.0.2.7")}
	got, skipped, err := dbip.Countries(context.Background(), dbip.OpenFile, writeCountries(t, testCountries), addrs)
	if err != nil {
		t.Fatal(err)
	}
	want := map[netip.Addr]string{addrs[0]: "YY", addrs[1]: "YY", addrs[3]: "XX"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("countries = %v, want %v", got, want)
	}
	if skipped != (dbip.Skipped{Malformed: 2, BadAddress: 2, BadRange: 2, BadCountry: 4}) || skipped.Total() != 10 {
		t.Fatalf("skipped = %+v, total %d", skipped, skipped.Total())
	}
}

func TestCountries_Failures(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		path    func(t *testing.T) string
		wantErr string
	}{
		{name: "a missing file", path: func(t *testing.T) string { return filepath.Join(t.TempDir(), "none.csv") }, wantErr: "open the DB-IP country file"},
		{name: "a file without a valid row", path: func(t *testing.T) string { return writeCountries(t, "a,b,c\n1.2.3,x,y\n") }, wantErr: "has no valid row"},
		{name: "a file whose only rows have bad countries", path: func(t *testing.T) string {
			return writeCountries(t, "192.0.2.0,192.0.2.255,X1\n192.0.2.0,192.0.2.255,\n")
		}, wantErr: "has no valid row"},
		{name: "a file whose only rows are reversed", path: func(t *testing.T) string { return writeCountries(t, "192.0.2.255,192.0.2.0,XX\n") }, wantErr: "has no valid row"},
		{name: "a path that cannot be read", path: func(t *testing.T) string { return t.TempDir() }, wantErr: "read the DB-IP country file"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, _, err := dbip.Countries(context.Background(), dbip.OpenFile, tc.path(t), []netip.Addr{netip.MustParseAddr("192.0.2.7")}); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

type failingClose struct{ io.Reader }

func (failingClose) Close() error { return errors.New("close broke") }

func TestCountries_ACloseErrorDropsTheCountries(t *testing.T) {
	t.Parallel()
	open := func(string) (io.ReadCloser, error) {
		return failingClose{strings.NewReader("192.0.2.0,192.0.2.255,XX\n")}, nil
	}
	got, _, err := dbip.Countries(context.Background(), open, "countries.csv", []netip.Addr{netip.MustParseAddr("192.0.2.7")})
	if got != nil || err == nil || !strings.Contains(err.Error(), "close the DB-IP country file countries.csv: close broke") {
		t.Fatalf("Countries = %v, %v; want no countries and the close error", got, err)
	}
}

func TestCountries_AStoppedRunEndsTheRead(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got, _, err := dbip.Countries(ctx, dbip.OpenFile, writeCountries(t, testCountries), []netip.Addr{netip.MustParseAddr("192.0.2.7")})
	if got != nil || !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "read the DB-IP country file") {
		t.Fatalf("Countries = %v, %v; want no countries and the stop", got, err)
	}
}

func TestIsCountryCode(t *testing.T) {
	t.Parallel()
	for code, want := range map[string]bool{"XX": true, "YY": true, "xx": false, "X": false, "XXY": false, "X1": false, "": false} {
		if got := dbip.IsCountryCode(code); got != want {
			t.Fatalf("IsCountryCode(%q) = %v, want %v", code, got, want)
		}
	}
}
