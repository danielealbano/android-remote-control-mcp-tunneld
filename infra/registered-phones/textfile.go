package main

import (
	"fmt"
	"os"
	"strings"
	"time"
)

const (
	registeredHelp = "# HELP arc_registered_phones Phones enrolled since the first counted day that got a certificate, renewed or not, kept even when their name record is gone.\n" +
		"# TYPE arc_registered_phones gauge\n"
	byCountryHelp = "# HELP arc_registered_phones_by_country Phones counted in arc_registered_phones by the country they connected from, by the DB-IP Country Lite file; a phone counts in every country it connected from since the connection logs it read began, and country=\"unknown\" counts the phones with no connection on record, or none from an address the country file covers.\n" +
		"# TYPE arc_registered_phones_by_country gauge\n"
	countedHelp = "# HELP arc_registered_phones_counted_timestamp_seconds Time of the count in arc_registered_phones and arc_registered_phones_by_country.\n" +
		"# TYPE arc_registered_phones_counted_timestamp_seconds gauge\n"
)

func metrics(registered int, byCountry []countryCount, countedAt time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%sarc_registered_phones %d\n%s", registeredHelp, registered, byCountryHelp)
	for _, c := range byCountry {
		fmt.Fprintf(&b, "arc_registered_phones_by_country{country=%q} %d\n", c.country, c.phones)
	}
	fmt.Fprintf(&b, "%sarc_registered_phones_counted_timestamp_seconds %d\n", countedHelp, countedAt.Unix())
	return b.String()
}

type fileWriter func(path string, data []byte, mode os.FileMode) error

func writeTextfile(write fileWriter, path string, registered int, byCountry []countryCount, countedAt time.Time) error {
	return write(path, []byte(metrics(registered, byCountry, countedAt)), 0o644)
}
