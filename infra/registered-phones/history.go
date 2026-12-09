package main

import (
	"bufio"
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

type label struct {
	name, value string
}

type historyOptions struct {
	from, until, totalsUntil time.Time
	step                     time.Duration
	labels                   []label
}

var labelName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

func parseLabels(raw []string) ([]label, error) {
	out := make([]label, 0, len(raw))
	seen := map[string]bool{}
	for _, r := range raw {
		name, value, ok := strings.Cut(r, "=")
		switch {
		case !ok:
			return nil, fmt.Errorf("the label %q is not name=value", r)
		case !labelName.MatchString(name) || strings.HasPrefix(name, "__"):
			return nil, fmt.Errorf("the label name %q is not a Prometheus label name", name)
		case name == "country":
			return nil, errors.New("the label name country is the history's own label")
		case seen[name]:
			return nil, fmt.Errorf("the label %s is given twice", name)
		}
		seen[name] = true
		out = append(out, label{name: name, value: value})
	}
	return out, nil
}

func (o historyOptions) validate() error {
	switch {
	case o.step <= 0:
		return fmt.Errorf("the step %s is not positive", o.step)
	case !o.from.Before(o.until):
		return fmt.Errorf("the start %s is not before the end %s", o.from.Format(time.RFC3339), o.until.Format(time.RFC3339))
	}
	return nil
}

func sortedTimes(ts []time.Time) []time.Time {
	slices.SortFunc(ts, func(a, b time.Time) int { return a.Compare(b) })
	return ts
}

func countUpTo(ts []time.Time, at time.Time) int {
	return sort.Search(len(ts), func(i int) bool { return ts[i].After(at) })
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func writeHistory(w io.Writer, s state, o historyOptions) error {
	if err := o.validate(); err != nil {
		return err
	}
	var enrolled, anyCountry []time.Time
	byCountry := map[string][]time.Time{}
	for name, at := range s.Names {
		enrolled = append(enrolled, at)
		var first time.Time
		for code, seen := range s.Countries[name] {
			from := later(at, seen)
			byCountry[code] = append(byCountry[code], from)
			if first.IsZero() || from.Before(first) {
				first = from
			}
		}
		if !first.IsZero() {
			anyCountry = append(anyCountry, first)
		}
	}
	enrolled, anyCountry = sortedTimes(enrolled), sortedTimes(anyCountry)
	codes := make([]string, 0, len(byCountry))
	for code, ts := range byCountry {
		byCountry[code] = sortedTimes(ts)
		codes = append(codes, code)
	}
	slices.Sort(codes)
	var points []time.Time
	first := o.from.Truncate(o.step)
	if first.Before(o.from) {
		first = first.Add(o.step)
	}
	for at := first; at.Before(o.until); at = at.Add(o.step) {
		points = append(points, at)
	}
	totals := points
	if !o.totalsUntil.IsZero() {
		totals = points[:sort.Search(len(points), func(i int) bool { return !points[i].Before(o.totalsUntil) })]
	}
	out := &historyWriter{w: bufio.NewWriter(w)}
	base := formatLabels(o.labels)
	out.print("%s", registeredHelp)
	for _, at := range totals {
		out.print("arc_registered_phones%s %d %d\n", base, countUpTo(enrolled, at), at.Unix())
	}
	out.print("%s", byCountryHelp)
	for _, code := range codes {
		series := formatLabels(append(slices.Clone(o.labels), label{name: "country", value: code}))
		for _, at := range points {
			if n := countUpTo(byCountry[code], at); n > 0 {
				out.print("arc_registered_phones_by_country%s %d %d\n", series, n, at.Unix())
			}
		}
	}
	unknown := formatLabels(append(slices.Clone(o.labels), label{name: "country", value: unknownCountry}))
	for _, at := range points {
		out.print("arc_registered_phones_by_country%s %d %d\n", unknown, countUpTo(enrolled, at)-countUpTo(anyCountry, at), at.Unix())
	}
	out.print("%s", countedHelp)
	for _, at := range totals {
		out.print("arc_registered_phones_counted_timestamp_seconds%s %d %d\n", base, at.Unix(), at.Unix())
	}
	out.print("# EOF\n")
	if out.err == nil {
		out.err = out.w.Flush()
	}
	if out.err != nil {
		return fmt.Errorf("write the history: %w", out.err)
	}
	return nil
}

type historyWriter struct {
	w   *bufio.Writer
	err error
}

func (h *historyWriter) print(format string, args ...any) {
	if h.err == nil {
		_, h.err = fmt.Fprintf(h.w, format, args...)
	}
}

var labelValue = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

func formatLabels(ls []label) string {
	if len(ls) == 0 {
		return ""
	}
	sorted := slices.SortedFunc(slices.Values(ls), func(a, b label) int { return cmp.Compare(a.name, b.name) })
	parts := make([]string, len(sorted))
	for i, l := range sorted {
		parts[i] = fmt.Sprintf(`%s="%s"`, l.name, labelValue.Replace(l.value))
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func writeHistoryFile(path string, s state, o historyOptions) (err error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("create the history file %s: %w", path, err)
	}
	defer func() {
		if cerr := f.Close(); cerr != nil {
			err = errors.Join(err, fmt.Errorf("close the history file %s: %w", path, cerr))
		}
	}()
	return writeHistory(f, s, o)
}
