package report

import (
	"io"
	"strings"
	"text/tabwriter"

	"github.com/ellenmatthews/explain-domain/internal/explain"
	"github.com/ellenmatthews/explain-domain/internal/summary"
)

// compareCellWidth is the widest a value gets before it wraps onto another
// line in its column. It keeps a table of three domains inside a 120-column
// terminal, so one long value (usually the route) can't push the other
// columns off the edge.
const compareCellWidth = 32

// Compare writes the comparison table: one column per domain and one row
// per fact. A fact whose check didn't succeed shows as "not checked".
func Compare(w io.Writer, facts []summary.Facts) error {
	ew := &errWriter{w: w}
	ew.printf("%s\n\n", strings.ToUpper(explain.CompareTitle))

	// Rows go through tabwriter into a buffer first, so the padding after an
	// empty last cell (on a line where only an earlier value wraps) can be
	// trimmed once the columns are aligned.
	var table strings.Builder
	tw := tabwriter.NewWriter(&table, 0, 0, 2, ' ', 0)
	cells := []string{""}
	for _, f := range facts {
		cells = append(cells, f.Domain)
	}
	writeRow(tw, cells)
	for _, row := range compareRows {
		values := make([][]string, len(facts))
		lines := 1
		for i, f := range facts {
			values[i] = wrapCell(row.value(f), compareCellWidth)
			lines = max(lines, len(values[i]))
		}
		// A wrapped value carries on in the same column on the next line,
		// with the label only on the first.
		for l := range lines {
			cells := []string{""}
			if l == 0 {
				cells[0] = row.label
			}
			for _, v := range values {
				cell := ""
				if l < len(v) {
					cell = v[l]
				}
				cells = append(cells, cell)
			}
			writeRow(tw, cells)
		}
	}
	tw.Flush()
	for _, line := range strings.SplitAfter(table.String(), "\n") {
		if line != "" {
			ew.printf("%s\n", strings.TrimRight(line, " \n"))
		}
	}
	return ew.err
}

// wrapCell splits s into lines of at most width runes, breaking between
// words. A single word longer than width gets a line to itself.
func wrapCell(s string, width int) []string {
	var lines []string
	line := ""
	for _, word := range strings.Fields(s) {
		switch {
		case line == "":
			line = word
		case len([]rune(line))+1+len([]rune(word)) > width:
			lines = append(lines, line)
			line = word
		default:
			line += " " + word
		}
	}
	return append(lines, line)
}

// writeRow writes cells as one tab-separated line.
func writeRow(w io.Writer, cells []string) {
	io.WriteString(w, strings.Join(cells, "\t")+"\n")
}

type compareRow struct {
	label string
	value func(summary.Facts) string
}

var compareRows = []compareRow{
	{explain.CompareRowDNS, func(f summary.Facts) string {
		if f.DNS == nil {
			return explain.CompareNotChecked
		}
		return listed(strings.Join(f.DNS.Operators, ", "))
	}},
	{explain.CompareRowDNSSEC, func(f summary.Facts) string {
		if f.Signed == nil {
			return explain.CompareNotChecked
		}
		return explain.CompareSigned(*f.Signed)
	}},
	{explain.CompareRowIPv6, func(f summary.Facts) string {
		if f.IPv6 == nil {
			return explain.CompareNotChecked
		}
		return explain.CompareIPv6(*f.IPv6)
	}},
	{explain.CompareRowHosting, func(f summary.Facts) string {
		if f.Hosting == nil {
			return explain.CompareNotChecked
		}
		return explain.CompareHosting(f.Hosting.Holder, f.Hosting.OwnNetwork)
	}},
	{explain.CompareRowWWW, func(f summary.Facts) string {
		if f.WWW == nil {
			return explain.CompareNotChecked
		}
		return explain.CompareWWW(string(f.WWW.Setup), f.WWW.Provider, f.WWW.OriginExposed)
	}},
	{explain.CompareRowHTTPS, func(f summary.Facts) string {
		if f.HTTPS == nil {
			return explain.CompareNotChecked
		}
		return f.HTTPS.FinalURL
	}},
	{explain.CompareRowHSTS, func(f summary.Facts) string {
		if f.HTTPS == nil {
			return explain.CompareNotChecked
		}
		return explain.CompareHSTS(f.HTTPS.HSTSDays)
	}},
	{explain.CompareRowRegistrar, func(f summary.Facts) string {
		if f.Registration == nil {
			return explain.CompareNotChecked
		}
		return listed(f.Registration.Registrar)
	}},
	{explain.CompareRowExpires, func(f summary.Facts) string {
		if f.Registration == nil {
			return explain.CompareNotChecked
		}
		return listed(f.Registration.Expires)
	}},
	{explain.CompareRowLocked, func(f summary.Facts) string {
		if f.Registration == nil {
			return explain.CompareNotChecked
		}
		return explain.CompareLocked(f.Registration.Locked)
	}},
	{explain.CompareRowContacts, func(f summary.Facts) string {
		if f.Registration == nil {
			return explain.CompareNotChecked
		}
		return string(f.Registration.Contacts)
	}},
	{explain.CompareRowRoute, func(f summary.Facts) string {
		if f.Route == nil {
			return explain.CompareNotChecked
		}
		return explain.CompareRoute(f.Route.Hops, f.Route.Path, f.Route.Reached)
	}},
}

// listed returns s, or "not listed" when the check ran but found nothing.
func listed(s string) string {
	if s == "" {
		return explain.CompareNotListed
	}
	return s
}
