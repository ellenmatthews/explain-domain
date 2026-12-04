package report

import (
	"io"
	"strings"
	"text/tabwriter"

	"github.com/ellenmatthews/explain-domain/internal/explain"
	"github.com/ellenmatthews/explain-domain/internal/summary"
)

// Compare writes the comparison table: one column per domain and one row
// per fact. A fact whose check didn't succeed shows as "not checked".
func Compare(w io.Writer, facts []summary.Facts) error {
	ew := &errWriter{w: w}
	ew.printf("%s\n\n", strings.ToUpper(explain.CompareTitle))

	tw := tabwriter.NewWriter(ew, 0, 0, 2, ' ', 0)
	cells := []string{""}
	for _, f := range facts {
		cells = append(cells, f.Domain)
	}
	writeRow(tw, cells)
	for _, row := range compareRows {
		cells := []string{row.label}
		for _, f := range facts {
			cells = append(cells, row.value(f))
		}
		writeRow(tw, cells)
	}
	tw.Flush()
	return ew.err
}

// writeRow writes cells as one tab-separated line. The last cell isn't
// followed by a tab, so tabwriter doesn't pad it with trailing spaces.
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
