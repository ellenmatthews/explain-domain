package report

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/ellenmatthews/explain-domain/internal/check"
	"github.com/ellenmatthews/explain-domain/internal/explain"
	"github.com/ellenmatthews/explain-domain/internal/target"
)

// Markdown writes a report for saving with --out: the summary first, then
// every check in full, like --explain.
func Markdown(w io.Writer, d target.Domain, results []check.Result, summary []check.Finding, generated time.Time) error {
	ew := &errWriter{w: w}
	ew.printf("# explain-domain: %s\n\n", d)
	ew.printf("_Generated %s. Passive, public lookups only._\n", generated.UTC().Format("2006-01-02 15:04 MST"))

	if len(summary) > 0 {
		ew.printf("\n## %s\n\n", explain.SummaryTitle)
		for _, f := range summary {
			ew.printf("- %s\n", markdownFinding(f))
		}
	}

	for _, r := range results {
		ew.printf("\n## %s\n\n", r.Title)
		if r.About != "" {
			ew.printf("%s\n\n", r.About)
		}
		if len(r.Commands) > 0 {
			ew.printf("```\n%s\n```\n\n", strings.Join(r.Commands, "\n"))
		}
		switch {
		case r.Status != check.StatusOK:
			msg := string(r.Status)
			if r.Err != "" {
				msg += " (" + r.Err + ")"
			}
			ew.printf("**Result:** %s\n", msg)
		case len(r.Values) == 0:
			ew.printf("**Result:** nothing found\n")
		default:
			// A code block keeps the columns lined up and needs no escaping.
			ew.printf("**Result**\n\n```\n")
			tw := tabwriter.NewWriter(ew, 0, 0, 2, ' ', 0)
			for _, f := range r.Values {
				fmt.Fprintf(tw, "%s\t%s\n", f.Label, f.Value)
			}
			tw.Flush()
			ew.printf("```\n")
		}
		if len(r.Findings) > 0 {
			ew.printf("\n**Meaning**\n\n")
			for _, f := range r.Findings {
				ew.printf("- %s\n", markdownFinding(f))
			}
		}
	}
	return ew.err
}

func markdownFinding(f check.Finding) string {
	if f.Concept == "" {
		return f.Text
	}
	return fmt.Sprintf("%s _(%s)_", f.Text, f.Concept)
}
