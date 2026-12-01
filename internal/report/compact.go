package report

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/ellenmatthews/explain-domain/internal/check"
	"github.com/ellenmatthews/explain-domain/internal/explain"
	"github.com/ellenmatthews/explain-domain/internal/target"
)

// Compact writes the default terminal report: one block per check with its
// label in a left column and only the key results, then the summary. Run
// with --explain for the full version from Text.
func Compact(w io.Writer, d target.Domain, results []check.Result, summary []check.Finding) error {
	ew := &errWriter{w: w}
	ew.printf("explain-domain: %s\n\n", d)

	width := 0
	for _, r := range results {
		width = max(width, len([]rune(r.Short)))
	}
	width += 2

	for _, r := range results {
		lines := r.Brief
		switch {
		case r.Status != check.StatusOK:
			msg := string(r.Status)
			if r.Err != "" {
				msg += " (" + r.Err + ")"
			}
			lines = []string{msg}
		case len(lines) == 0:
			lines = []string{"nothing found"}
		}
		// Each check's columns are aligned within its own block, so one
		// long value doesn't push every other check across.
		tw := tabwriter.NewWriter(ew, 0, 0, 2, ' ', 0)
		for i, line := range lines {
			label := ""
			if i == 0 {
				label = r.Short
			}
			fmt.Fprintf(tw, "%-*s%s\n", width, label, line)
		}
		tw.Flush()
	}

	if len(summary) > 0 {
		ew.printf("\n%s\n", strings.ToUpper(explain.SummaryTitle))
		for _, f := range summary {
			ew.printf("%s\n", wrap(f.Text+conceptTag(f.Concept), "  • ", "    "))
		}
	}
	return ew.err
}
