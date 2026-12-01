// Package report renders check results for people (terminal, markdown) and
// machines (JSON).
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

const (
	ruleWidth = 60 // width of the section heading lines
	wrapWidth = 76 // prose wraps to fit an 80-column terminal
)

// Text writes a readable terminal report: one section per check, each with
// "What it is", "Result" and "Meaning", then the summary.
func Text(w io.Writer, d target.Domain, results []check.Result, summary []check.Finding) error {
	ew := &errWriter{w: w}
	ew.printf("explain-domain: %s\n", d)
	for _, r := range results {
		ew.printf("\n%s\n", heading(r.Title))
		writeAbout(ew, r)
		writeResult(ew, r)
		if len(r.Findings) > 0 {
			ew.printf("\nMeaning\n")
			for _, f := range r.Findings {
				ew.printf("%s\n", wrap(f.Text+conceptTag(f.Concept), "  • ", "    "))
			}
		}
	}
	if len(summary) > 0 {
		ew.printf("\n%s\n", heading(explain.SummaryTitle))
		for _, f := range summary {
			ew.printf("%s\n", wrap(f.Text+conceptTag(f.Concept), "  • ", "    "))
		}
	}
	return ew.err
}

func writeAbout(ew *errWriter, r check.Result) {
	if r.About == "" && len(r.Commands) == 0 {
		return
	}
	ew.printf("What it is\n")
	if r.About != "" {
		ew.printf("%s\n", wrap(r.About, "  ", "  "))
	}
	if len(r.Commands) > 0 {
		if r.About != "" {
			ew.printf("\n")
		}
		ew.printf("  Example usage:\n")
		for _, c := range r.Commands {
			ew.printf("    %s\n", c)
		}
	}
	ew.printf("\n")
}

// writeResult prints the raw values as a block, or a single "Result:" line
// when there's nothing to list, so failures and empty answers stay visible without taking up a whole section.
func writeResult(ew *errWriter, r check.Result) {
	if r.Status != check.StatusOK {
		msg := string(r.Status)
		if r.Err != "" {
			msg += " (" + r.Err + ")"
		}
		ew.printf("Result: %s\n", msg)
		return
	}
	if len(r.Values) == 0 {
		ew.printf("Result: nothing found\n")
		return
	}
	ew.printf("Result\n")
	tw := tabwriter.NewWriter(ew, 0, 0, 2, ' ', 0)
	for _, f := range r.Values {
		fmt.Fprintf(tw, "  %s\t%s\n", f.Label, f.Value)
	}
	tw.Flush()
}

func heading(title string) string {
	prefix := "── " + title + " "
	n := ruleWidth - len([]rune(prefix))
	if n < 3 {
		n = 3
	}
	return prefix + strings.Repeat("─", n)
}

// wrap word-wraps s to wrapWidth. The first line starts with first and the
// rest with rest, so bullets get a hanging indent. Newlines in s are kept.
func wrap(s, first, rest string) string {
	var b strings.Builder
	prefix := first
	for i, para := range strings.Split(s, "\n") {
		if i > 0 {
			b.WriteString("\n")
			prefix = rest
		}
		b.WriteString(prefix)
		width := len([]rune(prefix))
		for j, word := range strings.Fields(para) {
			n := len([]rune(word))
			if j > 0 && width+1+n > wrapWidth {
				b.WriteString("\n" + rest)
				width = len([]rune(rest))
			} else if j > 0 {
				b.WriteString(" ")
				width++
			}
			b.WriteString(word)
			width += n
		}
		prefix = rest
	}
	return b.String()
}

func conceptTag(c check.Concept) string {
	if c == "" {
		return ""
	}
	return " [" + string(c) + "]"
}

// errWriter remembers the first write error so rendering code can stay linear.
type errWriter struct {
	w   io.Writer
	err error
}

func (ew *errWriter) Write(p []byte) (int, error) {
	if ew.err != nil {
		return 0, ew.err
	}
	n, err := ew.w.Write(p)
	ew.err = err
	return n, err
}

func (ew *errWriter) printf(format string, args ...any) {
	fmt.Fprintf(ew, format, args...)
}
