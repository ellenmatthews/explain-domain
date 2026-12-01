package report

import (
	"encoding/json"
	"io"
	"time"

	"github.com/ellenmatthews/explain-domain/internal/check"
	"github.com/ellenmatthews/explain-domain/internal/target"
)

// jsonReport is the shape of --json output.
type jsonReport struct {
	Domain    string          `json:"domain"`
	Generated time.Time       `json:"generated"`
	Checks    []check.Result  `json:"checks"`
	Summary   []check.Finding `json:"summary"`
}

// JSON writes the results as indented JSON. Each check's "data" holds its
// typed result, e.g. the NS check's zone, nameservers and operators.
func JSON(w io.Writer, d target.Domain, results []check.Result, summary []check.Finding, generated time.Time) error {
	if results == nil {
		results = []check.Result{}
	}
	if summary == nil {
		summary = []check.Finding{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false) // keep "→" and "<" readable
	return enc.Encode(jsonReport{Domain: string(d), Generated: generated.UTC(), Checks: results, Summary: summary})
}
