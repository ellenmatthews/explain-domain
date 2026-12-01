// Package check defines the Check interface, the Result every check produces,
// and a runner that executes checks independently of each other.
package check

import (
	"context"
	"time"

	"github.com/ellenmatthews/explain-domain/internal/target"
)

// Check is one passive lookup against a domain, such as its nameservers or its HTTP redirect chain.
type Check interface {
	// ID is a short stable identifier, such as "ns", used in JSON output and to look up the check's explanation text.
	ID() string
	// Run performs the lookup. It must honour ctx's deadline and report problems in the Result rather than panicking.
	Run(ctx context.Context, d target.Domain) Result
}

// Status says whether a check produced data. It is deliberately not a pass/fail verdict: passive lookups can only observe.
type Status string

const (
	StatusOK          Status = "ok"          // ran and produced data
	StatusSkipped     Status = "skipped"     // not applicable, e.g. no A record to look up
	StatusUnavailable Status = "unavailable" // couldn't run here, e.g. tool not installed
	StatusError       Status = "error"       // tried and failed, e.g. timeout
)

// Concept is the security idea a finding relates to: the FIPS 199 goals plus authenticity, and reconnaissance (the "probe" stage of an attack).
type Concept string

const (
	Availability    Concept = "availability"
	Integrity       Concept = "integrity"
	Confidentiality Concept = "confidentiality"
	Authenticity    Concept = "authenticity"
	Recon           Concept = "reconnaissance"
)

// Field is one labelled raw value shown under "Result". A label may repeat e.g. one "Nameserver" field per nameserver.
type Field struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

// Finding is one rule-based observation shown under "Meaning".
type Finding struct {
	Text    string  `json:"text"`
	Concept Concept `json:"concept,omitempty"`
}

// Result is everything a check found.
type Result struct {
	ID       string        `json:"id"`
	Title    string        `json:"title"`
	Short    string        `json:"-"` // label for the compact view, e.g. "NAMESERVERS"
	About    string        `json:"about"`
	Commands []string      `json:"commands,omitempty"` // equivalent manual commands, e.g. "dig NS example.com +short"
	Status   Status        `json:"status"`
	Values   []Field       `json:"values,omitempty"`
	Brief    []string      `json:"-"` // a few lines for the compact view; cells separated by tabs
	Data     any           `json:"data,omitempty"`
	Findings []Finding     `json:"findings,omitempty"`
	Err      string        `json:"error,omitempty"`
	Elapsed  time.Duration `json:"-"`
}
