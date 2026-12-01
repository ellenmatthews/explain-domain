package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ellenmatthews/explain-domain/internal/check"
)

var reportTime = time.Date(2026, 12, 1, 14, 3, 0, 0, time.UTC)

// sampleResults is a made-up run with one of each kind of result.
func sampleResults() ([]check.Result, []check.Finding) {
	results := []check.Result{
		{
			ID: "dnssec", Title: "DNSSEC (DS)", About: "DNSSEC adds digital signatures to DNS records.",
			Commands: []string{"dig DS example.com +short"},
			Status:   check.StatusOK,
			Values:   []check.Field{{Label: "DS", Value: "key 12345, ECDSA P-256, SHA-256 digest"}},
			Data:     map[string]any{"zone": "example.com", "signed": true},
			Findings: []check.Finding{{Text: "A DS record for example.com is published in the com zone.", Concept: check.Authenticity}},
		},
		{
			ID: "http", Title: "Web server (HTTP)", Status: check.StatusOK,
			Values: []check.Field{
				{Label: "https://example.com/", Value: "HTTP/2.0 301 Moved Permanently → https://www.example.com/"},
				{Label: "  server", Value: "example-server"},
			},
		},
		{ID: "cname", Title: "Aliases (CNAME)", Status: check.StatusOK},
		{ID: "traceroute", Title: "Route (traceroute)", Status: check.StatusUnavailable, Err: "traceroute isn't installed"},
	}
	summary := []check.Finding{
		{Text: "DNS is run by example.net, and is signed with DNSSEC.", Concept: check.Availability},
		{Text: "Not checked: Route (traceroute) (unavailable)."},
	}
	return results, summary
}

func TestJSON(t *testing.T) {
	results, summary := sampleResults()
	var b strings.Builder
	if err := JSON(&b, "example.com", results, summary, reportTime); err != nil {
		t.Fatal(err)
	}
	compareWithFile(t, "json_output.json", b.String())

	var parsed map[string]any
	if err := json.Unmarshal([]byte(b.String()), &parsed); err != nil {
		t.Fatalf("output isn't valid JSON: %v", err)
	}
}

func TestJSONEmpty(t *testing.T) {
	var b strings.Builder
	if err := JSON(&b, "example.com", nil, nil, reportTime); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `"checks": []`) || !strings.Contains(b.String(), `"summary": []`) {
		t.Errorf("empty lists should be [] rather than null:\n%s", b.String())
	}
}

func TestMarkdown(t *testing.T) {
	results, summary := sampleResults()
	var b strings.Builder
	if err := Markdown(&b, "example.com", results, summary, reportTime); err != nil {
		t.Fatal(err)
	}
	compareWithFile(t, "markdown_output.md", b.String())
}
