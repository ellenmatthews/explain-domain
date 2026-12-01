package report

import (
	"strings"
	"testing"

	"github.com/ellenmatthews/explain-domain/internal/check"
)

func TestCompact(t *testing.T) {
	results := []check.Result{
		{
			ID: "ns", Short: "NAMESERVERS", Status: check.StatusOK,
			Brief: []string{
				"ns1.example.com\texample.com, self-hosted",
				"auth.dns.example.net\texample.net",
			},
		},
		{
			ID: "http", Short: "HTTP", Status: check.StatusOK,
			Brief: []string{
				"https://example.com/\t302 → https://www.example.com/  server: BigIP",
				"https://www.example.com/\t200  Cloudflare (CDN)  HSTS 182d",
			},
		},
		{ID: "dnssec", Short: "DNSSEC", Status: check.StatusOK, Brief: []string{"not signed"}},
		{ID: "cname", Short: "CNAME", Status: check.StatusOK},
		{ID: "traceroute", Short: "ROUTE", Status: check.StatusUnavailable, Err: "traceroute isn't installed"},
	}
	summary := []check.Finding{
		{Text: "DNS is run by example.com and example.net (2 separate organisations), and isn't signed with DNSSEC.", Concept: check.Availability},
	}

	var b strings.Builder
	if err := Compact(&b, "example.com", results, summary); err != nil {
		t.Fatal(err)
	}
	compareWithFile(t, "compact_output.txt", b.String())
}
