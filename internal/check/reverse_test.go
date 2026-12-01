package check

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/ellenmatthews/explain-domain/internal/lookup"
)

func ptrRecords(reverse string, names ...string) lookup.DNSResponse {
	var resp lookup.DNSResponse
	for _, n := range names {
		resp.Answers = append(resp.Answers, lookup.Record{Name: reverse, Type: dnsmessage.TypePTR, Value: n})
	}
	return resp
}

func TestReverseName(t *testing.T) {
	if got := reverseName(netip.MustParseAddr("192.0.2.10")); got != "10.2.0.192.in-addr.arpa" {
		t.Errorf("reverseName = %q, want 10.2.0.192.in-addr.arpa", got)
	}
}

func TestReverse(t *testing.T) {
	tests := []struct {
		name         string
		answers      map[string]lookup.DNSResponse
		wantStatus   Status
		wantErr      string
		wantCommands []string
		wantValues   []string // "label: value" substrings, in order
		wantFindings []string
	}{
		{
			name: "points back, inside the domain",
			answers: map[string]lookup.DNSResponse{
				"example.com A":               addrRecords(dnsmessage.TypeA, "example.com", "192.0.2.10"),
				"10.2.0.192.in-addr.arpa PTR": ptrRecords("10.2.0.192.in-addr.arpa", "web.example.com"),
				"web.example.com A":           addrRecords(dnsmessage.TypeA, "web.example.com", "192.0.2.10"),
			},
			wantStatus:   StatusOK,
			wantCommands: []string{"dig -x 192.0.2.10 +short", "dig A web.example.com +short"},
			wantValues:   []string{"192.0.2.10: → web.example.com  (points back)"},
			wantFindings: []string{
				"web.example.com points back to 192.0.2.10",
				"inside example.com itself",
				"Reverse names are public",
			},
		},
		{
			name: "doesn't point back",
			answers: map[string]lookup.DNSResponse{
				"example.com A":               addrRecords(dnsmessage.TypeA, "example.com", "192.0.2.10"),
				"10.2.0.192.in-addr.arpa PTR": ptrRecords("10.2.0.192.in-addr.arpa", "host.example.net"),
				"host.example.net A":          addrRecords(dnsmessage.TypeA, "host.example.net", "198.51.100.1"),
			},
			wantStatus:   StatusOK,
			wantValues:   []string{"192.0.2.10: → host.example.net  (doesn't point back)"},
			wantFindings: []string{"doesn't point back", "Reverse names are public"},
		},
		{
			name: "reverse name doesn't exist going forwards",
			answers: map[string]lookup.DNSResponse{
				"example.com A":               addrRecords(dnsmessage.TypeA, "example.com", "192.0.2.10"),
				"10.2.0.192.in-addr.arpa PTR": ptrRecords("10.2.0.192.in-addr.arpa", "gone.example.net"),
				"gone.example.net A":          {RCode: dnsmessage.RCodeNameError},
			},
			wantStatus: StatusOK,
			wantValues: []string{"(doesn't point back)"},
		},
		{
			name: "no PTR record",
			answers: map[string]lookup.DNSResponse{
				"example.com A": addrRecords(dnsmessage.TypeA, "example.com", "203.0.113.5"),
			},
			wantStatus:   StatusOK,
			wantCommands: []string{"dig -x 203.0.113.5 +short"},
			wantValues:   []string{"203.0.113.5: no PTR record"},
			wantFindings: []string{"203.0.113.5 has no reverse DNS name"},
		},
		{
			name: "several addresses, each looked up",
			answers: map[string]lookup.DNSResponse{
				"example.com A":               addrRecords(dnsmessage.TypeA, "example.com", "192.0.2.10", "192.0.2.11"),
				"10.2.0.192.in-addr.arpa PTR": ptrRecords("10.2.0.192.in-addr.arpa", "a.example.com"),
				"a.example.com A":             addrRecords(dnsmessage.TypeA, "a.example.com", "192.0.2.10"),
			},
			wantStatus: StatusOK,
			wantValues: []string{"192.0.2.10: → a.example.com  (points back)", "192.0.2.11: no PTR record"},
		},
		{
			name:       "no IPv4 address",
			answers:    map[string]lookup.DNSResponse{},
			wantStatus: StatusSkipped,
			wantErr:    "no IPv4 address",
		},
		{
			name: "domain doesn't exist",
			answers: map[string]lookup.DNSResponse{
				"example.com A": {RCode: dnsmessage.RCodeNameError},
			},
			wantStatus: StatusError,
			wantErr:    "NXDOMAIN",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := NewReverse(stubDNS{answers: tt.answers}).Run(context.Background(), "example.com")
			if r.Status != tt.wantStatus || !strings.Contains(r.Err, tt.wantErr) {
				t.Fatalf("status %q error %q, want %q with error containing %q", r.Status, r.Err, tt.wantStatus, tt.wantErr)
			}
			if tt.wantCommands != nil && !slices.Equal(r.Commands, tt.wantCommands) {
				t.Errorf("commands = %v, want %v", r.Commands, tt.wantCommands)
			}
			var values, findings []string
			for _, f := range r.Values {
				values = append(values, f.Label+": "+f.Value)
			}
			for _, f := range r.Findings {
				findings = append(findings, f.Text)
			}
			containsInOrder(t, "values", values, tt.wantValues)
			containsInOrder(t, "findings", findings, tt.wantFindings)
		})
	}
}

func TestReverseResolverError(t *testing.T) {
	r := NewReverse(stubDNS{err: errors.New("i/o timeout")}).Run(context.Background(), "example.com")
	if r.Status != StatusError || !strings.Contains(r.Err, "i/o timeout") {
		t.Errorf("status %q error %q, want an error mentioning the timeout", r.Status, r.Err)
	}
}
