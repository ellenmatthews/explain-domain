package check

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/ellenmatthews/explain-domain/internal/lookup"
	"github.com/ellenmatthews/explain-domain/internal/providers"
	"github.com/ellenmatthews/explain-domain/internal/target"
)

// chain builds an A answer where name is aliased through each target in turn before reaching addrs.
func chain(name string, targets []string, addrs ...string) lookup.DNSResponse {
	var resp lookup.DNSResponse
	current := name
	for _, t := range targets {
		resp.Answers = append(resp.Answers, lookup.Record{Name: current, Type: dnsmessage.TypeCNAME, Value: t})
		current = t
	}
	for _, a := range addrs {
		resp.Answers = append(resp.Answers, lookup.Record{Name: current, Type: dnsmessage.TypeA, Value: a})
	}
	return resp
}

func TestCNAME(t *testing.T) {
	tests := []struct {
		name          string
		domain        target.Domain
		answers       map[string]lookup.DNSResponse
		wantCommands  []string
		wantValues    []string // "label: value" substrings, in order
		wantDifferent bool
		wantFindings  []string
	}{
		{
			name:   "bare on own network, www through a CDN",
			domain: "example.com",
			answers: map[string]lookup.DNSResponse{
				"example.com A":     chain("example.com", nil, "192.0.2.10"),
				"www.example.com A": chain("www.example.com", []string{"www.example.com.cdn.cloudflare.net"}, "203.0.113.1", "203.0.113.2"),
			},
			wantCommands: []string{"dig CNAME example.com +short", "dig CNAME www.example.com +short"},
			wantValues: []string{
				"example.com: no CNAME",
				"www.example.com: → www.example.com.cdn.cloudflare.net  (Cloudflare, CDN)",
			},
			wantDifferent: true,
			wantFindings: []string{
				"set up differently: example.com points straight at an IP address, while www.example.com goes through Cloudflare",
				"www.example.com is served through Cloudflare's CDN",
				"bare domain can't be an alias itself",
			},
		},
		{
			name:   "www is an alias for the bare domain",
			domain: "example.com",
			answers: map[string]lookup.DNSResponse{
				"example.com A":     chain("example.com", nil, "192.0.2.10"),
				"www.example.com A": chain("www.example.com", []string{"example.com"}, "192.0.2.10"),
			},
			wantValues:   []string{"example.com: no CNAME", "www.example.com: → example.com"},
			wantFindings: []string{"www.example.com is an alias for example.com"},
		},
		{
			name:   "both point at the same addresses",
			domain: "example.com",
			answers: map[string]lookup.DNSResponse{
				"example.com A":     chain("example.com", nil, "192.0.2.11", "192.0.2.10"),
				"www.example.com A": chain("www.example.com", nil, "192.0.2.10", "192.0.2.11"),
			},
			wantFindings: []string{"set up the same way"},
		},
		{
			name:   "different addresses, no aliases",
			domain: "example.com",
			answers: map[string]lookup.DNSResponse{
				"example.com A":     chain("example.com", nil, "192.0.2.10"),
				"www.example.com A": chain("www.example.com", nil, "198.51.100.10"),
			},
			wantDifferent: true,
			wantFindings:  []string{"set up differently"},
		},
		{
			name:   "multi-hop chain to an unknown host",
			domain: "example.com",
			answers: map[string]lookup.DNSResponse{
				"example.com A":     chain("example.com", nil, "192.0.2.10"),
				"www.example.com A": chain("www.example.com", []string{"edge.example.net", "pop1.example.org"}, "198.51.100.10"),
			},
			wantValues:    []string{"www.example.com: → edge.example.net → pop1.example.org"},
			wantDifferent: true,
			wantFindings:  []string{"while www.example.com is an alias for pop1.example.org", "bare domain can't be an alias"},
		},
		{
			name:   "www input compares with the bare domain",
			domain: "www.example.com",
			answers: map[string]lookup.DNSResponse{
				"example.com A":     chain("example.com", nil, "192.0.2.10"),
				"www.example.com A": chain("www.example.com", []string{"example.com"}, "192.0.2.10"),
			},
			wantCommands: []string{"dig CNAME example.com +short", "dig CNAME www.example.com +short"},
			wantFindings: []string{"www.example.com is an alias for example.com"},
		},
		{
			name:   "www doesn't exist",
			domain: "example.com",
			answers: map[string]lookup.DNSResponse{
				"example.com A":     chain("example.com", nil, "192.0.2.10"),
				"www.example.com A": {RCode: dnsmessage.RCodeNameError},
			},
			wantValues:   []string{"www.example.com: doesn't resolve"},
			wantFindings: []string{"www.example.com has no address"},
		},
		{
			name:   "CNAME loop stops",
			domain: "example.com",
			answers: map[string]lookup.DNSResponse{
				"example.com A": chain("example.com", nil, "192.0.2.10"),
				"www.example.com A": {Answers: []lookup.Record{
					{Name: "www.example.com", Type: dnsmessage.TypeCNAME, Value: "a.example.net"},
					{Name: "a.example.net", Type: dnsmessage.TypeCNAME, Value: "www.example.com"},
				}},
			},
			wantDifferent: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := NewCNAME(stubDNS{answers: tt.answers}, providers.Default()).Run(context.Background(), tt.domain)
			if r.Status != StatusOK {
				t.Fatalf("status %q error %q, want ok", r.Status, r.Err)
			}
			if tt.wantCommands != nil && !slices.Equal(r.Commands, tt.wantCommands) {
				t.Errorf("commands = %v, want %v", r.Commands, tt.wantCommands)
			}
			var values []string
			for _, f := range r.Values {
				values = append(values, f.Label+": "+f.Value)
			}
			containsInOrder(t, "values", values, tt.wantValues)
			if got := r.Data.(CNAMEData).Different; got != tt.wantDifferent {
				t.Errorf("different = %v, want %v", got, tt.wantDifferent)
			}
			var findings []string
			for _, f := range r.Findings {
				findings = append(findings, f.Text)
			}
			containsInOrder(t, "findings", findings, tt.wantFindings)
		})
	}
}

func TestCNAMEResolverError(t *testing.T) {
	r := NewCNAME(stubDNS{err: errors.New("i/o timeout")}, providers.Default()).Run(context.Background(), "example.com")
	if r.Status != StatusError || !strings.Contains(r.Err, "i/o timeout") {
		t.Errorf("status %q error %q, want an error mentioning the timeout", r.Status, r.Err)
	}
}
