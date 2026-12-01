package check

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/ellenmatthews/explain-domain/internal/lookup"
)

func addrRecords(t dnsmessage.Type, name string, addrs ...string) lookup.DNSResponse {
	var resp lookup.DNSResponse
	for _, a := range addrs {
		resp.Answers = append(resp.Answers, lookup.Record{Name: name, Type: t, Value: a})
	}
	return resp
}

func TestAddr(t *testing.T) {
	tests := []struct {
		name         string
		dns          stubDNS
		wantStatus   Status
		wantErr      string
		wantIPv4     []string
		wantIPv6     []string
		wantFindings []string
	}{
		{
			name: "IPv4 and IPv6",
			dns: stubDNS{answers: map[string]lookup.DNSResponse{
				"example.com A":    addrRecords(dnsmessage.TypeA, "example.com", "192.0.2.10"),
				"example.com AAAA": addrRecords(dnsmessage.TypeAAAA, "example.com", "2001:db8::10"),
			}},
			wantStatus:   StatusOK,
			wantIPv4:     []string{"192.0.2.10"},
			wantIPv6:     []string{"2001:db8::10"},
			wantFindings: []string{"both IPv4 and IPv6"},
		},
		{
			name: "IPv4 only, several addresses, sorted",
			dns: stubDNS{answers: map[string]lookup.DNSResponse{
				"example.com A": addrRecords(dnsmessage.TypeA, "example.com", "198.51.100.2", "192.0.2.20", "192.0.2.3"),
			}},
			wantStatus:   StatusOK,
			wantIPv4:     []string{"192.0.2.3", "192.0.2.20", "198.51.100.2"},
			wantFindings: []string{"only reachable over IPv4", "There are 3 IPv4 addresses"},
		},
		{
			name: "follows a CNAME chain",
			dns: stubDNS{answers: map[string]lookup.DNSResponse{
				"example.com A": {Answers: []lookup.Record{
					{Name: "example.com", Type: dnsmessage.TypeCNAME, Value: "example.net"},
					{Name: "example.net", Type: dnsmessage.TypeA, Value: "203.0.113.5"},
				}},
			}},
			wantStatus: StatusOK,
			wantIPv4:   []string{"203.0.113.5"},
		},
		{
			name: "private address published",
			dns: stubDNS{answers: map[string]lookup.DNSResponse{
				"example.com A": addrRecords(dnsmessage.TypeA, "example.com", "10.0.0.5"),
			}},
			wantStatus:   StatusOK,
			wantIPv4:     []string{"10.0.0.5"},
			wantFindings: []string{"only reachable over IPv4", "10.0.0.5 is a private address"},
		},
		{
			name:         "no addresses",
			dns:          stubDNS{},
			wantStatus:   StatusOK,
			wantFindings: []string{"no addresses"},
		},
		{
			name: "domain doesn't exist",
			dns: stubDNS{answers: map[string]lookup.DNSResponse{
				"example.com A": {RCode: dnsmessage.RCodeNameError},
			}},
			wantStatus: StatusError,
			wantErr:    "NXDOMAIN",
		},
		{
			name:       "resolver unreachable",
			dns:        stubDNS{err: errors.New("i/o timeout")},
			wantStatus: StatusError,
			wantErr:    "i/o timeout",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := NewAddr(tt.dns).Run(context.Background(), "example.com")

			if r.Status != tt.wantStatus || !strings.Contains(r.Err, tt.wantErr) {
				t.Fatalf("status %q error %q, want %q with error containing %q", r.Status, r.Err, tt.wantStatus, tt.wantErr)
			}
			if !slices.Equal(r.Commands, []string{"dig A example.com +short", "dig AAAA example.com +short"}) {
				t.Errorf("commands = %v", r.Commands)
			}
			if tt.wantStatus != StatusOK {
				return
			}
			data := r.Data.(AddrData)
			if !slices.Equal(data.IPv4, tt.wantIPv4) || !slices.Equal(data.IPv6, tt.wantIPv6) {
				t.Errorf("got IPv4 %v IPv6 %v, want %v %v", data.IPv4, data.IPv6, tt.wantIPv4, tt.wantIPv6)
			}
			var findings []string
			for _, f := range r.Findings {
				findings = append(findings, f.Text)
			}
			containsInOrder(t, "findings", findings, tt.wantFindings)
			if len(tt.wantFindings) == 0 && len(findings) > 1 {
				t.Errorf("findings = %q, want at most the IPv4-only note", findings)
			}
		})
	}
}
