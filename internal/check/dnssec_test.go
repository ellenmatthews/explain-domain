package check

import (
	"context"
	"errors"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/ellenmatthews/explain-domain/internal/lookup"
	"github.com/ellenmatthews/explain-domain/internal/target"
)

func dsRecord(zone, hexData string) lookup.Record {
	return lookup.Record{Name: zone, Type: lookup.TypeDS, Value: hexData}
}

func TestDNSSEC(t *testing.T) {
	tests := []struct {
		name         string
		domain       target.Domain
		answers      map[string]lookup.DNSResponse
		wantSigned   bool
		wantValues   []string
		wantFindings []string
	}{
		{
			name:   "signed with ECDSA and SHA-256",
			domain: "example.com",
			answers: map[string]lookup.DNSResponse{
				// key tag 12345 (0x3039), algorithm 13, digest type 2
				"example.com DS": {Answers: []lookup.Record{dsRecord("example.com", "30390d02abcdef")}},
			},
			wantSigned:   true,
			wantValues:   []string{"key 12345, ECDSA P-256, SHA-256 digest"},
			wantFindings: []string{"A DS record for example.com is published in the com zone"},
		},
		{
			name:   "SHA-1 digest is flagged",
			domain: "example.com",
			answers: map[string]lookup.DNSResponse{
				"example.com DS": {Answers: []lookup.Record{
					dsRecord("example.com", "30390801abcdef"),
					dsRecord("example.com", "30390802abcdef"),
				}},
			},
			wantSigned:   true,
			wantValues:   []string{"key 12345, RSA/SHA-256, SHA-1 digest", "key 12345, RSA/SHA-256, SHA-256 digest"},
			wantFindings: []string{"is published", "SHA-1 digest"},
		},
		{
			name:   "unknown algorithm numbers are shown as numbers",
			domain: "example.com",
			answers: map[string]lookup.DNSResponse{
				"example.com DS": {Answers: []lookup.Record{dsRecord("example.com", "00016309abcdef")}},
			},
			wantSigned: true,
			wantValues: []string{"key 1, type 99, type 9 digest"},
		},
		{
			name:         "unsigned",
			domain:       "example.com",
			answers:      map[string]lookup.DNSResponse{},
			wantFindings: []string{"No DS record is published, so resolvers can't verify example.com"},
		},
		{
			name:   "subdomain checks the registered domain",
			domain: "www.example.co.uk",
			answers: map[string]lookup.DNSResponse{
				"example.co.uk DS": {Answers: []lookup.Record{dsRecord("example.co.uk", "30390d02abcdef")}},
			},
			wantSigned:   true,
			wantFindings: []string{"published in the co.uk zone"},
		},
		{
			name:   "malformed record is skipped",
			domain: "example.com",
			answers: map[string]lookup.DNSResponse{
				"example.com DS": {Answers: []lookup.Record{dsRecord("example.com", "3039")}},
			},
			wantFindings: []string{"No DS record"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := NewDNSSEC(stubDNS{answers: tt.answers}).Run(context.Background(), tt.domain)
			if r.Status != StatusOK {
				t.Fatalf("status %q error %q, want ok", r.Status, r.Err)
			}
			if got := r.Data.(DNSSECData).Signed; got != tt.wantSigned {
				t.Errorf("signed = %v, want %v", got, tt.wantSigned)
			}
			var values, findings []string
			for _, f := range r.Values {
				values = append(values, f.Value)
			}
			for _, f := range r.Findings {
				findings = append(findings, f.Text)
			}
			containsInOrder(t, "values", values, tt.wantValues)
			containsInOrder(t, "findings", findings, tt.wantFindings)
		})
	}
}

func TestDNSSECErrors(t *testing.T) {
	tests := []struct {
		name    string
		dns     stubDNS
		wantErr string
	}{
		{"resolver unreachable", stubDNS{err: errors.New("i/o timeout")}, "i/o timeout"},
		{"domain doesn't exist", stubDNS{answers: map[string]lookup.DNSResponse{
			"example.com DS": {RCode: dnsmessage.RCodeNameError},
		}}, "NXDOMAIN"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := NewDNSSEC(tt.dns).Run(context.Background(), "example.com")
			if r.Status != StatusError || !strings.Contains(r.Err, tt.wantErr) {
				t.Errorf("status %q error %q, want error containing %q", r.Status, r.Err, tt.wantErr)
			}
		})
	}
}
