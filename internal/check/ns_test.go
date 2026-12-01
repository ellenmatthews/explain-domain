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

// stubDNS answers from a fixed table keyed by name and type. Anything not in
// the table gets an empty NOERROR reply, like a real name with no such records.
type stubDNS struct {
	answers map[string]lookup.DNSResponse // key: "name TYPE", e.g. "example.com NS"
	err     error
}

func (s stubDNS) Lookup(_ context.Context, name string, t dnsmessage.Type) (lookup.DNSResponse, error) {
	if s.err != nil {
		return lookup.DNSResponse{}, s.err
	}
	return s.answers[name+" "+typeName(t)], nil
}

// typeName gives a record type's short name, e.g. "NS". dnsmessage doesn't know DS, so it's named here.
func typeName(t dnsmessage.Type) string {
	if t == lookup.TypeDS {
		return "DS"
	}
	return strings.TrimPrefix(t.String(), "Type")
}

func nsRecords(zone string, hosts ...string) lookup.DNSResponse {
	var resp lookup.DNSResponse
	for _, h := range hosts {
		resp.Answers = append(resp.Answers, lookup.Record{Name: zone, Type: dnsmessage.TypeNS, Value: h})
	}
	return resp
}

func TestNS(t *testing.T) {
	tests := []struct {
		name          string
		domain        target.Domain
		dns           stubDNS
		wantStatus    Status
		wantErr       string
		wantZone      string
		wantOperators []string
		wantValues    []string // substrings, in order
		wantFindings  []string // substrings, in order
	}{
		{
			name:   "own servers plus another organisation",
			domain: "example.com",
			dns: stubDNS{answers: map[string]lookup.DNSResponse{
				"example.com NS": nsRecords("example.com", "ns2.example.com", "ns1.example.com", "auth.dns.example.ac.uk"),
			}},
			wantStatus:    StatusOK,
			wantZone:      "example.com",
			wantOperators: []string{"example.com", "example.ac.uk"},
			wantValues: []string{
				"ns1.example.com  (example.com, self-hosted)",
				"ns2.example.com  (example.com, self-hosted)",
				"auth.dns.example.ac.uk  (example.ac.uk)",
			},
			wantFindings: []string{"2 separate organisations (example.com, example.ac.uk)"},
		},
		{
			name:   "one managed provider across several TLDs",
			domain: "example.com",
			dns: stubDNS{answers: map[string]lookup.DNSResponse{
				"example.com NS": nsRecords("example.com", "ns-1.awsdns-01.com", "ns-2.awsdns-02.net", "ns-3.awsdns-03.org", "ns-4.awsdns-04.co.uk"),
			}},
			wantStatus:    StatusOK,
			wantZone:      "example.com",
			wantOperators: []string{"Amazon Route 53"},
			wantValues:    []string{"ns-1.awsdns-01.com  (Amazon Route 53)"},
			wantFindings:  []string{"All the nameservers appear to be run by Amazon Route 53"},
		},
		{
			name:   "single nameserver",
			domain: "example.com",
			dns: stubDNS{answers: map[string]lookup.DNSResponse{
				"example.com NS": nsRecords("example.com", "ns1.example.com"),
			}},
			wantStatus:    StatusOK,
			wantZone:      "example.com",
			wantOperators: []string{"example.com"},
			wantFindings:  []string{"Only one nameserver"},
		},
		{
			name:   "subdomain uses its parent zone",
			domain: "www.example.com",
			dns: stubDNS{answers: map[string]lookup.DNSResponse{
				"www.example.com NS": {Answers: []lookup.Record{{Name: "www.example.com", Type: dnsmessage.TypeCNAME, Value: "example.net"}}},
				"example.com NS":     nsRecords("example.com", "ns1.example.net", "ns2.example.net"),
			}},
			wantStatus:    StatusOK,
			wantZone:      "example.com",
			wantOperators: []string{"example.net"},
			wantValues:    []string{"example.com", "ns1.example.net  (example.net)"},
			wantFindings:  []string{"part of the example.com zone", "All the nameservers appear to be run by example.net"},
		},
		{
			name:   "domain doesn't exist",
			domain: "nope.example",
			dns: stubDNS{answers: map[string]lookup.DNSResponse{
				"nope.example NS": {RCode: dnsmessage.RCodeNameError},
			}},
			wantStatus: StatusError,
			wantErr:    "NXDOMAIN",
		},
		{
			name:       "no NS records anywhere",
			domain:     "www.example.com",
			dns:        stubDNS{},
			wantStatus: StatusError,
			wantErr:    "no nameservers found",
		},
		{
			name:       "resolver unreachable",
			domain:     "example.com",
			dns:        stubDNS{err: errors.New("querying 192.0.2.53:53: i/o timeout")},
			wantStatus: StatusError,
			wantErr:    "i/o timeout",
		},
		{
			name:       "public suffix",
			domain:     "co.uk",
			dns:        stubDNS{},
			wantStatus: StatusError,
			wantErr:    "public suffix",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := NewNS(tt.dns, providers.Default()).Run(context.Background(), tt.domain)

			if r.Status != tt.wantStatus || !strings.Contains(r.Err, tt.wantErr) {
				t.Fatalf("status %q error %q, want %q with error containing %q", r.Status, r.Err, tt.wantStatus, tt.wantErr)
			}
			if len(r.Commands) != 1 || !strings.HasPrefix(r.Commands[0], "dig NS ") {
				t.Errorf("commands = %v, want a dig NS command", r.Commands)
			}
			if tt.wantStatus != StatusOK {
				return
			}

			data := r.Data.(NSData)
			if data.Zone != tt.wantZone {
				t.Errorf("zone = %q, want %q", data.Zone, tt.wantZone)
			}
			if !slices.Equal(data.Operators, tt.wantOperators) {
				t.Errorf("operators = %v, want %v", data.Operators, tt.wantOperators)
			}
			var values []string
			for _, f := range r.Values {
				values = append(values, f.Value)
			}
			containsInOrder(t, "values", values, tt.wantValues)
			var findings []string
			for _, f := range r.Findings {
				findings = append(findings, f.Text)
			}
			containsInOrder(t, "findings", findings, tt.wantFindings)
			if len(r.Brief) < len(data.Nameservers) {
				t.Errorf("brief = %q, want a line per nameserver", r.Brief)
			}
		})
	}
}

func TestNSBrief(t *testing.T) {
	dns := stubDNS{answers: map[string]lookup.DNSResponse{
		"example.com NS": nsRecords("example.com", "ns1.example.com", "ns-1.awsdns-01.org"),
	}}
	r := NewNS(dns, providers.Default()).Run(context.Background(), "example.com")
	want := []string{"ns1.example.com\texample.com, self-hosted", "ns-1.awsdns-01.org\tAmazon Route 53"}
	if !slices.Equal(r.Brief, want) {
		t.Errorf("brief = %q, want %q", r.Brief, want)
	}
}

// containsInOrder checks that each want is a substring of a distinct element
// of got, in order.
func containsInOrder(t *testing.T, what string, got, want []string) {
	t.Helper()
	i := 0
	for _, w := range want {
		for i < len(got) && !strings.Contains(got[i], w) {
			i++
		}
		if i == len(got) {
			t.Errorf("%s = %q, want an entry containing %q (in order)", what, got, w)
			return
		}
		i++
	}
}
