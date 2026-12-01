package check

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/ellenmatthews/explain-domain/internal/lookup"
)

// stubWHOIS answers from a fixed table keyed by "server query". Anything not in the table fails like an unreachable server.
type stubWHOIS map[string]string

func (s stubWHOIS) Query(_ context.Context, server, query string) (string, error) {
	if reply, ok := s[server+" "+query]; ok {
		return reply, nil
	}
	return "", errors.New("connection refused")
}

// Made-up replies in the style of each registry, for 192.0.2.10.
const (
	ianaToARIN = `% IANA WHOIS server
refer:        whois.arin.net

inetnum:      192.0.0.0 - 192.255.255.255
organisation: Administered by ARIN
status:       LEGACY
`
	ianaToAPNIC = `refer:        whois.apnic.net

inetnum:      192.0.0.0 - 192.255.255.255
`
	arinTransferred = `NetRange:       192.0.2.0 - 192.0.2.255
CIDR:           192.0.2.0/24
NetName:        EXAMPLE-ERX-192-0-2-0
NetType:        Early Registrations, Transferred to RIPE NCC
OriginAS:
Organization:   RIPE Network Coordination Centre (RIPE)
ResourceLink:  https://apps.db.ripe.net/db-web-ui/query
ResourceLink:  whois.ripe.net
OrgTechName:   Example Operations
OrgTechPhone:  +31 20 000 0000
ReferralServer:  whois://whois.ripe.net
`
	ripeNetwork = `% This is the RIPE Database query service.
inetnum:        192.0.2.0 - 192.0.2.255
netname:        EXAMPLE-NET
descr:          Example University
country:        GB
admin-c:        EX123-RIPE
status:         LEGACY

person:         Jane Example
phone:          +44 0000 000000

route:          192.0.2.0/24
origin:         AS64500
`
	apnicNetwork = `inetnum:        192.0.2.0 - 192.0.2.255
netname:        EXAMPLE-AP
descr:          Example Hosting
country:        AU
`
)

func TestIPWhois(t *testing.T) {
	aRecord := map[string]lookup.DNSResponse{
		"example.com A": addrRecords(dnsmessage.TypeA, "example.com", "192.0.2.10"),
	}
	tests := []struct {
		name         string
		whois        stubWHOIS
		wantChain    []string
		wantData     IPWhoisData
		wantCommands []string
		wantFindings []string
	}{
		{
			name: "legacy block, IANA to ARIN to RIPE",
			whois: stubWHOIS{
				"whois.iana.org 192.0.2.10":    ianaToARIN,
				"whois.arin.net n 192.0.2.10":  arinTransferred,
				"whois.ripe.net -r 192.0.2.10": ripeNetwork,
			},
			wantData: IPWhoisData{
				Address: "192.0.2.10", Chain: []string{"whois.iana.org", "whois.arin.net", "whois.ripe.net"},
				Range: "192.0.2.0 - 192.0.2.255", NetName: "EXAMPLE-NET", Holder: "Example University",
				Country: "GB", OriginAS: "AS64500", Legacy: true,
			},
			wantCommands: []string{
				"whois -h whois.iana.org 192.0.2.10",
				"whois -h whois.arin.net 192.0.2.10",
				"whois -h whois.ripe.net 192.0.2.10",
			},
			wantFindings: []string{
				"192.0.2.10 is in the block 192.0.2.0 - 192.0.2.255, held by Example University",
				"passed along IANA → ARIN → RIPE NCC. This is an older (legacy) block",
				"AS64500 is the network that announces this block",
				"This tool doesn't keep those contact details",
			},
		},
		{
			name: "two-step lookup",
			whois: stubWHOIS{
				"whois.iana.org 192.0.2.10":     ianaToAPNIC,
				"whois.apnic.net -r 192.0.2.10": apnicNetwork,
			},
			wantData: IPWhoisData{
				Address: "192.0.2.10", Chain: []string{"whois.iana.org", "whois.apnic.net"},
				Range: "192.0.2.0 - 192.0.2.255", NetName: "EXAMPLE-AP", Holder: "Example Hosting", Country: "AU",
			},
			wantFindings: []string{"held by Example Hosting", "doesn't keep those contact details"},
		},
		{
			name: "last registry doesn't answer",
			whois: stubWHOIS{
				"whois.iana.org 192.0.2.10":   ianaToARIN,
				"whois.arin.net n 192.0.2.10": arinTransferred,
			},
			wantData: IPWhoisData{
				Address: "192.0.2.10", Chain: []string{"whois.iana.org", "whois.arin.net"},
				Range: "192.0.2.0/24", NetName: "EXAMPLE-ERX-192-0-2-0",
				Holder: "RIPE Network Coordination Centre (RIPE)", Legacy: true,
			},
			wantFindings: []string{"held by RIPE Network Coordination Centre", "whois.ripe.net didn't answer (connection refused)"},
		},
		{
			name: "server referring to itself stops",
			whois: stubWHOIS{
				"whois.iana.org 192.0.2.10": "refer: whois.iana.org\ninetnum: 192.0.0.0 - 192.255.255.255\n",
			},
			wantData: IPWhoisData{
				Address: "192.0.2.10", Chain: []string{"whois.iana.org"}, Range: "192.0.0.0 - 192.255.255.255",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := NewIPWhois(stubDNS{answers: aRecord}, tt.whois).Run(context.Background(), "example.com")
			if r.Status != StatusOK {
				t.Fatalf("status %q error %q, want ok", r.Status, r.Err)
			}
			got := r.Data.(IPWhoisData)
			if fmt.Sprint(got) != fmt.Sprint(tt.wantData) {
				t.Errorf("data =\n  %+v\nwant\n  %+v", got, tt.wantData)
			}
			if tt.wantCommands != nil && !slices.Equal(r.Commands, tt.wantCommands) {
				t.Errorf("commands = %v, want %v", r.Commands, tt.wantCommands)
			}
			var findings []string
			for _, f := range r.Findings {
				findings = append(findings, f.Text)
			}
			containsInOrder(t, "findings", findings, tt.wantFindings)
		})
	}
}

// TestIPWhoisKeepsNoPersonalData checks that names and phone numbers in a reply never reach the result, in any form.
func TestIPWhoisKeepsNoPersonalData(t *testing.T) {
	r := NewIPWhois(
		stubDNS{answers: map[string]lookup.DNSResponse{
			"example.com A": addrRecords(dnsmessage.TypeA, "example.com", "192.0.2.10"),
		}},
		stubWHOIS{
			"whois.iana.org 192.0.2.10":    ianaToARIN,
			"whois.arin.net n 192.0.2.10":  arinTransferred,
			"whois.ripe.net -r 192.0.2.10": ripeNetwork,
		},
	).Run(context.Background(), "example.com")
	out, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{"Jane Example", "+44 0000", "Example Operations", "+31 20", "EX123-RIPE"} {
		if strings.Contains(string(out), private) {
			t.Errorf("result contains %q", private)
		}
	}
}

func TestIPWhoisErrors(t *testing.T) {
	tests := []struct {
		name       string
		dns        stubDNS
		wantStatus Status
		wantErr    string
	}{
		{"no IPv4 address", stubDNS{}, StatusSkipped, "no IPv4 address"},
		{"IANA doesn't answer", stubDNS{answers: map[string]lookup.DNSResponse{
			"example.com A": addrRecords(dnsmessage.TypeA, "example.com", "192.0.2.10"),
		}}, StatusError, "whois.iana.org: connection refused"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := NewIPWhois(tt.dns, stubWHOIS{}).Run(context.Background(), "example.com")
			if r.Status != tt.wantStatus || !strings.Contains(r.Err, tt.wantErr) {
				t.Errorf("status %q error %q, want %q with %q", r.Status, r.Err, tt.wantStatus, tt.wantErr)
			}
		})
	}
}
