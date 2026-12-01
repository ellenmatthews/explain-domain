package check

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ellenmatthews/explain-domain/internal/target"
)

// Made-up replies in the style of each registry.
const (
	jiscReply = "Domain:\n\texample.ac.uk\n\nRegistered For:\n\tExample University\n\nRegistered By:\n\tExample Registrar Ltd\n\n" +
		"Registrant Contact:\n\tJane Example\n\nRegistrant Address:\n\t1 Example Street\n\t+44 0000 000000 (Phone)\n\n" +
		"Renewal date:\n\tTuesday 7th Sep 2027\n\nEntry updated:\n\tThursday 28th May 2026\n\nEntry created:\n\tWednesday 17th September 2003\n"

	nominetReply = "\n    Domain name:\n        example.co.uk\n\n    Registrar:\n        Example Registrar Ltd [Tag = EXAMPLE]\n        URL: https://www.example.net\n\n" +
		"    Relevant dates:\n        Registered on: before Aug-1996\n        Expiry date:  13-Dec-2034\n        Last updated:  29-Oct-2025\n\n" +
		"    Registration status:\n        Registered until expiry date.\n"

	ianaCOM = "refer:        whois.example-registry.net\n\ndomain:       COM\nwhois:        whois.example-registry.net\n"

	registryCOM = `   Domain Name: EXAMPLE.COM
   Registrar WHOIS Server: whois.example-registrar.net
   Updated Date: 2026-01-02T03:04:05Z
   Creation Date: 2006-04-23T09:07:50Z
   Registry Expiry Date: 2030-04-23T09:07:50Z
   Registrar: Example Registrar AB
   Registrar Abuse Contact Phone: +46.000000000
   Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited
   Domain Status: serverTransferProhibited https://icann.org/epp#serverTransferProhibited
`
	registrarCOM = `Domain Name: example.com
Registrar WHOIS Server: whois.example-registrar.net
Creation Date: 2006-04-23T09:07:50Z
Registrar Registration Expiration Date: 2030-04-23T09:07:50Z
Registrar: Example Registrar AB
Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited
Domain Status: serverTransferProhibited https://icann.org/epp#serverTransferProhibited
Registrant Organization: REDACTED FOR PRIVACY
Registrant Email: Please query the RDDS service of the Registrar of Record
Admin Email: REDACTED FOR PRIVACY
`
)

func registryWithStatus(status, expiry string) string {
	return fmt.Sprintf("Registrar: Example Registrar AB\nCreation Date: 2010-01-01T00:00:00Z\nRegistry Expiry Date: %s\nDomain Status: %s\n", expiry, status)
}

var testNow = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

func TestDomainWhois(t *testing.T) {
	tests := []struct {
		name         string
		domain       target.Domain
		whois        stubWHOIS
		wantData     DomainWhoisData
		wantFindings []string
		notFindings  []string
	}{
		{
			name:   "ac.uk goes straight to Jisc, contacts public",
			domain: "www.example.ac.uk",
			whois:  stubWHOIS{"whois.ja.net example.ac.uk": jiscReply},
			wantData: DomainWhoisData{
				Domain: "example.ac.uk", Chain: []string{"whois.ja.net"}, Registrar: "Example Registrar Ltd",
				Created: "2003-09-17", Updated: "2026-05-28", Expires: "2027-09-07", Contacts: ContactsPublic,
			},
			wantFindings: []string{
				"registered on 2003-09-17, through Example Registrar Ltd",
				"publicly lists named contact details",
			},
			notFindings: []string{"lock"},
		},
		{
			name:   "other .uk goes to Nominet, contacts not shown",
			domain: "example.co.uk",
			whois:  stubWHOIS{"whois.nic.uk example.co.uk": nominetReply},
			wantData: DomainWhoisData{
				Domain: "example.co.uk", Chain: []string{"whois.nic.uk"}, Registrar: "Example Registrar Ltd",
				Created: "before Aug-1996", Updated: "2025-10-29", Expires: "2034-12-13",
				Statuses: []string{"Registered until expiry date"}, Contacts: ContactsNotShown,
			},
			wantFindings: []string{"registered before Aug-1996, through Example Registrar Ltd", "doesn't publish the registrant's contact details"},
			notFindings:  []string{"lock"},
		},
		{
			name:   ".com: IANA, registry, then registrar, contacts redacted",
			domain: "example.com",
			whois: stubWHOIS{
				"whois.iana.org example.com":              ianaCOM,
				"whois.example-registry.net example.com":  registryCOM,
				"whois.example-registrar.net example.com": registrarCOM,
			},
			wantData: DomainWhoisData{
				Domain: "example.com", Chain: []string{"whois.iana.org", "whois.example-registry.net", "whois.example-registrar.net"},
				Registrar: "Example Registrar AB", Created: "2006-04-23", Updated: "2026-01-02", Expires: "2030-04-23",
				Statuses: []string{"clientTransferProhibited", "serverTransferProhibited"}, Contacts: ContactsRedacted,
			},
			wantFindings: []string{"locked against transfer", "registry-level locks", "Contact details are redacted"},
		},
		{
			name:   "organisation and email public, no individual",
			domain: "example.com",
			whois: stubWHOIS{
				"whois.iana.org example.com":             ianaCOM,
				"whois.example-registry.net example.com": registryCOM,
				"whois.example-registrar.net example.com": "Registrar: Example Registrar AB\nCreation Date: 2006-04-23T09:07:50Z\n" +
					"Registrant Organization: Example Company AB\nRegistrant Country: SE\nRegistrant Email: domains@example.com\n",
			},
			wantFindings: []string{"names the organisation and gives contact email addresses"},
		},
		{
			name:   "registrar doesn't answer",
			domain: "example.com",
			whois: stubWHOIS{
				"whois.iana.org example.com":             ianaCOM,
				"whois.example-registry.net example.com": registryCOM,
			},
			wantData: DomainWhoisData{
				Domain: "example.com", Chain: []string{"whois.iana.org", "whois.example-registry.net"},
				Registrar: "Example Registrar AB", Created: "2006-04-23", Updated: "2026-01-02", Expires: "2030-04-23",
				Statuses: []string{"clientTransferProhibited", "serverTransferProhibited"}, Contacts: ContactsNotShown,
			},
			wantFindings: []string{"whois.example-registrar.net didn't answer (connection refused)"},
		},
		{
			name:   "no transfer lock, expiring soon",
			domain: "example.com",
			whois: stubWHOIS{
				"whois.iana.org example.com":             ianaCOM,
				"whois.example-registry.net example.com": registryWithStatus("ok https://icann.org/epp#ok", "2027-01-10T00:00:00Z"),
			},
			wantFindings: []string{"due for renewal on 2027-01-10, in 40 days", "has no transfer lock"},
		},
		{
			name:   "expired",
			domain: "example.com",
			whois: stubWHOIS{
				"whois.iana.org example.com":             ianaCOM,
				"whois.example-registry.net example.com": registryWithStatus("clientTransferProhibited", "2026-11-01T00:00:00Z"),
			},
			wantFindings: []string{"expiry date (2026-11-01) has passed"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := NewDomainWhois(tt.whois).run(context.Background(), tt.domain, testNow)
			if r.Status != StatusOK {
				t.Fatalf("status %q error %q, want ok", r.Status, r.Err)
			}
			if tt.wantData.Domain != "" {
				if got := r.Data.(DomainWhoisData); fmt.Sprint(got) != fmt.Sprint(tt.wantData) {
					t.Errorf("data =\n  %+v\nwant\n  %+v", got, tt.wantData)
				}
			}
			var findings []string
			for _, f := range r.Findings {
				findings = append(findings, f.Text)
			}
			containsInOrder(t, "findings", findings, tt.wantFindings)
			for _, not := range tt.notFindings {
				for _, f := range findings {
					if strings.Contains(f, not) {
						t.Errorf("finding %q shouldn't mention %q", f, not)
					}
				}
			}
		})
	}
}

// TestDomainWhoisKeepsNoPersonalData checks that contact details in a public
// registration never reach the result, in any form.
func TestDomainWhoisKeepsNoPersonalData(t *testing.T) {
	r := NewDomainWhois(stubWHOIS{"whois.ja.net example.ac.uk": jiscReply}).run(context.Background(), "example.ac.uk", testNow)
	out, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{"Jane Example", "Example Street", "+44 0000", "Example University"} {
		if strings.Contains(string(out), private) {
			t.Errorf("result contains %q", private)
		}
	}
}

func TestDomainWhoisNoDetails(t *testing.T) {
	tests := []struct {
		name       string
		whois      stubWHOIS
		wantStatus Status
		wantErr    string
	}{
		{"IANA has no referral", stubWHOIS{"whois.iana.org example.com": "domain: EXAMPLE.COM\norganisation: Example Reserved\n"},
			StatusUnavailable, "no registration details"},
		{"IANA doesn't answer", stubWHOIS{}, StatusError, "whois.iana.org: connection refused"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := NewDomainWhois(tt.whois).run(context.Background(), "example.com", testNow)
			if r.Status != tt.wantStatus || !strings.Contains(r.Err, tt.wantErr) {
				t.Errorf("status %q error %q, want %q with %q", r.Status, r.Err, tt.wantStatus, tt.wantErr)
			}
		})
	}
}

func TestDomainWhoisBrief(t *testing.T) {
	r := NewDomainWhois(stubWHOIS{
		"whois.iana.org example.com":              ianaCOM,
		"whois.example-registry.net example.com":  registryCOM,
		"whois.example-registrar.net example.com": registrarCOM,
	}).run(context.Background(), "example.com", testNow)
	want := []string{"Example Registrar AB  created 2006-04-23  expires 2030-04-23", "contacts: redacted, transfer-locked"}
	if fmt.Sprint(r.Brief) != fmt.Sprint(want) {
		t.Errorf("brief = %q, want %q", r.Brief, want)
	}
}

func TestFormatWHOISDate(t *testing.T) {
	tests := []struct{ in, want string }{
		{"2006-04-23T09:07:50Z", "2006-04-23"},
		{"2006-04-23", "2006-04-23"},
		{"13-Dec-2034", "2034-12-13"},
		{"Tuesday 7th Sep 2027", "2027-09-07"},
		{"Wednesday 17th September 2003", "2003-09-17"},
		{"1st January 2020", "2020-01-01"},
		{"before Aug-1996", "before Aug-1996"},
	}
	for _, tt := range tests {
		if got := formatWHOISDate(tt.in); got != tt.want {
			t.Errorf("formatWHOISDate(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestFirstWHOISServer(t *testing.T) {
	tests := []struct{ domain, want string }{
		{"example.ac.uk", "whois.ja.net"},
		{"example.gov.uk", "whois.ja.net"},
		{"example.co.uk", "whois.nic.uk"},
		{"example.uk", "whois.nic.uk"},
		{"example.com", "whois.iana.org"},
	}
	for _, tt := range tests {
		if got := firstWHOISServer(tt.domain); got != tt.want {
			t.Errorf("firstWHOISServer(%q) = %q, want %q", tt.domain, got, tt.want)
		}
	}
}
