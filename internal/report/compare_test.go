package report

import (
	"strings"
	"testing"

	"github.com/ellenmatthews/explain-domain/internal/check"
	"github.com/ellenmatthews/explain-domain/internal/summary"
)

func TestCompare(t *testing.T) {
	yes, no := true, false
	facts := []summary.Facts{
		{
			Domain:  "example.com",
			DNS:     &summary.DNSFacts{Operators: []string{"example.com", "example.net"}},
			Signed:  &no,
			IPv6:    &yes,
			Hosting: &summary.HostingFacts{Holder: "Example Org", Block: "192.0.2.0/24", OwnNetwork: true},
			WWW: &summary.WWWFacts{
				Bare: "example.com", WWW: "www.example.com",
				Setup: summary.WWWOnCDN, Provider: "Cloudflare", OriginExposed: true,
			},
			HTTPS: &summary.HTTPSFacts{FinalURL: "https://www.example.com/", HSTSDays: 182},
			Registration: &summary.RegistrationFacts{
				Registrar: "Example Registrar Ltd", Expires: "2027-01-31",
				Locked: true, Contacts: check.ContactsRedacted,
			},
			Route: &summary.RouteFacts{Hops: 9, Path: []string{"private network", "AS64500 Example Transit"}, Reached: true},
		},
		{
			// Only some checks succeeded, so most cells read "not checked".
			Domain:       "example.net",
			DNS:          &summary.DNSFacts{Operators: []string{"Example DNS"}},
			Signed:       &yes,
			WWW:          &summary.WWWFacts{Bare: "example.net", WWW: "www.example.net", Setup: summary.WWWAlias},
			HTTPS:        &summary.HTTPSFacts{FinalURL: "https://example.net/"},
			Registration: &summary.RegistrationFacts{Contacts: check.ContactsNotShown},
		},
	}

	var b strings.Builder
	if err := Compare(&b, facts); err != nil {
		t.Fatal(err)
	}
	compareWithFile(t, "compare_output.txt", b.String())
}

func TestCompareWWW(t *testing.T) {
	tests := []struct {
		name string
		www  summary.WWWFacts
		want string
	}{
		{"cdn", summary.WWWFacts{Setup: summary.WWWOnCDN, Provider: "Cloudflare"}, "Cloudflare CDN"},
		{"cdn, origin exposed", summary.WWWFacts{Setup: summary.WWWOnCDN, Provider: "Cloudflare", OriginExposed: true}, "Cloudflare CDN, bare domain bypasses it"},
		{"alias", summary.WWWFacts{Setup: summary.WWWAlias}, "alias for the bare domain"},
		{"same", summary.WWWFacts{Setup: summary.WWWSame}, "same addresses as the bare domain"},
		{"different", summary.WWWFacts{Setup: summary.WWWDifferent}, "set up differently, no CDN"},
		{"missing", summary.WWWFacts{Setup: summary.WWWMissing}, "www or the bare domain doesn't resolve"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var b strings.Builder
			if err := Compare(&b, []summary.Facts{{Domain: "example.com", WWW: &tt.www}}); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(b.String(), "WWW            "+tt.want+"\n") {
				t.Errorf("www row missing %q in:\n%s", tt.want, b.String())
			}
		})
	}
}
