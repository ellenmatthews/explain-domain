package summary

import (
	"strings"
	"testing"

	"github.com/ellenmatthews/explain-domain/internal/check"
)

func ok(id string, data any) check.Result {
	return check.Result{ID: id, Title: id, Status: check.StatusOK, Data: data}
}

// ownNetworkBehindCDN is a made-up setup: the bare domain on the
// organisation's own network, www on a CDN.
func ownNetworkBehindCDN() []check.Result {
	return []check.Result{
		ok("ns", check.NSData{Zone: "example.ac.uk", Operators: []string{"example.ac.uk", "example.net"}}),
		ok("dnssec", check.DNSSECData{Zone: "example.ac.uk", Signed: false}),
		ok("cname", check.CNAMEData{
			Bare:      check.NameSetup{Name: "example.ac.uk", Exists: true, Addresses: []string{"192.0.2.10"}},
			WWW:       check.NameSetup{Name: "www.example.ac.uk", Exists: true, Chain: []string{"www.example.ac.uk.cdn.cloudflare.net"}, Provider: "Cloudflare", Role: "CDN"},
			Different: true,
		}),
		ok("reverse", check.ReverseData{Lookups: []check.ReverseLookup{
			{Address: "192.0.2.10", Names: []string{"web.example.ac.uk"}, Confirmed: []string{"web.example.ac.uk"}},
		}}),
		ok("ipwhois", check.IPWhoisData{Address: "192.0.2.10", Range: "192.0.2.0 - 192.0.2.255", Holder: "Example University"}),
		ok("http", check.HTTPData{Chains: []check.HTTPChain{
			{Start: "https://example.ac.uk", Hops: []check.HTTPHop{
				{URL: "https://example.ac.uk/", Status: 302, Headers: []check.Field{{Label: "server", Value: "BigIP"}}, Providers: []string{"F5 BIG-IP (Load balancer)"}},
				{URL: "https://www.example.ac.uk/", Status: 200, Headers: []check.Field{{Label: "server", Value: "cloudflare"}}, Providers: []string{"Cloudflare (CDN)"}},
			}},
			{Start: "https://www.example.ac.uk", Hops: []check.HTTPHop{
				{URL: "https://www.example.ac.uk/", Status: 200, Headers: []check.Field{
					{Label: "server", Value: "cloudflare"},
					{Label: "strict-transport-security", Value: "max-age=15768000"},
				}, Providers: []string{"Cloudflare (CDN)"}},
			}},
		}}),
		ok("domainwhois", check.DomainWhoisData{Domain: "example.ac.uk", Registrar: "Example Registrar Ltd", Expires: "2027-09-07", Contacts: check.ContactsPublic}),
		ok("traceroute", check.TraceData{Hops: []check.TraceHop{
			{Number: 1, Responders: []check.TraceResponder{{Name: "router.home", IP: "192.168.1.1"}}, Operator: "private network"},
			{Number: 2, Responders: []check.TraceResponder{{Name: "ae1.leeds-rbr1.ja.net", IP: "203.0.113.1"}}, Operator: "Jisc"},
		}}),
	}
}

func TestBuild(t *testing.T) {
	got := texts(Build("example.ac.uk", ownNetworkBehindCDN()))
	want := []string{
		"DNS is run by example.ac.uk and example.net (2 separate organisations), and isn't signed with DNSSEC.",
		"example.ac.uk is served from Example University's own network (192.0.2.0 - 192.0.2.255).",
		"www.example.ac.uk goes through Cloudflare's CDN.",
		"example.ac.uk points straight at its server, while www.example.ac.uk goes through Cloudflare. The bare domain's address is publicly visible",
		"Visitors end up at https://www.example.ac.uk/, which tells browsers to stick to HTTPS for 182 days (HSTS).",
		"The domain is registered through Example Registrar Ltd, due for renewal on 2027-09-07 and with named contacts public.",
		`Visible to anyone who looks: the Server header "BigIP", named contacts in the domain registration and router names along the route.`,
	}
	if len(got) != len(want) {
		t.Fatalf("got %d lines, want %d:\n%s", len(got), len(want), strings.Join(got, "\n"))
	}
	for i := range want {
		if !strings.HasPrefix(got[i], want[i]) {
			t.Errorf("line %d:\n got  %s\n want %s", i, got[i], want[i])
		}
	}
}

func TestBuildHostedElsewhere(t *testing.T) {
	results := []check.Result{
		ok("cname", check.CNAMEData{
			Bare: check.NameSetup{Name: "example.com", Exists: true, Addresses: []string{"198.51.100.1"}},
			WWW:  check.NameSetup{Name: "www.example.com", Exists: true, Chain: []string{"example.com"}, Addresses: []string{"198.51.100.1"}},
		}),
		ok("reverse", check.ReverseData{Lookups: []check.ReverseLookup{
			{Address: "198.51.100.1", Names: []string{"host.example-cloud.net"}, Confirmed: []string{"host.example-cloud.net"}},
		}}),
		ok("ipwhois", check.IPWhoisData{Address: "198.51.100.1", Holder: "Example Cloud Inc"}),
		{ID: "traceroute", Title: "Route (traceroute)", Status: check.StatusUnavailable},
	}
	got := strings.Join(texts(Build("example.com", results)), "\n")
	for _, want := range []string{
		"example.com's address belongs to Example Cloud Inc, so it's most likely hosted with them.",
		"www.example.com is an alias for example.com, so they're served the same way.",
		"Not checked: Route (traceroute) (unavailable).",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("summary is missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "publicly visible") {
		t.Errorf("no CDN is involved, so there's no origin exposure to mention:\n%s", got)
	}
}

func TestBuildBareAlsoBehindCDN(t *testing.T) {
	results := []check.Result{
		ok("cname", check.CNAMEData{
			Bare:      check.NameSetup{Name: "example.com", Exists: true, Addresses: []string{"203.0.113.1"}},
			WWW:       check.NameSetup{Name: "www.example.com", Exists: true, Chain: []string{"www.example.com.cdn.cloudflare.net"}, Provider: "Cloudflare", Role: "CDN"},
			Different: true,
		}),
		// The bare domain's first response came through the CDN too (a
		// flattened CNAME), so its address isn't the origin's.
		ok("http", check.HTTPData{Chains: []check.HTTPChain{
			{Start: "https://example.com", Hops: []check.HTTPHop{{URL: "https://example.com/", Status: 200, Providers: []string{"Cloudflare (CDN)"}}}},
		}}),
	}
	if got := strings.Join(texts(Build("example.com", results)), "\n"); strings.Contains(got, "publicly visible") {
		t.Errorf("the bare domain is behind the CDN too, so it shouldn't be flagged:\n%s", got)
	}
}

func TestBuildNothingRan(t *testing.T) {
	if got := Build("example.com", nil); len(got) != 0 {
		t.Errorf("got %v, want an empty summary", texts(got))
	}
}

func texts(fs []check.Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Text)
	}
	return out
}

func TestBuildGroupsBanners(t *testing.T) {
	results := []check.Result{ok("http", check.HTTPData{Chains: []check.HTTPChain{
		{Start: "https://example.com", Hops: []check.HTTPHop{
			{URL: "https://example.com/", Status: 302, Headers: []check.Field{{Label: "server", Value: "BigIP"}}},
			{URL: "https://www.example.com/", Status: 200, Headers: []check.Field{{Label: "server", Value: "Apache"}}},
		}},
	}})}
	got := strings.Join(texts(Build("example.com", results)), "\n")
	if want := `the Server headers "BigIP" and "Apache"`; !strings.Contains(got, want) {
		t.Errorf("summary is missing %q:\n%s", want, got)
	}
}

func TestBuildRegistrationWithOnlyContacts(t *testing.T) {
	results := []check.Result{ok("domainwhois", check.DomainWhoisData{Domain: "example.com", Created: "1992-01-01", Contacts: check.ContactsNotShown})}
	got := strings.Join(texts(Build("example.com", results)), "\n")
	if want := "The registration has contact details not published."; !strings.Contains(got, want) {
		t.Errorf("summary is missing %q:\n%s", want, got)
	}
}
