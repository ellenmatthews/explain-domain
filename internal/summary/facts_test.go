package summary

import (
	"slices"
	"testing"

	"github.com/ellenmatthews/explain-domain/internal/check"
)

func TestGather(t *testing.T) {
	results := append(ownNetworkBehindCDN(), ok("addr", check.AddrData{IPv4: []string{"192.0.2.10"}}))
	f := Gather("example.ac.uk", results)

	if f.DNS == nil || !slices.Equal(f.DNS.Operators, []string{"example.ac.uk", "example.net"}) {
		t.Errorf("DNS = %+v", f.DNS)
	}
	if f.Signed == nil || *f.Signed {
		t.Errorf("Signed = %v, want false", f.Signed)
	}
	if f.IPv6 == nil || *f.IPv6 {
		t.Errorf("IPv6 = %v, want false (no AAAA records)", f.IPv6)
	}
	if f.Hosting == nil || f.Hosting.Holder != "Example University" || !f.Hosting.OwnNetwork {
		t.Errorf("Hosting = %+v, want Example University's own network", f.Hosting)
	}
	if w := f.WWW; w == nil || w.Setup != WWWOnCDN || w.Provider != "Cloudflare" || !w.OriginExposed {
		t.Errorf("WWW = %+v, want Cloudflare with the origin exposed", w)
	}
	if f.HTTPS == nil || f.HTTPS.FinalURL != "https://www.example.ac.uk/" || f.HTTPS.HSTSDays != 182 {
		t.Errorf("HTTPS = %+v", f.HTTPS)
	}
	if !slices.Equal(f.Banners, []string{"BigIP"}) {
		t.Errorf("Banners = %v, want only the non-CDN banner", f.Banners)
	}
	if r := f.Registration; r == nil || r.Registrar != "Example Registrar Ltd" || r.Contacts != check.ContactsPublic {
		t.Errorf("Registration = %+v", r)
	}
	if r := f.Route; r == nil || r.Hops != 2 || !slices.Equal(r.Path, []string{"private network", "Jisc"}) || !r.RouterNames {
		t.Errorf("Route = %+v", r)
	}
}

func TestGatherNotCheckedIsNil(t *testing.T) {
	f := Gather("example.com", []check.Result{
		{ID: "dnssec", Title: "DNSSEC (DS)", Status: check.StatusError, Err: "i/o timeout"},
		{ID: "traceroute", Title: "Route (traceroute)", Status: check.StatusUnavailable},
	})
	if f.Signed != nil || f.Route != nil || f.DNS != nil || f.IPv6 != nil {
		t.Errorf("checks that didn't succeed should leave their facts nil, got %+v", f)
	}
	if want := []string{"DNSSEC (DS) (error)", "Route (traceroute) (unavailable)"}; !slices.Equal(f.NotChecked, want) {
		t.Errorf("NotChecked = %v, want %v", f.NotChecked, want)
	}
}

func TestGatherWWWSetups(t *testing.T) {
	tests := []struct {
		name  string
		cname check.CNAMEData
		want  WWWSetup
	}{
		{"www missing", check.CNAMEData{
			Bare: check.NameSetup{Name: "example.com", Exists: true},
			WWW:  check.NameSetup{Name: "www.example.com"},
		}, WWWMissing},
		{"different without a CDN", check.CNAMEData{
			Bare:      check.NameSetup{Name: "example.com", Exists: true, Addresses: []string{"192.0.2.10"}},
			WWW:       check.NameSetup{Name: "www.example.com", Exists: true, Addresses: []string{"198.51.100.10"}},
			Different: true,
		}, WWWDifferent},
		{"same", check.CNAMEData{
			Bare: check.NameSetup{Name: "example.com", Exists: true, Addresses: []string{"192.0.2.10"}},
			WWW:  check.NameSetup{Name: "www.example.com", Exists: true, Addresses: []string{"192.0.2.10"}},
		}, WWWSame},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := Gather("example.com", []check.Result{ok("cname", tt.cname)})
			if f.WWW == nil || f.WWW.Setup != tt.want {
				t.Errorf("WWW = %+v, want setup %q", f.WWW, tt.want)
			}
		})
	}
}
