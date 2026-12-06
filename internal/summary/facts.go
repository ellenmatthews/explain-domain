package summary

import (
	"fmt"
	"slices"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/ellenmatthews/explain-domain/internal/check"
	"github.com/ellenmatthews/explain-domain/internal/target"
)

// Facts are the conclusions drawn from one domain's check results, such as
// who hosts it and whether its origin is exposed. The summary turns them
// into sentences, and a comparison lines them up across domains.
//
// Each group is nil when the checks it needs didn't succeed, so "not
// checked" is never confused with "no".
type Facts struct {
	Domain       string
	DNS          *DNSFacts
	Signed       *bool // DNSSEC
	IPv6         *bool
	Hosting      *HostingFacts
	WWW          *WWWFacts
	HTTPS        *HTTPSFacts
	Banners      []string // Server header values not hidden behind a CDN
	Registration *RegistrationFacts
	Route        *RouteFacts
	NotChecked   []string // "Title (status)" for each check that didn't succeed
}

// DNSFacts is who runs the domain's nameservers.
type DNSFacts struct {
	Operators []string
}

// HostingFacts is who holds the bare domain's address.
type HostingFacts struct {
	Holder     string
	Block      string
	OwnNetwork bool // a reverse DNS name inside the domain points back to it
}

// WWWSetup describes how www relates to the bare domain.
type WWWSetup string

const (
	WWWOnCDN     WWWSetup = "cdn"       // www goes through a CDN
	WWWAlias     WWWSetup = "alias"     // www is a CNAME for the bare domain
	WWWSame      WWWSetup = "same"      // both point at the same addresses
	WWWDifferent WWWSetup = "different" // set up differently, without a CDN
	WWWMissing   WWWSetup = "missing"   // one of the names doesn't resolve
)

// WWWFacts compares the bare domain with www.
type WWWFacts struct {
	Bare, WWW     string
	Setup         WWWSetup
	Provider      string // the CDN, when Setup is WWWOnCDN
	OriginExposed bool   // the bare domain bypasses the CDN that www uses
}

// HTTPSFacts is where visitors end up.
type HTTPSFacts struct {
	FinalURL string
	HSTSDays int // 0 when no HSTS header was sent
}

// RegistrationFacts is the domain's registration record.
type RegistrationFacts struct {
	Registrar string
	Expires   string
	Locked    bool // transfer-locked
	Contacts  check.Contacts
}

// RouteFacts summarises the traceroute.
type RouteFacts struct {
	Hops        int
	Path        []string // networks crossed, in order
	Reached     bool
	RouterNames bool // routers outside the local network have public names
}

// Gather draws the facts for d from its check results.
func Gather(d target.Domain, results []check.Result) Facts {
	byID := map[string]check.Result{}
	for _, r := range results {
		byID[r.ID] = r
	}
	own, _ := publicsuffix.EffectiveTLDPlusOne(string(d))
	f := Facts{Domain: string(d)}

	if ns, ok := data[check.NSData](byID, "ns"); ok {
		f.DNS = &DNSFacts{Operators: ns.Operators}
	}
	if ds, ok := data[check.DNSSECData](byID, "dnssec"); ok {
		f.Signed = &ds.Signed
	}
	if a, ok := data[check.AddrData](byID, "addr"); ok {
		v6 := len(a.IPv6) > 0
		f.IPv6 = &v6
	}

	cname, haveCNAME := data[check.CNAMEData](byID, "cname")
	if ip, ok := data[check.IPWhoisData](byID, "ipwhois"); ok && ip.Holder != "" {
		f.Hosting = &HostingFacts{Holder: ip.Holder, Block: ip.Range, OwnNetwork: reverseInDomain(byID, own)}
	}
	if haveCNAME {
		f.WWW = wwwFacts(cname, bareBehindCDN(byID))
	}

	if h, ok := data[check.HTTPData](byID, "http"); ok {
		if final, ok := finalHop(h); ok {
			f.HTTPS = &HTTPSFacts{FinalURL: final.URL, HSTSDays: hstsDays(final)}
		}
		f.Banners = banners(h)
	}

	if w, ok := data[check.DomainWhoisData](byID, "domainwhois"); ok {
		f.Registration = &RegistrationFacts{
			Registrar: w.Registrar,
			Expires:   w.Expires,
			Locked: slices.ContainsFunc(w.Statuses, func(s string) bool {
				return strings.HasSuffix(strings.ToLower(s), "transferprohibited")
			}),
			Contacts: w.Contacts,
		}
	}

	if tr, ok := data[check.TraceData](byID, "traceroute"); ok {
		f.Route = routeFacts(tr)
	}

	for _, r := range results {
		if r.Status != check.StatusOK {
			f.NotChecked = append(f.NotChecked, fmt.Sprintf("%s (%s)", r.Title, r.Status))
		}
	}
	return f
}

func wwwFacts(c check.CNAMEData, bareBehindCDN bool) *WWWFacts {
	b, w := c.Bare, c.WWW
	f := &WWWFacts{Bare: b.Name, WWW: w.Name}
	switch {
	case !b.Exists || !w.Exists:
		f.Setup = WWWMissing
	case w.Role == "CDN":
		f.Setup, f.Provider = WWWOnCDN, w.Provider
		f.OriginExposed = b.Role != "CDN" && !bareBehindCDN
	case len(w.Chain) > 0 && w.Chain[len(w.Chain)-1] == b.Name:
		f.Setup = WWWAlias
	case !c.Different:
		f.Setup = WWWSame
	default:
		f.Setup = WWWDifferent
	}
	return f
}

func routeFacts(tr check.TraceData) *RouteFacts {
	f := &RouteFacts{Hops: len(tr.Hops), Reached: tr.Reached}
	for _, h := range tr.Hops {
		if h.Operator != "" && (len(f.Path) == 0 || f.Path[len(f.Path)-1] != h.Operator) {
			f.Path = append(f.Path, h.Operator)
		}
		if len(h.Responders) > 0 && h.Responders[0].Name != "" && h.Operator != "private network" {
			f.RouterNames = true
		}
	}
	return f
}

// banners lists Server header values from hops that didn't come through a
// CDN, since a CDN's banner says nothing about the server behind it.
func banners(h check.HTTPData) []string {
	var out []string
	for _, ch := range h.Chains {
		for _, hop := range ch.Hops {
			if slices.ContainsFunc(hop.Providers, func(p string) bool { return strings.HasSuffix(p, "(CDN)") }) {
				continue
			}
			for _, f := range hop.Headers {
				if f.Label == "server" && !slices.Contains(out, f.Value) {
					out = append(out, f.Value)
				}
			}
		}
	}
	return out
}
