// Package summary combines the results of several checks into a short
// overview of how a domain is set up. Each rule only runs if the checks it
// needs succeeded, so a failed check just means a shorter summary.
package summary

import (
	"slices"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/ellenmatthews/explain-domain/internal/check"
	"github.com/ellenmatthews/explain-domain/internal/explain"
	"github.com/ellenmatthews/explain-domain/internal/target"
)

// Build returns the summary findings for d.
func Build(d target.Domain, results []check.Result) []check.Finding {
	return Sentences(Gather(d, results))
}

// Sentences turns one domain's facts into the summary's findings.
func Sentences(f Facts) []check.Finding {
	var fs []check.Finding
	add := func(text string, c check.Concept) { fs = append(fs, check.Finding{Text: text, Concept: c}) }

	if f.DNS != nil {
		add(explain.SummaryDNS(f.DNS.Operators, f.Signed), check.Availability)
	}

	if f.Hosting != nil {
		bare, _ := publicsuffix.EffectiveTLDPlusOne(f.Domain)
		if f.WWW != nil {
			bare = f.WWW.Bare
		}
		if f.Hosting.OwnNetwork {
			add(explain.SummaryOwnNetwork(bare, f.Hosting.Holder, f.Hosting.Block), "")
		} else {
			add(explain.SummaryHostedBy(bare, f.Hosting.Holder), "")
		}
	}
	if w := f.WWW; w != nil {
		switch w.Setup {
		case WWWOnCDN:
			add(explain.SummaryWWWCDN(w.WWW, w.Provider), check.Availability)
			if w.OriginExposed {
				add(explain.SummaryOriginExposed(w.Bare, w.WWW, w.Provider), check.Recon)
			}
		case WWWAlias:
			add(explain.SummaryWWWAlias(w.WWW, w.Bare), "")
		case WWWSame:
			add(explain.SummaryWWWSame(w.WWW, w.Bare), "")
		}
	}

	if f.HTTPS != nil {
		add(explain.SummaryHTTPS(f.HTTPS.FinalURL, f.HTTPS.HSTSDays), check.Confidentiality)
	}

	if r := f.Registration; r != nil {
		add(explain.SummaryRegistration(r.Registrar, r.Expires, r.Locked, string(r.Contacts)), "")
	}

	var visible []string
	if len(f.Banners) > 0 {
		visible = append(visible, explain.VisibleBanners(f.Banners))
	}
	if r := f.Registration; r != nil {
		switch r.Contacts {
		case check.ContactsPublic:
			visible = append(visible, explain.VisibleContacts)
		case check.ContactsOrg:
			visible = append(visible, explain.VisibleOrgContacts)
		}
	}
	if f.Route != nil && f.Route.RouterNames {
		visible = append(visible, explain.VisibleRouterNames)
	}
	if len(visible) > 0 {
		add(explain.SummaryVisible(visible), check.Recon)
	}

	if len(f.NotChecked) > 0 {
		add(explain.SummaryNotChecked(f.NotChecked), "")
	}
	return fs
}

// data returns a check's typed data if the check succeeded.
func data[T any](byID map[string]check.Result, id string) (T, bool) {
	var zero T
	r, ok := byID[id]
	if !ok || r.Status != check.StatusOK {
		return zero, false
	}
	d, ok := r.Data.(T)
	return d, ok
}

// reverseInDomain reports whether the bare domain's address has a confirmed
// reverse DNS name inside the domain itself, which suggests the
// organisation runs the network the server is on.
func reverseInDomain(byID map[string]check.Result, own string) bool {
	rev, ok := data[check.ReverseData](byID, "reverse")
	if !ok {
		return false
	}
	for _, l := range rev.Lookups {
		for _, name := range l.Confirmed {
			if d, err := publicsuffix.EffectiveTLDPlusOne(name); err == nil && d == own {
				return true
			}
		}
	}
	return false
}

// bareBehindCDN reports whether the first response for the bare domain came
// through a CDN, which the CNAME check can't see when a provider flattens
// the record.
func bareBehindCDN(byID map[string]check.Result) bool {
	h, ok := data[check.HTTPData](byID, "http")
	if !ok || len(h.Chains) == 0 || len(h.Chains[0].Hops) == 0 {
		return false
	}
	return slices.ContainsFunc(h.Chains[0].Hops[0].Providers, func(p string) bool {
		return strings.HasSuffix(p, "(CDN)")
	})
}

// finalHop is where the www chain ends up, or the bare chain's if www failed.
func finalHop(h check.HTTPData) (check.HTTPHop, bool) {
	for _, i := range []int{1, 0} {
		if i < len(h.Chains) && len(h.Chains[i].Hops) > 0 {
			last := h.Chains[i].Hops[len(h.Chains[i].Hops)-1]
			if last.Status < 400 {
				return last, true
			}
		}
	}
	return check.HTTPHop{}, false
}

func hstsDays(h check.HTTPHop) int {
	for _, f := range h.Headers {
		if f.Label == "strict-transport-security" {
			days, _ := check.ParseHSTS(f.Value)
			return days
		}
	}
	return 0
}
