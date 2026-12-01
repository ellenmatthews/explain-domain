// Package summary combines the results of several checks into a short
// overview of how a domain is set up. Each rule only runs if the checks it
// needs succeeded, so a failed check just means a shorter summary.
package summary

import (
	"fmt"
	"slices"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/ellenmatthews/explain-domain/internal/check"
	"github.com/ellenmatthews/explain-domain/internal/explain"
	"github.com/ellenmatthews/explain-domain/internal/target"
)

// Build returns the summary findings for d.
func Build(d target.Domain, results []check.Result) []check.Finding {
	byID := map[string]check.Result{}
	for _, r := range results {
		byID[r.ID] = r
	}
	own, _ := publicsuffix.EffectiveTLDPlusOne(string(d))

	var fs []check.Finding
	add := func(text string, c check.Concept) { fs = append(fs, check.Finding{Text: text, Concept: c}) }

	// DNS
	if ns, ok := data[check.NSData](byID, "ns"); ok {
		var signed *bool
		if ds, ok := data[check.DNSSECData](byID, "dnssec"); ok {
			signed = &ds.Signed
		}
		add(explain.SummaryDNS(ns.Operators, signed), check.Availability)
	}

	// Hosting of the bare domain, and how www is served
	cname, haveCNAME := data[check.CNAMEData](byID, "cname")
	if ip, ok := data[check.IPWhoisData](byID, "ipwhois"); ok && ip.Holder != "" {
		bare := own
		if haveCNAME {
			bare = cname.Bare.Name
		}
		if reverseInDomain(byID, own) {
			add(explain.SummaryOwnNetwork(bare, ip.Holder, ip.Range), "")
		} else {
			add(explain.SummaryHostedBy(bare, ip.Holder), "")
		}
	}
	if haveCNAME && cname.Bare.Exists && cname.WWW.Exists {
		b, w := cname.Bare, cname.WWW
		switch {
		case w.Role == "CDN":
			add(explain.SummaryWWWCDN(w.Name, w.Provider), check.Availability)
			if b.Role != "CDN" && !bareBehindCDN(byID) {
				add(explain.SummaryOriginExposed(b.Name, w.Name, w.Provider), check.Recon)
			}
		case len(w.Chain) > 0 && w.Chain[len(w.Chain)-1] == b.Name:
			add(explain.SummaryWWWAlias(w.Name, b.Name), "")
		case !cname.Different:
			add(explain.SummaryWWWSame(w.Name, b.Name), "")
		}
	}

	// HTTPS
	if h, ok := data[check.HTTPData](byID, "http"); ok {
		if final, ok := finalHop(h); ok {
			add(explain.SummaryHTTPS(final.URL, hstsDays(final)), check.Confidentiality)
		}
	}

	// Registration
	if w, ok := data[check.DomainWhoisData](byID, "domainwhois"); ok {
		locked := slices.ContainsFunc(w.Statuses, func(s string) bool {
			return strings.HasSuffix(strings.ToLower(s), "transferprohibited")
		})
		add(explain.SummaryRegistration(w.Registrar, w.Expires, locked, string(w.Contacts)), "")
	}

	// What anyone can see
	if visible := visibleItems(byID); len(visible) > 0 {
		add(explain.SummaryVisible(visible), check.Recon)
	}

	// What couldn't be checked
	var missing []string
	for _, r := range results {
		if r.Status != check.StatusOK {
			missing = append(missing, fmt.Sprintf("%s (%s)", r.Title, r.Status))
		}
	}
	if len(missing) > 0 {
		add(explain.SummaryNotChecked(missing), "")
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

func visibleItems(byID map[string]check.Result) []string {
	var items []string
	if h, ok := data[check.HTTPData](byID, "http"); ok {
		var banners []string
		for _, ch := range h.Chains {
			for _, hop := range ch.Hops {
				if slices.ContainsFunc(hop.Providers, func(p string) bool { return strings.HasSuffix(p, "(CDN)") }) {
					continue
				}
				for _, f := range hop.Headers {
					if f.Label == "server" && !slices.Contains(banners, f.Value) {
						banners = append(banners, f.Value)
					}
				}
			}
		}
		if len(banners) > 0 {
			items = append(items, explain.VisibleBanners(banners))
		}
	}
	if w, ok := data[check.DomainWhoisData](byID, "domainwhois"); ok {
		switch w.Contacts {
		case check.ContactsPublic:
			items = append(items, explain.VisibleContacts)
		case check.ContactsOrg:
			items = append(items, explain.VisibleOrgContacts)
		}
	}
	if tr, ok := data[check.TraceData](byID, "traceroute"); ok {
		for _, hop := range tr.Hops {
			if len(hop.Responders) > 0 && hop.Responders[0].Name != "" && hop.Operator != "private network" {
				items = append(items, explain.VisibleRouterNames)
				break
			}
		}
	}
	return items
}
