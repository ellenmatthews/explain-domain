package check

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/publicsuffix"

	"github.com/ellenmatthews/explain-domain/internal/explain"
	"github.com/ellenmatthews/explain-domain/internal/lookup"
	"github.com/ellenmatthews/explain-domain/internal/providers"
	"github.com/ellenmatthews/explain-domain/internal/target"
)

// NS lists the domain's nameservers and groups them by who runs them.
type NS struct {
	dns       lookup.DNS
	providers *providers.Set
}

// NewNS returns the nameserver check.
func NewNS(dns lookup.DNS, p *providers.Set) *NS {
	return &NS{dns: dns, providers: p}
}

// ID implements Check.
func (c *NS) ID() string { return "ns" }

// NSData is the NS check's machine-readable result.
type NSData struct {
	Zone        string       `json:"zone"`
	Nameservers []Nameserver `json:"nameservers"`
	Operators   []string     `json:"operators"`
}

// Nameserver is one NS record and who appears to run it.
type Nameserver struct {
	Host       string `json:"host"`
	Operator   string `json:"operator"`       // provider name, or the host's registrable domain
	Role       string `json:"role,omitempty"` // from providers.json, e.g. "DNS"
	SelfHosted bool   `json:"self_hosted"`    // run by the domain's own organisation
}

// Run implements Check.
func (c *NS) Run(ctx context.Context, d target.Domain) Result {
	zone, hosts, err := c.findZone(ctx, d)
	r := Result{Commands: []string{fmt.Sprintf("dig NS %s +short", zone)}}
	if err != nil {
		r.Status, r.Err = StatusError, err.Error()
		return r
	}

	own, _ := publicsuffix.EffectiveTLDPlusOne(string(d))
	data := NSData{Zone: zone}
	for _, h := range hosts {
		ns := Nameserver{Host: h}
		if p, ok := c.providers.MatchHost(h); ok {
			ns.Operator, ns.Role = p.Name, p.Role
		} else {
			ns.Operator = registrableDomain(h)
			ns.SelfHosted = ns.Operator == own
		}
		data.Nameservers = append(data.Nameservers, ns)
	}
	// Self-hosted nameservers first, then alphabetical. Resolvers return NS
	// records in a varying order, so sorting keeps the output stable.
	slices.SortFunc(data.Nameservers, func(a, b Nameserver) int {
		if a.SelfHosted != b.SelfHosted {
			if a.SelfHosted {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Host, b.Host)
	})
	for _, ns := range data.Nameservers {
		if !slices.Contains(data.Operators, ns.Operator) {
			data.Operators = append(data.Operators, ns.Operator)
		}
	}

	r.Status, r.Data = StatusOK, data
	if zone != string(d) {
		r.Values = append(r.Values, Field{"Zone", zone})
	}
	for _, ns := range data.Nameservers {
		r.Values = append(r.Values, Field{"Nameserver", ns.Host + "  " + describe(ns)})
		r.Brief = append(r.Brief, ns.Host+"\t"+strings.Trim(describe(ns), "()"))
	}
	if zone != string(d) {
		r.Brief = append(r.Brief, "(zone "+zone+")")
	}

	if zone != string(d) {
		r.Findings = append(r.Findings, Finding{Text: explain.NSParentZone(string(d), zone)})
	}
	if len(hosts) == 1 {
		r.Findings = append(r.Findings, Finding{explain.NSSingle, Availability})
	}
	switch {
	case len(data.Operators) == 1 && len(hosts) > 1:
		r.Findings = append(r.Findings, Finding{explain.NSOneOperator(data.Operators[0]), Availability})
	case len(data.Operators) > 1:
		r.Findings = append(r.Findings, Finding{explain.NSManyOperators(data.Operators), Availability})
	}
	return r
}

// findZone returns the nearest zone at or above d that has NS records,
// stopping at the registrable domain. A name like www.example.com usually
// has no NS records of its own because it lives inside example.com's zone.
func (c *NS) findZone(ctx context.Context, d target.Domain) (string, []string, error) {
	top, err := publicsuffix.EffectiveTLDPlusOne(string(d))
	if err != nil {
		return string(d), nil, fmt.Errorf("%s is a public suffix, not a registrable domain", d)
	}
	for name := string(d); ; name = name[strings.Index(name, ".")+1:] {
		resp, err := c.dns.Lookup(ctx, name, dnsmessage.TypeNS)
		if err != nil {
			return name, nil, err
		}
		if resp.RCode == dnsmessage.RCodeNameError {
			return name, nil, fmt.Errorf("%s: %s", name, explain.NoDomain)
		}
		var hosts []string
		for _, a := range resp.Answers {
			// Skip CNAMEs and anything for another name, e.g. when www is
			// an alias for a name in someone else's zone.
			if a.Type == dnsmessage.TypeNS && a.Name == name {
				hosts = append(hosts, a.Value)
			}
		}
		if len(hosts) > 0 {
			return name, hosts, nil
		}
		if name == top {
			return name, nil, fmt.Errorf("%s", explain.NSNoneFound)
		}
	}
}

func registrableDomain(host string) string {
	if d, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
		return d
	}
	return host
}

func describe(ns Nameserver) string {
	switch {
	case ns.Role != "" && ns.Role != "DNS": // every nameserver is DNS, so only other roles are worth saying
		return fmt.Sprintf("(%s, %s)", ns.Operator, ns.Role)
	case ns.Role == "DNS":
		return fmt.Sprintf("(%s)", ns.Operator)
	case ns.SelfHosted:
		return fmt.Sprintf("(%s, self-hosted)", ns.Operator)
	default:
		return fmt.Sprintf("(%s)", ns.Operator)
	}
}
