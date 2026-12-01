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

// maxChain caps how many aliases are followed, in case of a CNAME loop.
const maxChain = 10

// CNAME compares how the bare domain and its www name are set up.
type CNAME struct {
	dns       lookup.DNS
	providers *providers.Set
}

// NewCNAME returns the alias check.
func NewCNAME(dns lookup.DNS, p *providers.Set) *CNAME {
	return &CNAME{dns: dns, providers: p}
}

// ID implements Check.
func (c *CNAME) ID() string { return "cname" }

// CNAMEData is the alias check's machine-readable result.
type CNAMEData struct {
	Bare      NameSetup `json:"bare"`
	WWW       NameSetup `json:"www"`
	Different bool      `json:"different"`
}

// NameSetup is how one name resolves.
type NameSetup struct {
	Name      string   `json:"name"`
	Exists    bool     `json:"exists"`
	Chain     []string `json:"chain,omitempty"` // aliases followed, in order
	Addresses []string `json:"addresses,omitempty"`
	Provider  string   `json:"provider,omitempty"` // first provider found along the chain
	Role      string   `json:"role,omitempty"`
}

// Run implements Check. If the input starts with www., the bare domain is the rest of it, so www.example.com compares example.com with itself.
func (c *CNAME) Run(ctx context.Context, d target.Domain) Result {
	bare, www := bareAndWWW(d)
	r := Result{Commands: []string{
		fmt.Sprintf("dig CNAME %s +short", bare),
		fmt.Sprintf("dig CNAME %s +short", www),
	}}

	b, err := c.resolve(ctx, bare)
	if err != nil {
		r.Status, r.Err = StatusError, err.Error()
		return r
	}
	w, err := c.resolve(ctx, www)
	if err != nil {
		r.Status, r.Err = StatusError, err.Error()
		return r
	}

	data := CNAMEData{Bare: b, WWW: w}
	r.Values = []Field{{bare, describeSetup(b)}, {www, describeSetup(w)}}
	for _, f := range r.Values {
		r.Brief = append(r.Brief, f.Label+"\t"+f.Value)
	}

	switch {
	case !b.Exists || !w.Exists:
		for _, s := range []NameSetup{b, w} {
			if !s.Exists {
				r.Findings = append(r.Findings, Finding{Text: explain.CNAMEMissing(s.Name)})
			}
		}
	case len(w.Chain) > 0 && w.Chain[len(w.Chain)-1] == bare:
		r.Findings = append(r.Findings, Finding{Text: explain.CNAMEToBare(www, bare)})
	case len(b.Chain) == 0 && len(w.Chain) == 0 && slices.Equal(b.Addresses, w.Addresses):
		r.Findings = append(r.Findings, Finding{Text: explain.CNAMESame})
	default:
		data.Different = true
		r.Findings = append(r.Findings, Finding{Text: explain.CNAMEDifferent(bare, setupSummary(b), www, setupSummary(w))})
	}

	for _, s := range []NameSetup{b, w} {
		if s.Role == "CDN" {
			r.Findings = append(r.Findings, Finding{explain.CNAMECDN(s.Name, s.Provider), Availability})
		}
	}
	if b.Exists && len(b.Chain) == 0 && len(w.Chain) > 0 && w.Chain[len(w.Chain)-1] != bare && isRegistrable(bare) {
		r.Findings = append(r.Findings, Finding{Text: explain.CNAMEApex})
	}

	r.Status, r.Data = StatusOK, data
	return r
}

// resolve asks for name's A records and follows the CNAME chain in the answer. The resolver has already followed the chain; this just reads it.
func (c *CNAME) resolve(ctx context.Context, name string) (NameSetup, error) {
	s := NameSetup{Name: name}
	resp, err := c.dns.Lookup(ctx, name, dnsmessage.TypeA)
	if err != nil {
		return s, err
	}
	if resp.RCode == dnsmessage.RCodeNameError {
		return s, nil
	}

	aliases := map[string]string{}
	for _, a := range resp.Answers {
		if a.Type == dnsmessage.TypeCNAME {
			aliases[a.Name] = a.Value
		}
	}
	current := name
	for range maxChain {
		next, ok := aliases[current]
		if !ok {
			break
		}
		s.Chain = append(s.Chain, next)
		if s.Provider == "" {
			if p, ok := c.providers.MatchHost(next); ok {
				s.Provider, s.Role = p.Name, p.Role
			}
		}
		current = next
	}
	for _, a := range resp.Answers {
		if a.Type == dnsmessage.TypeA && a.Name == current {
			s.Addresses = append(s.Addresses, a.Value)
		}
	}
	slices.Sort(s.Addresses)
	s.Exists = len(s.Addresses) > 0 || len(s.Chain) > 0
	return s, nil
}

func describeSetup(s NameSetup) string {
	switch {
	case !s.Exists:
		return "doesn't resolve"
	case len(s.Chain) == 0:
		return "no CNAME"
	}
	desc := "→ " + strings.Join(s.Chain, " → ")
	if s.Provider != "" {
		desc += fmt.Sprintf("  (%s, %s)", s.Provider, s.Role)
	}
	return desc
}

func setupSummary(s NameSetup) string {
	if len(s.Chain) == 0 {
		return explain.CNAMEDescDirect
	}
	return explain.CNAMEDescAlias(s.Chain[len(s.Chain)-1], s.Provider)
}

func isRegistrable(name string) bool {
	d, err := publicsuffix.EffectiveTLDPlusOne(name)
	return err == nil && d == name
}

// bareAndWWW returns the bare and www forms of d. If d already starts with www., the bare domain is the rest of it.
func bareAndWWW(d target.Domain) (bare, www string) {
	if rest, ok := strings.CutPrefix(string(d), "www."); ok {
		return rest, string(d)
	}
	return string(d), string(d.WWW())
}
