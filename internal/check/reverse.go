package check

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/publicsuffix"

	"github.com/ellenmatthews/explain-domain/internal/explain"
	"github.com/ellenmatthews/explain-domain/internal/lookup"
	"github.com/ellenmatthews/explain-domain/internal/target"
)

// maxReverse caps how many addresses get a reverse lookup.
const maxReverse = 4

// Reverse looks up the reverse DNS name of each of the domain's IPv4 addresses and checks whether that name points back to the address.
type Reverse struct {
	dns lookup.DNS
}

// NewReverse returns the reverse DNS check.
func NewReverse(dns lookup.DNS) *Reverse {
	return &Reverse{dns: dns}
}

// ID implements Check.
func (c *Reverse) ID() string { return "reverse" }

// ReverseData is the reverse DNS check's machine-readable result.
type ReverseData struct {
	Lookups []ReverseLookup `json:"lookups"`
}

// ReverseLookup is the reverse DNS result for one address.
type ReverseLookup struct {
	Address     string   `json:"address"`
	ReverseName string   `json:"reverse_name"` // e.g. 10.2.0.192.in-addr.arpa
	Names       []string `json:"names,omitempty"`
	Confirmed   []string `json:"confirmed,omitempty"` // names whose A records include Address
}

// Run implements Check.
func (c *Reverse) Run(ctx context.Context, d target.Domain) Result {
	var r Result
	addrs, err := lookupAddrs(ctx, c.dns, string(d), dnsmessage.TypeA)
	if err != nil {
		r.Status, r.Err = StatusError, err.Error()
		return r
	}
	if len(addrs) == 0 {
		r.Status, r.Err = StatusSkipped, explain.ReverseNoAddress
		return r
	}
	if len(addrs) > maxReverse {
		addrs = addrs[:maxReverse]
	}

	var data ReverseData
	for _, addr := range addrs {
		rl, err := c.reverse(ctx, addr)
		if err != nil {
			r.Status, r.Err = StatusError, err.Error()
			return r
		}
		data.Lookups = append(data.Lookups, rl)
	}
	r.Status, r.Data = StatusOK, data

	own, _ := publicsuffix.EffectiveTLDPlusOne(string(d))
	sameDomain := false
	for _, rl := range data.Lookups {
		r.Commands = append(r.Commands, fmt.Sprintf("dig -x %s +short", rl.Address))
		if len(rl.Names) == 0 {
			r.Values = append(r.Values, Field{rl.Address, "no PTR record"})
			r.Findings = append(r.Findings, Finding{Text: explain.ReverseNone(rl.Address)})
			continue
		}
		for _, name := range rl.Names {
			r.Commands = append(r.Commands, fmt.Sprintf("dig A %s +short", name))
			if contains(rl.Confirmed, name) {
				r.Values = append(r.Values, Field{rl.Address, "→ " + name + "  (points back)"})
				r.Findings = append(r.Findings, Finding{Text: explain.ReverseConfirmed(rl.Address, name)})
			} else {
				r.Values = append(r.Values, Field{rl.Address, "→ " + name + "  (doesn't point back)"})
				r.Findings = append(r.Findings, Finding{Text: explain.ReverseMismatch(rl.Address, name)})
			}
			if registrableDomain(name) == own {
				sameDomain = true
			}
		}
	}
	for _, f := range r.Values {
		r.Brief = append(r.Brief, f.Label+"\t"+f.Value)
	}
	if sameDomain {
		r.Findings = append(r.Findings, Finding{Text: explain.ReverseSameDomain(own)})
	}
	for _, rl := range data.Lookups {
		if len(rl.Names) > 0 {
			r.Findings = append(r.Findings, Finding{explain.ReverseRecon, Recon})
			break
		}
	}
	return r
}

// reverse looks up addr's PTR names, then each name's A records.
func (c *Reverse) reverse(ctx context.Context, addr string) (ReverseLookup, error) {
	rl := ReverseLookup{Address: addr}
	ip, err := netip.ParseAddr(addr)
	if err != nil || !ip.Is4() {
		return rl, fmt.Errorf("%q isn't an IPv4 address", addr)
	}
	rl.ReverseName = reverseName(ip)

	resp, err := c.dns.Lookup(ctx, rl.ReverseName, dnsmessage.TypePTR)
	if err != nil {
		return rl, err
	}
	for _, a := range resp.Answers {
		if a.Type == dnsmessage.TypePTR && a.Name == rl.ReverseName {
			rl.Names = append(rl.Names, a.Value)
		}
	}

	for _, name := range rl.Names {
		forward, err := lookupAddrs(ctx, c.dns, name, dnsmessage.TypeA)
		if errors.Is(err, errNoDomain) {
			continue // the reverse name doesn't exist going forwards
		}
		if err != nil {
			return rl, err
		}
		if contains(forward, addr) {
			rl.Confirmed = append(rl.Confirmed, name)
		}
	}
	return rl, nil
}

// reverseName returns the in-addr.arpa name for an IPv4 address. The bytes are reversed because DNS names get more specific from right to left, while addresses get more specific from left to right.
// Reversing them lets the owner of 192.0.2.0/24 be delegated 2.0.192.in-addr.arpa like any zone.
func reverseName(ip netip.Addr) string {
	b := ip.As4()
	return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", b[3], b[2], b[1], b[0])
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
