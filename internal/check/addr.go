package check

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/ellenmatthews/explain-domain/internal/explain"
	"github.com/ellenmatthews/explain-domain/internal/lookup"
	"github.com/ellenmatthews/explain-domain/internal/target"
)

// Addr looks up the IPv4 (A) and IPv6 (AAAA) addresses of the bare domain.
type Addr struct {
	dns lookup.DNS
}

// NewAddr returns the address check.
func NewAddr(dns lookup.DNS) *Addr {
	return &Addr{dns: dns}
}

// ID implements Check.
func (c *Addr) ID() string { return "addr" }

// AddrData is the address check's machine-readable result.
type AddrData struct {
	IPv4 []string `json:"ipv4"`
	IPv6 []string `json:"ipv6"`
}

// Run implements Check.
func (c *Addr) Run(ctx context.Context, d target.Domain) Result {
	r := Result{Commands: []string{
		fmt.Sprintf("dig A %s +short", d),
		fmt.Sprintf("dig AAAA %s +short", d),
	}}

	v4, err := lookupAddrs(ctx, c.dns, string(d), dnsmessage.TypeA)
	if err != nil {
		r.Status, r.Err = StatusError, err.Error()
		return r
	}
	v6, err := lookupAddrs(ctx, c.dns, string(d), dnsmessage.TypeAAAA)
	if err != nil {
		r.Status, r.Err = StatusError, err.Error()
		return r
	}

	r.Status, r.Data = StatusOK, AddrData{IPv4: v4, IPv6: v6}
	for _, a := range v4 {
		r.Values = append(r.Values, Field{"IPv4", a})
	}
	for _, a := range v6 {
		r.Values = append(r.Values, Field{"IPv6", a})
	}
	for _, f := range r.Values {
		r.Brief = append(r.Brief, f.Label+"\t"+f.Value)
	}

	switch {
	case len(v4) == 0 && len(v6) == 0:
		r.Findings = append(r.Findings, Finding{Text: explain.AddrNone})
		return r
	case len(v6) == 0:
		r.Findings = append(r.Findings, Finding{Text: explain.AddrIPv4Only})
	case len(v4) > 0:
		r.Findings = append(r.Findings, Finding{Text: explain.AddrDualStack})
	}
	if len(v4) > 1 {
		r.Findings = append(r.Findings, Finding{explain.AddrMultiple(len(v4), "IPv4"), Availability})
	}
	if len(v6) > 1 {
		r.Findings = append(r.Findings, Finding{explain.AddrMultiple(len(v6), "IPv6"), Availability})
	}
	for _, a := range slices.Concat(v4, v6) {
		if ip := netip.MustParseAddr(a); ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			r.Findings = append(r.Findings, Finding{explain.AddrPrivate(a), Recon})
		}
	}
	return r
}

// errNoDomain is returned when a name doesn't exist (NXDOMAIN).
var errNoDomain = errors.New(explain.NoDomain)

// lookupAddrs returns the sorted addresses of type t for name. If name is an alias, the resolver follows the CNAME chain and the addresses belong to the
// final name, so every record of type t in the answer counts.
func lookupAddrs(ctx context.Context, dns lookup.DNS, name string, t dnsmessage.Type) ([]string, error) {
	resp, err := dns.Lookup(ctx, name, t)
	if err != nil {
		return nil, err
	}
	if resp.RCode == dnsmessage.RCodeNameError {
		return nil, fmt.Errorf("%s: %w", name, errNoDomain)
	}
	var addrs []string
	for _, a := range resp.Answers {
		if a.Type == t {
			addrs = append(addrs, a.Value)
		}
	}
	slices.SortFunc(addrs, func(a, b string) int {
		return netip.MustParseAddr(a).Compare(netip.MustParseAddr(b))
	})
	return addrs, nil
}
