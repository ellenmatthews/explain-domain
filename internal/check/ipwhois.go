package check

import (
	"context"
	"fmt"
	"strings"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/ellenmatthews/explain-domain/internal/explain"
	"github.com/ellenmatthews/explain-domain/internal/lookup"
	"github.com/ellenmatthews/explain-domain/internal/target"
)

// ipWHOISStart is where every IP lookup begins: IANA knows which regional registry each top-level block was given to.
const ipWHOISStart = "whois.iana.org"

// IPWhois finds who holds the address block containing the domain's first IPv4 address, following WHOIS referrals from IANA.
type IPWhois struct {
	dns   lookup.DNS
	whois lookup.WHOIS
}

// NewIPWhois returns the address owner check.
func NewIPWhois(dns lookup.DNS, w lookup.WHOIS) *IPWhois {
	return &IPWhois{dns: dns, whois: w}
}

// ID implements Check.
func (c *IPWhois) ID() string { return "ipwhois" }

// IPWhoisData is the address owner check's machine-readable result. It holds only these extracted fields, never the raw replies.
type IPWhoisData struct {
	Address  string   `json:"address"`
	Chain    []string `json:"chain"` // WHOIS servers asked, in order
	Range    string   `json:"range,omitempty"`
	NetName  string   `json:"netname,omitempty"`
	Holder   string   `json:"holder,omitempty"`
	Country  string   `json:"country,omitempty"`
	OriginAS string   `json:"origin_as,omitempty"`
	Legacy   bool     `json:"legacy"`
}

// Run implements Check.
func (c *IPWhois) Run(ctx context.Context, d target.Domain) Result {
	var r Result
	addrs, err := lookupAddrs(ctx, c.dns, string(d), dnsmessage.TypeA)
	if err != nil {
		r.Status, r.Err = StatusError, err.Error()
		return r
	}
	if len(addrs) == 0 {
		r.Status, r.Err = StatusSkipped, explain.IPWhoisNoAddress
		return r
	}
	data := IPWhoisData{Address: addrs[0]}

	var stopped, stopErr string
	server := ipWHOISStart
	for len(data.Chain) < maxReferrals && server != "" {
		r.Commands = append(r.Commands, fmt.Sprintf("whois -h %s %s", server, data.Address))
		text, err := c.whois.Query(ctx, server, ipQuery(server, data.Address))
		if err != nil {
			stopped, stopErr = server, err.Error()
			break
		}
		data.Chain = append(data.Chain, server)
		f := parseWHOIS(text)

		// Each registry that describes a network is more specific than the last, so its details replace the earlier ones.
		if block := f.first("inetnum", "netrange"); block != "" {
			data.Range = block
			if cidr := f.first("cidr"); cidr != "" {
				data.Range = cidr
			}
			data.NetName = f.first("netname")
			data.Holder = f.first("org-name", "orgname", "descr", "organization")
			data.Country = f.first("country")
			data.OriginAS = f.first("origin", "originas")
		}
		if isLegacy(f) {
			data.Legacy = true
		}

		next := f.referral()
		if next == server || contains(data.Chain, next) {
			break
		}
		server = next
	}

	if len(data.Chain) == 0 {
		r.Status, r.Err = StatusError, fmt.Sprintf("%s: %s", stopped, stopErr)
		return r
	}
	r.Status, r.Data = StatusOK, data

	var names []string
	for _, s := range data.Chain {
		names = append(names, registryName(s))
	}
	chain := strings.Join(names, " → ")
	r.Values = append(r.Values, Field{"Address", data.Address}, Field{"Referrals", chain})
	for _, f := range []Field{
		{"Block", data.Range}, {"Network name", data.NetName}, {"Holder", data.Holder},
		{"Country", data.Country}, {"Origin AS", data.OriginAS},
	} {
		if f.Value != "" {
			r.Values = append(r.Values, f)
		}
	}

	var cells []string
	for _, v := range []string{data.Range, data.Holder, data.OriginAS} {
		if v != "" {
			cells = append(cells, v)
		}
	}
	if len(cells) > 0 {
		r.Brief = append(r.Brief, strings.Join(cells, "\t"))
	}
	r.Brief = append(r.Brief, chain)

	if data.Range != "" && data.Holder != "" {
		r.Findings = append(r.Findings, Finding{Text: explain.IPWhoisHolder(data.Address, data.Range, data.Holder)})
	}
	if len(data.Chain) > 2 {
		if data.Legacy {
			r.Findings = append(r.Findings, Finding{Text: explain.IPWhoisLegacy(chain)})
		} else {
			r.Findings = append(r.Findings, Finding{Text: explain.IPWhoisReferred(chain)})
		}
	}
	if data.OriginAS != "" {
		r.Findings = append(r.Findings, Finding{Text: explain.IPWhoisOrigin(data.OriginAS)})
	}
	if stopped != "" {
		r.Findings = append(r.Findings, Finding{Text: explain.IPWhoisIncomplete(stopped, stopErr)})
	}
	r.Findings = append(r.Findings, Finding{explain.IPWhoisRecon, Recon})
	return r
}

// ipQuery formats an address lookup for a particular registry. ARIN's "n" limits the answer to network records.
// RIPE-style servers accept "-r", which leaves out the person and role objects holding contact details.
func ipQuery(server, addr string) string {
	switch server {
	case "whois.arin.net":
		return "n " + addr
	case "whois.ripe.net", "whois.apnic.net", "whois.afrinic.net":
		return "-r " + addr
	}
	return addr
}

// isLegacy reports whether a reply describes an early-registration block that has moved between registries.
func isLegacy(f whoisFields) bool {
	if strings.EqualFold(f.first("status"), "LEGACY") {
		return true
	}
	t := strings.ToLower(f.first("nettype"))
	return strings.Contains(t, "early registration") || strings.Contains(t, "transferred")
}
