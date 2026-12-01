package check

import (
	"strings"
)

// WHOIS replies are loosely formatted text: mostly "key: value" lines, with comments starting with % or #.
// Different registries use different keys for the same thing (inetnum vs NetRange), so these helpers only pull out the few fields the checks need.
// Raw replies are never kept, because they often contain people's names, emails and phone numbers.

// maxReferrals caps how many WHOIS servers a lookup is passed between.
const maxReferrals = 5

// whoisFields holds every "key: value" line of a reply.
// Keys are lowercased; values keep their original order.
type whoisFields map[string][]string

func parseWHOIS(text string) whoisFields {
	f := whoisFields{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '%' || line[0] == '#' {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		if v = strings.TrimSpace(v); v != "" {
			f[k] = append(f[k], v)
		}
	}
	return f
}

// first returns the first non-empty value among keys, tried in order.
func (f whoisFields) first(keys ...string) string {
	for _, k := range keys {
		if vs := f[k]; len(vs) > 0 {
			return vs[0]
		}
	}
	return ""
}

// referral returns the next WHOIS server a reply points to, or "". IANA uses "refer:" and "whois:".
// ARIN uses "ReferralServer: whois://…" (and "ResourceLink:" for blocks transferred to another registry).
// Domain registries use "Registrar WHOIS Server:".
func (f whoisFields) referral() string {
	for _, k := range []string{"refer", "whois", "referralserver", "registrar whois server", "resourcelink"} {
		for _, v := range f[k] {
			if host := whoisHost(v); host != "" {
				return host
			}
		}
	}
	return ""
}

// whoisHost extracts a port-43 WHOIS server name from a referral value, or
// returns "" for anything else (web links, rwhois on other ports).
func whoisHost(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	if strings.Contains(v, "://") && !strings.HasPrefix(v, "whois://") {
		return "" // e.g. https://… or rwhois://…
	}
	v = strings.TrimPrefix(v, "whois://")
	v = strings.TrimSuffix(v, "/")
	if host, port, ok := strings.Cut(v, ":"); ok {
		if port != "43" {
			return ""
		}
		v = host
	}
	if v == "" || strings.ContainsAny(v, " /") || !strings.Contains(v, ".") {
		return ""
	}
	return v
}

// registryName gives a friendly name for well-known WHOIS servers.
func registryName(server string) string {
	switch server {
	case "whois.iana.org":
		return "IANA"
	case "whois.arin.net":
		return "ARIN"
	case "whois.ripe.net":
		return "RIPE NCC"
	case "whois.apnic.net":
		return "APNIC"
	case "whois.lacnic.net":
		return "LACNIC"
	case "whois.afrinic.net":
		return "AFRINIC"
	}
	return server
}
