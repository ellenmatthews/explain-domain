// Package explain holds all of the tool's explanatory prose: the title and
// "What it is" text for each check, and the wording of every "Meaning"
// finding. Keeping it in one file means it can be reviewed and rewritten
// without touching any lookup or rule logic.
package explain

import (
	"fmt"
	"strings"
)

// Info is the fixed text for one check.
type Info struct {
	Title string
	Short string // label in the compact view's left column
	About string
}

// checks maps a check ID to its text. Entries are added alongside each check.
var checks = map[string]Info{
	"ns": {
		Title: "Nameservers (NS)",
		Short: "NAMESERVERS",
		About: "The servers that hold the domain's official DNS records. Every lookup of the domain is answered by one of them, so if they all stop responding, the domain stops working. Running them on separate networks, or with separate organisations, means one outage can't take them all down.",
	},
	"addr": {
		Title: "Addresses (A / AAAA)",
		Short: "ADDRESSES",
		About: "A records give the IPv4 address a name points to, and AAAA records give the IPv6 address. This is where the domain actually lives: the address a browser connects to.",
	},
	"cname": {
		Title: "Aliases (CNAME)",
		Short: "CNAME",
		About: "A CNAME makes one name an alias for another, so lookups of it continue at the target name instead. Comparing the bare domain with www shows whether they're served the same way, or whether one goes through a CDN or other provider.",
	},
	"dnssec": {
		Title: "DNSSEC (DS)",
		Short: "DNSSEC",
		About: "DNSSEC adds digital signatures to DNS records, so a resolver can check an answer really came from the domain's owner and wasn't forged. A DS record, published in the parent zone, links the domain's signing key into a chain of trust that runs up to the DNS root.",
	},
	"reverse": {
		Title: "Reverse DNS (PTR)",
		Short: "REVERSE DNS",
		About: "Normal DNS maps a name to an address; reverse DNS goes the other way, finding the name for an address. The owner of the IP address block controls the answer, so it hints at who runs the server. Looking the name up again checks whether the two directions agree.",
	},
	"http": {
		Title: "Web server (HTTP)",
		Short: "HTTP",
		About: "Asks the web server for just the headers of the home page, following any redirects. The headers show where visitors end up, what sits in front of the server (a CDN or load balancer), and which browser security protections the site turns on.",
	},
	"ipwhois": {
		Title: "Address owner (IP WHOIS)",
		Short: "IP OWNER",
		About: "Regional registries (ARIN, RIPE NCC, APNIC and others) record who each block of IP addresses is assigned to. Asking IANA first and following its referrals finds the registry responsible, which says who holds the block containing the domain's address and which network routes it.",
	},
	"domainwhois": {
		Title: "Registration (domain WHOIS)",
		Short: "REGISTRATION",
		About: "The domain's registration record: which registrar it was registered through, when it was created and when it's due for renewal, which locks protect it from being changed or transferred, and whether the owner's contact details are public. This is about the name itself, not the network the site runs on.",
	},
	"traceroute": {
		Title: "Route (traceroute)",
		Short: "ROUTE",
		About: "Shows the path packets take from this machine to the server, one router at a time. Each probe is sent with a hop limit (TTL) one higher than the last; the router where it runs out sends back an ICMP \"time exceeded\" message, revealing itself. Router names often show which network they belong to.",
	},
}

// For returns the text for a check ID. Unknown IDs get the ID as the title,
// so a missing entry is obvious in the output rather than silently blank.
func For(id string) Info {
	if info, ok := checks[id]; ok {
		return info
	}
	return Info{Title: id, Short: strings.ToUpper(id)}
}

// Shared

const NoDomain = "the domain doesn't exist (NXDOMAIN)"

// Nameservers (ns)

const NSNoneFound = "no nameservers found for the domain or its parents"

const NSSingle = "Only one nameserver is listed. If it stops answering, the domain stops working. RFC 2182 recommends at least two, on separate networks."

// NSOneOperator is used when every nameserver belongs to the same organisation.
func NSOneOperator(operator string) string {
	return fmt.Sprintf("All the nameservers appear to be run by %s. Having several servers protects against one failing, but an outage or attack affecting %s could take them all down together.", operator, operator)
}

// NSManyOperators is used when the nameservers are spread across organisations.
func NSManyOperators(operators []string) string {
	return fmt.Sprintf("The nameservers appear to be run by %d separate organisations (%s), so DNS should keep answering if one of them has an outage.", len(operators), strings.Join(operators, ", "))
}

// NSParentZone is used when the domain itself has no NS records, so the
// lookup moved up to the zone that does.
func NSParentZone(domain, zone string) string {
	return fmt.Sprintf("%s doesn't have its own nameservers; it's part of the %s zone, so these are %s's nameservers.", domain, zone, zone)
}

// Addresses (addr)

const AddrNone = "The bare domain has no addresses, so it doesn't point at a server. The website may only be reachable at www."

const AddrIPv4Only = "There's no IPv6 address, so the domain is only reachable over IPv4."

const AddrDualStack = "The domain has both IPv4 and IPv6 addresses, so it can be reached over either."

// AddrMultiple is used when there's more than one address of the same kind.
func AddrMultiple(n int, kind string) string {
	return fmt.Sprintf("There are %d %s addresses. Visitors are spread across them, and if one stops responding, clients can try another.", n, kind)
}

// AddrPrivate is used for addresses that can't be reached from the internet.
func AddrPrivate(addr string) string {
	return fmt.Sprintf("%s is a private address that can't be reached from the internet. Publishing it in public DNS reveals part of the internal network's layout.", addr)
}

// Aliases (cname)

// CNAMEMissing is used when one of the two names doesn't resolve at all.
func CNAMEMissing(name string) string {
	return fmt.Sprintf("%s has no address, so visitors who use that name won't reach a site.", name)
}

// CNAMEToBare is used when www is an alias for the bare domain.
func CNAMEToBare(www, bare string) string {
	return fmt.Sprintf("%s is an alias for %s, so both names reach the same server.", www, bare)
}

const CNAMESame = "Neither name is an alias, and both point at the same addresses, so they're set up the same way."

// CNAMEDifferent flags a bare domain and www that are set up differently.
// Each description finishes a sentence starting with the name, e.g. "points straight at its own addresses".
func CNAMEDifferent(bare, bareDesc, www, wwwDesc string) string {
	return fmt.Sprintf("The two names are set up differently: %s %s, while %s %s.", bare, bareDesc, www, wwwDesc)
}

const CNAMEDescDirect = "points straight at an IP address"

// CNAMEDescAlias describes a name that's an alias, for CNAMEDifferent.
func CNAMEDescAlias(target, provider string) string {
	if provider != "" {
		return fmt.Sprintf("goes through %s (%s)", provider, target)
	}
	return "is an alias for " + target
}

// CNAMECDN is used when a name is served through a CDN.
func CNAMECDN(name, provider string) string {
	return fmt.Sprintf("%s is served through %s's CDN. Visitors connect to %s's servers, which serve cached copies and filter traffic before it reaches the origin server.", name, provider, provider)
}

const CNAMEApex = "The bare domain can't be an alias itself (a CNAME at the top of a zone would clash with its NS records), so it's common for only www to use one."

// DNSSEC (dnssec)

// DNSSECSigned is used when the parent zone publishes a DS record.
func DNSSECSigned(zone, parent string) string {
	return fmt.Sprintf("A DS record for %s is published in the %s zone, so resolvers that check DNSSEC can verify its answers came from its owner and weren't forged on the way, for example by cache poisoning.", zone, parent)
}

// DNSSECUnsigned is used when there's no DS record.
func DNSSECUnsigned(zone string) string {
	return fmt.Sprintf("No DS record is published, so resolvers can't verify %s's DNS answers. That leaves room for forged answers, such as in a cache poisoning attack, to send visitors to the wrong address. Unsigned domains are common, and HTTPS still protects the connection itself.", zone)
}

const DNSSECWeakDigest = "A DS record uses a SHA-1 digest, which is considered weak and is being phased out in favour of SHA-256."

// Reverse DNS (reverse)

const ReverseNoAddress = "no IPv4 address to look up"

// ReverseNone is used when an address has no reverse name.
func ReverseNone(addr string) string {
	return fmt.Sprintf("%s has no reverse DNS name. This is common for cloud and CDN addresses, where the provider doesn't set one for each customer.", addr)
}

// ReverseConfirmed is used when the reverse name points back to the address.
func ReverseConfirmed(addr, name string) string {
	return fmt.Sprintf("%s points back to %s, so the forward and reverse records agree.", name, addr)
}

// ReverseMismatch is used when the reverse name doesn't point back.
func ReverseMismatch(addr, name string) string {
	return fmt.Sprintf("%s's reverse name is %s, but that name doesn't point back to it. This is often a leftover record from an address being reused.", addr, name)
}

// ReverseSameDomain is used when the reverse name is inside the domain itself.
func ReverseSameDomain(domain string) string {
	return fmt.Sprintf("The reverse name sits inside %s itself, which suggests the organisation runs the server, or the address block, itself.", domain)
}

const ReverseRecon = "Reverse names are public, so anyone can look them up. Names that describe a server's role or location give away information about the infrastructure."

// Web server (http)

// HTTPRedirects describes where a starting URL ends up.
func HTTPRedirects(start, final string, hops int, permanent bool) string {
	kind := "temporary"
	if permanent {
		kind = "permanent"
	}
	plural := "s"
	if hops == 1 {
		plural = ""
	}
	return fmt.Sprintf("%s ends up at %s after %d %s redirect%s.", start, final, hops, kind, plural)
}

// HTTPFailed is used when a starting URL couldn't be fetched at all.
func HTTPFailed(start, err string) string {
	return fmt.Sprintf("%s couldn't be reached (%s), so visitors using that address won't get a page.", start, err)
}

// HTTPDowngrade is used when a redirect leads from HTTPS to plain HTTP.
func HTTPDowngrade(url string) string {
	return fmt.Sprintf("A redirect leads to %s, which is plain HTTP. Anything sent from there onwards isn't encrypted and can be read or changed in transit.", url)
}

// HTTPCDN is used when a response came through a CDN.
func HTTPCDN(provider string) string {
	return fmt.Sprintf("Responses come through %s's CDN, whose headers reveal little about the server behind it.", provider)
}

// HTTPBanner is used when a Server header names the software in use.
func HTTPBanner(value string, version bool) string {
	if version {
		return fmt.Sprintf("The Server header (%q) names the software and its version, which tells an attacker exactly which known vulnerabilities to look up.", value)
	}
	return fmt.Sprintf("The Server header (%q) names the software or device in use, which helps an attacker narrow down what to look up vulnerabilities for.", value)
}

// HTTPHSTS is used when the final page sends Strict-Transport-Security.
func HTTPHSTS(url string, days int, preload bool) string {
	msg := fmt.Sprintf("%s sends HSTS, so browsers that have visited will only use HTTPS for it for the next %d days. That stops an attacker downgrading them to plain HTTP to read their traffic.", url, days)
	if preload {
		msg += " It also asks to be on browsers' built-in preload list, which protects even the first visit."
	}
	return msg
}

// HTTPNoHSTS is used when the final page doesn't send HSTS.
func HTTPNoHSTS(url string) string {
	return fmt.Sprintf("%s doesn't send HSTS, so a browser could be tricked into using plain HTTP, where traffic can be read, before reaching the HTTPS site.", url)
}

// HTTPMissingHeaders lists browser protections the final page doesn't turn on.
func HTTPMissingHeaders(url string, missing []string) string {
	return fmt.Sprintf("%s doesn't send %s. These headers turn on browser protections (against clickjacking, content-type sniffing and injected scripts); not sending them isn't a weakness on its own.", url, strings.Join(missing, ", "))
}

// Address owner (ipwhois)

const IPWhoisNoAddress = "no IPv4 address to look up"

// IPWhoisHolder says which block the address is in and who holds it.
func IPWhoisHolder(addr, block, holder string) string {
	return fmt.Sprintf("%s is in the block %s, held by %s. If that's the organisation behind the domain, the site is served from its own network; if it's a cloud or hosting company, the site is hosted with them.", addr, block, holder)
}

// IPWhoisLegacy explains a referral chain that bounced between registries.
func IPWhoisLegacy(chain string) string {
	return fmt.Sprintf("The lookup was passed along %s. This is an older (legacy) block that was first handed out by one registry and later moved to another, which is why the answer bounced between them.", chain)
}

// IPWhoisReferred explains an ordinary referral chain.
func IPWhoisReferred(chain string) string {
	return fmt.Sprintf("The lookup was passed along %s: each registry hands the question to the one responsible for that part of the address space.", chain)
}

// IPWhoisOrigin explains the origin AS.
func IPWhoisOrigin(as string) string {
	return fmt.Sprintf("%s is the network that announces this block to the rest of the internet (using BGP), so traffic to the address is routed to it.", as)
}

// IPWhoisIncomplete is used when a later registry in the chain didn't answer.
func IPWhoisIncomplete(server, err string) string {
	return fmt.Sprintf("%s didn't answer (%s), so these details come from an earlier registry and may be less specific.", server, err)
}

const IPWhoisRecon = "Address registration records are public and often list technical and abuse contacts for the people who run the network, which helps map an organisation's infrastructure. This tool doesn't keep those contact details."

// Registration (domainwhois)

const DomainWhoisNothing = "no registration details found over WHOIS"

// DomainRegistered says when and where the domain was registered. created
// is usually a date, but some registries say e.g. "before Aug-1996".
func DomainRegistered(registrar, created string) string {
	when := "on " + created
	if strings.HasPrefix(created, "before ") {
		when = created
	}
	switch {
	case registrar != "" && created != "":
		return fmt.Sprintf("The domain was registered %s, through %s.", when, registrar)
	case registrar != "":
		return fmt.Sprintf("The domain is registered through %s.", registrar)
	default:
		return fmt.Sprintf("The domain was registered %s.", when)
	}
}

// DomainExpiringSoon is used when renewal is due within a couple of months.
func DomainExpiringSoon(date string, days int) string {
	return fmt.Sprintf("The registration is due for renewal on %s, in %d days. If it lapses, the domain stops working and someone else could register it.", date, days)
}

// DomainExpired is used when the expiry date has passed.
func DomainExpired(date string) string {
	return fmt.Sprintf("The expiry date (%s) has passed. The domain may be in a grace period before it's released for anyone to register.", date)
}

const DomainTransferLock = "The domain is locked against transfer, so it can't be moved to another registrar (a common way to hijack a domain) without the owner unlocking it first."

const DomainRegistryLock = "It also has registry-level locks (statuses starting with \"server\"), an extra layer usually reserved for high-value domains, where changes need manual checks at the registry."

const DomainNoLock = "The domain has no transfer lock, so it could be moved to another registrar with just the transfer code. Most registrars turn this lock on by default."

const DomainContactsPublic = "The registration publicly lists named contact details (a person's name, address, phone or email). Details like these help an attacker doing reconnaissance, for example to write targeted phishing emails. This tool doesn't show them."

const DomainContactsOrg = "The registration names the organisation and gives contact email addresses, but no individual's name, phone number or address. Even a role email address gives an attacker somewhere to send phishing."

const DomainContactsRedacted = "Contact details are redacted, as most registrars now do under GDPR, so the registration reveals little about the people behind the domain."

const DomainContactsHidden = "The registry doesn't publish the registrant's contact details at all."

// DomainIncomplete is used when a later WHOIS server didn't answer.
func DomainIncomplete(server, err string) string {
	return fmt.Sprintf("%s didn't answer (%s), so these details come from the registry only. Since 2025 registrars don't have to run WHOIS at all, so this is increasingly common.", server, err)
}

// Route (traceroute)

const TraceNotInstalled = "traceroute isn't installed. On Debian or Ubuntu: sudo apt install traceroute"

const TraceNeedsPermission = "traceroute needs extra permissions on this system (try running it as root, or install the standard traceroute package)"

// TracePath summarises which networks the route passes through.
func TracePath(path string, hops int, reached bool) string {
	n := fmt.Sprintf("%d hops", hops)
	if hops == 1 {
		n = "1 hop"
	}
	if reached {
		return fmt.Sprintf("The route passes through: %s, reaching the server in %s.", path, n)
	}
	return fmt.Sprintf("The route passes through: %s, over %s.", path, n)
}

// TraceFiltered is used when the last hops before the server don't reply.
func TraceFiltered(n int) string {
	what := fmt.Sprintf("The last %d hops didn't reply", n)
	if n == 1 {
		what = "The last hop didn't reply"
	}
	return what + ". That usually means a firewall near the destination drops traceroute probes or the ICMP replies, so outsiders can't map the network behind it. It doesn't mean the site is down."
}

// TraceSilent is used when routers part-way along don't reply.
func TraceSilent(n int) string {
	what := fmt.Sprintf("%d routers along the way didn't reply", n)
	if n == 1 {
		what = "One router along the way didn't reply"
	}
	return what + " (shown as *). Routers often ignore or rate-limit traceroute probes as a low priority; it doesn't mean anything is broken."
}

const TraceHopLimit = "The trace stopped at the hop limit before reaching the server, so the full route isn't shown."

const TraceStopped = "The trace hit its time limit, so only the hops found so far are shown."

const TraceRouterNames = "Router names along the route are public, and often describe a router's location and role (such as a city or \"core\"). That helps an attacker map the networks in front of a site."

// Summary

const SummaryTitle = "Summary"

// SummaryDNS describes who runs DNS and whether it's signed. signed is nil
// when the DNSSEC check didn't run.
func SummaryDNS(operators []string, signed *bool) string {
	who := fmt.Sprintf("DNS is run by %s", joinAnd(operators))
	if len(operators) > 1 {
		who += fmt.Sprintf(" (%d separate organisations)", len(operators))
	}
	switch {
	case signed == nil:
		return who + "."
	case *signed:
		return who + ", and is signed with DNSSEC."
	default:
		return who + ", and isn't signed with DNSSEC."
	}
}

// SummaryOwnNetwork is used when the bare domain is on the organisation's
// own network.
func SummaryOwnNetwork(domain, holder, block string) string {
	return fmt.Sprintf("%s is served from %s's own network (%s).", domain, holder, block)
}

// SummaryHostedBy is used when the bare domain's address belongs to someone
// else, usually a cloud or hosting company.
func SummaryHostedBy(domain, holder string) string {
	return fmt.Sprintf("%s's address belongs to %s, so it's most likely hosted with them.", domain, holder)
}

// SummaryWWWCDN is used when www goes through a CDN.
func SummaryWWWCDN(www, provider string) string {
	return fmt.Sprintf("%s goes through %s's CDN.", www, provider)
}

// SummaryWWWAlias is used when www is an alias for the bare domain.
func SummaryWWWAlias(www, bare string) string {
	return fmt.Sprintf("%s is an alias for %s, so they're served the same way.", www, bare)
}

// SummaryWWWSame is used when both names point at the same addresses.
func SummaryWWWSame(www, bare string) string {
	return fmt.Sprintf("%s and %s point at the same addresses.", www, bare)
}

// SummaryOriginExposed is used when the bare domain bypasses the CDN that www
// uses.
func SummaryOriginExposed(bare, www, provider string) string {
	return fmt.Sprintf("%s points straight at its server, while %s goes through %s. The bare domain's address is publicly visible, which may let someone reach that server directly without passing through %s's caching and filtering.", bare, www, provider, provider)
}

// SummaryHTTPS describes where visitors end up. hstsDays is 0 without HSTS.
func SummaryHTTPS(final string, hstsDays int) string {
	if hstsDays > 0 {
		return fmt.Sprintf("Visitors end up at %s, which tells browsers to stick to HTTPS for %d days (HSTS).", final, hstsDays)
	}
	return fmt.Sprintf("Visitors end up at %s, which doesn't send HSTS.", final)
}

// SummaryRegistration describes the registration in one sentence.
func SummaryRegistration(registrar, expires string, locked bool, contacts string) string {
	var parts []string
	if registrar != "" {
		parts = append(parts, "registered through "+registrar)
	}
	if expires != "" {
		parts = append(parts, "due for renewal on "+expires)
	}
	if locked {
		parts = append(parts, "locked against transfer")
	}
	var who string
	switch contacts {
	case "public":
		who = "named contacts public"
	case "organisation only":
		who = "only organisation contact details public"
	case "redacted":
		who = "contact details redacted"
	default:
		who = "contact details not published"
	}
	if len(parts) == 0 {
		// Nothing else to say, so the contacts make the whole sentence.
		return "The registration has " + who + "."
	}
	return "The domain is " + joinAnd(append(parts, "with "+who)) + "."
}

// SummaryVisible lists what anyone can find out, for reconnaissance.
func SummaryVisible(items []string) string {
	return fmt.Sprintf("Visible to anyone who looks: %s.", joinAnd(items))
}

// VisibleBanners names the Server header values seen.
func VisibleBanners(values []string) string {
	quoted := make([]string, len(values))
	for i, v := range values {
		quoted[i] = fmt.Sprintf("%q", v)
	}
	if len(values) == 1 {
		return "the Server header " + quoted[0]
	}
	return "the Server headers " + joinAnd(quoted)
}

const VisibleContacts = "named contacts in the domain registration"

const VisibleOrgContacts = "contact email addresses in the domain registration"

const VisibleRouterNames = "router names along the route"

// SummaryNotChecked lists checks that didn't produce a result.
func SummaryNotChecked(checks []string) string {
	return fmt.Sprintf("Not checked: %s.", strings.Join(checks, "; "))
}

// Comparison

const CompareTitle = "Comparison"

// CompareNotChecked fills a cell whose check didn't succeed, so it's never
// mistaken for "no".
const CompareNotChecked = "not checked"

// CompareNotListed fills a cell the check ran for but found no value.
const CompareNotListed = "not listed"

// Row labels for the comparison table, styled like the compact view's.
const (
	CompareRowDNS       = "DNS RUN BY"
	CompareRowDNSSEC    = "DNSSEC"
	CompareRowIPv6      = "IPV6"
	CompareRowHosting   = "HOSTED BY"
	CompareRowWWW       = "WWW"
	CompareRowHTTPS     = "ENDS UP AT"
	CompareRowHSTS      = "HSTS"
	CompareRowRegistrar = "REGISTRAR"
	CompareRowExpires   = "RENEWAL DUE"
	CompareRowLocked    = "TRANSFER LOCK"
	CompareRowContacts  = "CONTACTS"
	CompareRowRoute     = "ROUTE"
)

func CompareSigned(signed bool) string {
	if signed {
		return "signed"
	}
	return "not signed"
}

func CompareIPv6(v6 bool) string {
	if v6 {
		return "yes"
	}
	return "no"
}

func CompareHosting(holder string, ownNetwork bool) string {
	if ownNetwork {
		return holder + " (own network)"
	}
	return holder
}

// CompareWWW describes how www relates to the bare domain. setup is one of
// summary's WWWSetup values.
func CompareWWW(setup, provider string, originExposed bool) string {
	switch setup {
	case "cdn":
		if originExposed {
			return provider + " CDN, bare domain bypasses it"
		}
		return provider + " CDN"
	case "alias":
		return "alias for the bare domain"
	case "same":
		return "same addresses as the bare domain"
	case "different":
		return "set up differently, no CDN"
	case "missing":
		return "www or the bare domain doesn't resolve"
	}
	return setup
}

func CompareHSTS(days int) string {
	if days > 0 {
		return fmt.Sprintf("%d days", days)
	}
	return "none"
}

func CompareLocked(locked bool) string {
	if locked {
		return "locked"
	}
	return "not locked"
}

// CompareRoute sums up a traceroute: hop count and the networks crossed.
func CompareRoute(hops int, path []string, reached bool) string {
	s := fmt.Sprintf("%d hops", hops)
	if len(path) > 0 {
		s += ": " + strings.Join(path, " → ")
	}
	if !reached {
		s += " (didn't reach the server)"
	}
	return s
}

// joinAnd joins items as "a", "a and b" or "a, b and c".
func joinAnd(items []string) string {
	switch len(items) {
	case 0:
		return ""
	case 1:
		return items[0]
	}
	return strings.Join(items[:len(items)-1], ", ") + " and " + items[len(items)-1]
}
