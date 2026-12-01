package check

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/ellenmatthews/explain-domain/internal/explain"
	"github.com/ellenmatthews/explain-domain/internal/lookup"
	"github.com/ellenmatthews/explain-domain/internal/target"
)

// domainWHOISServers covers TLDs where IANA doesn't name a WHOIS server.
// .ac.uk and .gov.uk are run by Jisc, not Nominet, whose answer for them is
// only a stub.
var domainWHOISServers = map[string]string{
	"ac.uk":  "whois.ja.net",
	"gov.uk": "whois.ja.net",
	"uk":     "whois.nic.uk",
}

// expiryWarningDays is how close to expiry a domain gets flagged.
const expiryWarningDays = 60

// Field names used by different registries for the same thing, most
// common first.
var (
	registrarKeys = []string{"registrar", "registered by", "sponsoring registrar"}
	createdKeys   = []string{"creation date", "created", "registered on", "entry created", "created on", "registration time"}
	updatedKeys   = []string{"updated date", "last updated", "entry updated", "last modified", "changed"}
	expiresKeys   = []string{"registry expiry date", "registrar registration expiration date", "expiry date", "renewal date", "expiration date", "paid-till"}
	statusKeys    = []string{"domain status", "registration status", "status"}
	// Fields that hold contact details. Only whether they're filled in or
	// redacted is recorded, never their values. personalKeys identify an
	// individual; orgKeys only an organisation or a mailbox.
	personalKeys = []string{
		"registrant", "registrant name", "registrant contact", "registrant phone",
		"registrant address", "registrant street", "admin name", "admin phone",
		"admin street", "tech name", "tech phone", "tech street",
	}
	orgKeys = []string{
		"registrant organization", "registrant email", "admin organization",
		"admin email", "tech organization", "tech email",
	}
	redactionMarkers = []string{
		"redacted", "privacy", "not disclosed", "withheld", "data protected", "gdpr",
		"proxy", "whoisguard", "non-public", "statutory masking", "query the rdds",
	}
)

// Contacts says whether a registration's contact details are visible.
type Contacts string

const (
	ContactsPublic   Contacts = "public"            // an individual's details are visible
	ContactsOrg      Contacts = "organisation only" // organisation or email, no individual
	ContactsRedacted Contacts = "redacted"
	ContactsNotShown Contacts = "not shown"
)

// DomainWhois looks up the domain's registration record.
type DomainWhois struct {
	whois lookup.WHOIS
}

// NewDomainWhois returns the registration check.
func NewDomainWhois(w lookup.WHOIS) *DomainWhois {
	return &DomainWhois{whois: w}
}

// ID implements Check.
func (c *DomainWhois) ID() string { return "domainwhois" }

// DomainWhoisData is the registration check's machine-readable result. It
// holds only these extracted fields, never the raw replies.
type DomainWhoisData struct {
	Domain    string   `json:"domain"`
	Chain     []string `json:"chain"` // WHOIS servers asked, in order
	Registrar string   `json:"registrar,omitempty"`
	Created   string   `json:"created,omitempty"` // YYYY-MM-DD when the format is recognised
	Updated   string   `json:"updated,omitempty"`
	Expires   string   `json:"expires,omitempty"`
	Statuses  []string `json:"statuses,omitempty"`
	Contacts  Contacts `json:"contacts"`
}

// Run implements Check. It runs against the registered domain, so
// www.example.co.uk looks up example.co.uk.
func (c *DomainWhois) Run(ctx context.Context, d target.Domain) Result {
	return c.run(ctx, d, time.Now())
}

func (c *DomainWhois) run(ctx context.Context, d target.Domain, now time.Time) Result {
	var r Result
	domain, err := publicsuffix.EffectiveTLDPlusOne(string(d))
	if err != nil {
		domain = string(d)
	}
	data := DomainWhoisData{Domain: domain, Contacts: ContactsNotShown}

	// Replies from later servers (the registrar) are more detailed than
	// earlier ones (the registry), so they're checked first.
	var replies []whoisFields
	var stopped, stopErr string
	server := firstWHOISServer(domain)
	for len(data.Chain) < maxReferrals && server != "" {
		r.Commands = append(r.Commands, fmt.Sprintf("whois -h %s %s", server, domain))
		text, err := c.whois.Query(ctx, server, domain)
		if err != nil {
			stopped, stopErr = server, err.Error()
			break
		}
		data.Chain = append(data.Chain, server)
		f := parseWHOIS(text)
		replies = append([]whoisFields{f}, replies...)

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

	pick := func(keys []string) string {
		for _, f := range replies {
			if v := f.first(keys...); v != "" {
				return v
			}
		}
		return ""
	}
	data.Registrar = cleanRegistrar(pick(registrarKeys))
	data.Created = formatWHOISDate(pick(createdKeys))
	data.Updated = formatWHOISDate(pick(updatedKeys))
	data.Expires = formatWHOISDate(pick(expiresKeys))
	for _, f := range replies {
		if vs := firstKey(f, statusKeys); len(vs) > 0 {
			for _, v := range vs {
				// EPP codes come with a link ("clientTransferProhibited
				// https://icann.org/epp#…"); other registries write a sentence.
				status := strings.TrimSuffix(v, ".")
				if strings.Contains(v, "://") {
					status, _, _ = strings.Cut(v, " ")
				}
				if !contains(data.Statuses, status) {
					data.Statuses = append(data.Statuses, status)
				}
			}
			break
		}
	}
	data.Contacts = contactVisibility(replies)

	if data.Registrar == "" && data.Created == "" && data.Expires == "" {
		r.Status, r.Err = StatusUnavailable, explain.DomainWhoisNothing
		return r
	}
	r.Status, r.Data = StatusOK, data

	r.Values = append(r.Values, Field{"Referrals", strings.Join(registryNames(data.Chain), " → ")})
	for _, f := range []Field{
		{"Registrar", data.Registrar}, {"Created", data.Created},
		{"Updated", data.Updated}, {"Expires", data.Expires},
	} {
		if f.Value != "" {
			r.Values = append(r.Values, f)
		}
	}
	for _, s := range data.Statuses {
		r.Values = append(r.Values, Field{"Status", s})
	}
	r.Values = append(r.Values, Field{"Contacts", string(data.Contacts)})
	r.Brief = domainBrief(data)

	r.Findings = append(r.Findings, Finding{Text: explain.DomainRegistered(data.Registrar, data.Created)})
	if exp, err := time.Parse("2006-01-02", data.Expires); err == nil {
		days := int(exp.Sub(now).Hours() / 24)
		switch {
		case days < 0:
			r.Findings = append(r.Findings, Finding{explain.DomainExpired(data.Expires), Availability})
		case days <= expiryWarningDays:
			r.Findings = append(r.Findings, Finding{explain.DomainExpiringSoon(data.Expires, days), Availability})
		}
	}
	r.Findings = append(r.Findings, lockFindings(data.Statuses)...)
	switch data.Contacts {
	case ContactsPublic:
		r.Findings = append(r.Findings, Finding{explain.DomainContactsPublic, Recon})
	case ContactsOrg:
		r.Findings = append(r.Findings, Finding{explain.DomainContactsOrg, Recon})
	case ContactsRedacted:
		r.Findings = append(r.Findings, Finding{explain.DomainContactsRedacted, Recon})
	default:
		r.Findings = append(r.Findings, Finding{Text: explain.DomainContactsHidden})
	}
	if stopped != "" {
		r.Findings = append(r.Findings, Finding{Text: explain.DomainIncomplete(stopped, stopErr)})
	}
	return r
}

// firstWHOISServer picks where to start: a known registry for the domain's
// suffix, or IANA, which refers onwards.
func firstWHOISServer(domain string) string {
	suffix, _ := publicsuffix.PublicSuffix(domain)
	for s := suffix; s != ""; {
		if server, ok := domainWHOISServers[s]; ok {
			return server
		}
		_, rest, ok := strings.Cut(s, ".")
		if !ok {
			break
		}
		s = rest
	}
	return "whois.iana.org"
}

// lockFindings interprets EPP status codes such as clientTransferProhibited.
// Registries that don't use them (e.g. Nominet, Jisc) get no lock findings.
func lockFindings(statuses []string) []Finding {
	epp, transfer, server := false, false, false
	for _, s := range statuses {
		s = strings.ToLower(s)
		if strings.HasSuffix(s, "prohibited") || s == "ok" || s == "active" {
			epp = true
		}
		if strings.HasSuffix(s, "transferprohibited") {
			transfer = true
		}
		if strings.HasPrefix(s, "server") && strings.HasSuffix(s, "prohibited") {
			server = true
		}
	}
	var fs []Finding
	switch {
	case transfer:
		fs = append(fs, Finding{explain.DomainTransferLock, Availability})
		if server {
			fs = append(fs, Finding{explain.DomainRegistryLock, Availability})
		}
	case epp:
		fs = append(fs, Finding{explain.DomainNoLock, Availability})
	}
	return fs
}

// contactVisibility reports how much of the contact details are visible.
func contactVisibility(replies []whoisFields) Contacts {
	seen, personal, org := false, false, false
	for _, f := range replies {
		for _, keys := range [][]string{personalKeys, orgKeys} {
			for _, k := range keys {
				for _, v := range f[k] {
					seen = true
					if isRedacted(v) {
						continue
					}
					if contains(personalKeys, k) {
						personal = true
					} else {
						org = true
					}
				}
			}
		}
	}
	switch {
	case personal:
		return ContactsPublic
	case org:
		return ContactsOrg
	case seen:
		return ContactsRedacted
	}
	return ContactsNotShown
}

func isRedacted(v string) bool {
	v = strings.ToLower(v)
	for _, m := range redactionMarkers {
		if strings.Contains(v, m) {
			return true
		}
	}
	return false
}

func firstKey(f whoisFields, keys []string) []string {
	for _, k := range keys {
		if vs := f[k]; len(vs) > 0 {
			return vs
		}
	}
	return nil
}

func registryNames(servers []string) []string {
	var names []string
	for _, s := range servers {
		names = append(names, registryName(s))
	}
	return names
}

var registrarTag = regexp.MustCompile(`\s*\[Tag = [^\]]*\]$`)

// cleanRegistrar drops Nominet's "[Tag = …]" suffix.
func cleanRegistrar(s string) string {
	return registrarTag.ReplaceAllString(s, "")
}

var (
	ordinal  = regexp.MustCompile(`(\d+)(st|nd|rd|th)\b`)
	weekday  = regexp.MustCompile(`^(?i)(mon|tues|wednes|thurs|fri|satur|sun)day,?\s+`)
	dateForm = []string{
		time.RFC3339, "2006-01-02T15:04:05Z", "2006-01-02T15:04:05", "2006-01-02 15:04:05",
		"2006-01-02", "02-Jan-2006", "2 Jan 2006", "2 January 2006", "2006.01.02",
	}
)

// formatWHOISDate turns the many date styles registries use, such as
// "2006-04-23T09:07:50Z", "13-Dec-2034" or "Tuesday 7th Sep 2027", into
// YYYY-MM-DD. Unrecognised values ("before Aug-1996") are kept as they are.
func formatWHOISDate(s string) string {
	s = strings.TrimSpace(s)
	clean := ordinal.ReplaceAllString(weekday.ReplaceAllString(s, ""), "$1")
	for _, layout := range dateForm {
		if t, err := time.Parse(layout, clean); err == nil {
			return t.Format("2006-01-02")
		}
	}
	return s
}

// domainBrief is the compact view: who, when, and how it's protected.
func domainBrief(data DomainWhoisData) []string {
	var first []string
	if data.Registrar != "" {
		first = append(first, data.Registrar)
	}
	if data.Created != "" {
		first = append(first, "created "+data.Created)
	}
	if data.Expires != "" {
		first = append(first, "expires "+data.Expires)
	}
	second := "contacts: " + string(data.Contacts)
	for _, s := range data.Statuses {
		if strings.HasSuffix(strings.ToLower(s), "transferprohibited") {
			second += ", transfer-locked"
			break
		}
	}
	return []string{strings.Join(first, "  "), second}
}
