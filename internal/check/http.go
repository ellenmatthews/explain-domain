package check

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/ellenmatthews/explain-domain/internal/explain"
	"github.com/ellenmatthews/explain-domain/internal/lookup"
	"github.com/ellenmatthews/explain-domain/internal/providers"
	"github.com/ellenmatthews/explain-domain/internal/target"
)

// maxRedirects caps how many redirects are followed from each starting URL.
const maxRedirects = 10

// maxHeaderValue is the longest header value shown before it's shortened.
const maxHeaderValue = 60

// recordedHeaders are the response headers kept for each hop, as well as any header starting with "cf-" (Cloudflare's).
var recordedHeaders = []string{
	"server", "via", "x-served-by",
	"strict-transport-security", "x-frame-options",
	"content-security-policy", "x-content-type-options",
}

// HTTP follows the redirect chains from https://<domain> and https://www.<domain>, recording every hop.
type HTTP struct {
	http      lookup.HTTP
	providers *providers.Set
}

// NewHTTP returns the web server check.
func NewHTTP(h lookup.HTTP, p *providers.Set) *HTTP {
	return &HTTP{http: h, providers: p}
}

// ID implements Check.
func (c *HTTP) ID() string { return "http" }

// HTTPData is the web server check's machine-readable result.
type HTTPData struct {
	Chains []HTTPChain `json:"chains"`
}

// HTTPChain is every hop from one starting URL.
type HTTPChain struct {
	Start string    `json:"start"`
	Hops  []HTTPHop `json:"hops,omitempty"`
	Err   string    `json:"error,omitempty"`
}

// HTTPHop is one request and its response.
type HTTPHop struct {
	URL       string   `json:"url"`
	Status    int      `json:"status"`
	Proto     string   `json:"proto"`
	Location  string   `json:"location,omitempty"` // resolved to an absolute URL
	Headers   []Field  `json:"headers,omitempty"`
	Providers []string `json:"providers,omitempty"` // e.g. "Cloudflare (CDN)"

	cdn    string // name of a CDN provider seen on this hop, if any
	header http.Header
}

// Run implements Check.
func (c *HTTP) Run(ctx context.Context, d target.Domain) Result {
	bare, www := bareAndWWW(d)
	starts := []string{"https://" + bare, "https://" + www}
	r := Result{Commands: []string{"curl -sIL " + starts[0], "curl -sIL " + starts[1]}}

	var data HTTPData
	for _, start := range starts {
		data.Chains = append(data.Chains, c.follow(ctx, start))
	}

	var errs []string
	for _, ch := range data.Chains {
		if len(ch.Hops) == 0 {
			errs = append(errs, ch.Start+": "+ch.Err)
		}
	}
	if len(errs) == len(data.Chains) {
		r.Status, r.Err = StatusError, strings.Join(errs, "; ")
		return r
	}
	r.Status, r.Data = StatusOK, data

	shown, briefShown := map[string]bool{}, map[string]bool{}
	for _, ch := range data.Chains {
		r.Values = append(r.Values, chainValues(ch, shown)...)
		r.Brief = append(r.Brief, chainBrief(ch, briefShown)...)
	}
	r.Findings = c.findings(data, bare)
	return r
}

// follow requests start, then each Location it's redirected to.
func (c *HTTP) follow(ctx context.Context, start string) HTTPChain {
	ch := HTTPChain{Start: start}
	current := canonicalURL(start)
	seen := map[string]bool{}
	for len(ch.Hops) <= maxRedirects {
		if seen[current] {
			ch.Err = "redirect loop at " + current
			return ch
		}
		seen[current] = true

		resp, err := c.http.Head(ctx, current)
		if err != nil {
			ch.Err = shortError(err)
			return ch
		}
		hop := HTTPHop{URL: current, Status: resp.Status, Proto: resp.Proto, header: resp.Header}
		for _, name := range recordedHeaders {
			if v := resp.Header.Get(name); v != "" {
				hop.Headers = append(hop.Headers, Field{name, v})
			}
		}
		var cf []string
		for name := range resp.Header {
			if lower := strings.ToLower(name); strings.HasPrefix(lower, "cf-") {
				cf = append(cf, lower)
			}
		}
		slices.Sort(cf)
		for _, name := range cf {
			hop.Headers = append(hop.Headers, Field{name, resp.Header.Get(name)})
		}
		for _, p := range c.providers.MatchHeaders(resp.Header) {
			hop.Providers = append(hop.Providers, fmt.Sprintf("%s (%s)", p.Name, p.Role))
			if p.Role == "CDN" && hop.cdn == "" {
				hop.cdn = p.Name
			}
		}

		loc := resp.Header.Get("Location")
		if !isRedirect(resp.Status) || loc == "" {
			ch.Hops = append(ch.Hops, hop)
			return ch
		}
		next, err := resolveLocation(current, loc)
		if err != nil {
			ch.Hops = append(ch.Hops, hop)
			ch.Err = fmt.Sprintf("bad Location %q", loc)
			return ch
		}
		next = canonicalURL(next)
		hop.Location = next
		ch.Hops = append(ch.Hops, hop)
		current = next
	}
	ch.Err = fmt.Sprintf("stopped after %d redirects", maxRedirects)
	return ch
}

func (c *HTTP) findings(data HTTPData, bare string) []Finding {
	var fs []Finding
	own, _ := publicsuffix.EffectiveTLDPlusOne(bare)

	for _, ch := range data.Chains {
		if len(ch.Hops) == 0 {
			fs = append(fs, Finding{Text: explain.HTTPFailed(ch.Start, ch.Err)})
			continue
		}
		if n := len(ch.Hops) - 1; n > 0 {
			permanent := true
			for _, h := range ch.Hops[:n] {
				permanent = permanent && (h.Status == http.StatusMovedPermanently || h.Status == http.StatusPermanentRedirect)
			}
			fs = append(fs, Finding{Text: explain.HTTPRedirects(ch.Start, ch.Hops[n].URL, n, permanent)})
		}
		for _, h := range ch.Hops {
			if strings.HasPrefix(h.URL, "http://") {
				fs = append(fs, Finding{explain.HTTPDowngrade(h.URL), Confidentiality})
				break
			}
		}
	}

	// Each distinct hop and final page is judged once, even when both
	// chains pass through it.
	var cdns, banners, finals []string
	var hops []HTTPHop
	seenHop := map[string]bool{}
	for _, ch := range data.Chains {
		for i, h := range ch.Hops {
			if seenHop[h.URL] {
				continue
			}
			seenHop[h.URL] = true
			hops = append(hops, h)
			if i == len(ch.Hops)-1 && h.Status < 400 && strings.HasPrefix(h.URL, "https://") {
				finals = append(finals, h.URL)
			}
		}
	}
	for _, h := range hops {
		if h.cdn != "" {
			if !slices.Contains(cdns, h.cdn) {
				cdns = append(cdns, h.cdn)
				fs = append(fs, Finding{explain.HTTPCDN(h.cdn), Recon})
			}
			continue
		}
		if s := h.header.Get("Server"); s != "" && s != own && !slices.Contains(banners, s) {
			banners = append(banners, s)
			fs = append(fs, Finding{explain.HTTPBanner(s, strings.ContainsAny(s, "0123456789")), Recon})
		}
	}

	for _, h := range hops {
		if !slices.Contains(finals, h.URL) {
			continue
		}
		if hsts := h.header.Get("Strict-Transport-Security"); hsts != "" {
			days, preload := ParseHSTS(hsts)
			fs = append(fs, Finding{explain.HTTPHSTS(h.URL, days, preload), Confidentiality})
		} else {
			fs = append(fs, Finding{explain.HTTPNoHSTS(h.URL), Confidentiality})
		}
		if missing := missingSecurityHeaders(h.header); len(missing) > 0 {
			fs = append(fs, Finding{Text: explain.HTTPMissingHeaders(h.URL, missing)})
		}
	}
	return fs
}

// chainValues lists each hop and its headers. A hop already listed for an earlier chain is marked "same as above" and the rest of the chain skipped, since it continues the same way.
func chainValues(ch HTTPChain, shown map[string]bool) []Field {
	if len(ch.Hops) == 0 {
		return []Field{{ch.Start, "failed: " + ch.Err}}
	}
	var fs []Field
	for _, h := range ch.Hops {
		if shown[h.URL] {
			return append(fs, Field{h.URL, "(same as above)"})
		}
		shown[h.URL] = true
		status := fmt.Sprintf("%s %d %s", h.Proto, h.Status, http.StatusText(h.Status))
		if h.Location != "" {
			status += " → " + h.Location
		}
		fs = append(fs, Field{h.URL, status})
		for _, hd := range h.Headers {
			fs = append(fs, Field{"  " + hd.Label, shorten(hd.Value)})
		}
		for _, p := range h.Providers {
			fs = append(fs, Field{"  (provider)", p})
		}
	}
	if ch.Err != "" {
		fs = append(fs, Field{"  (stopped)", ch.Err})
	}
	return fs
}

// chainBrief is the compact view: one line per hop with its status, where
// it redirects, and the headers that matter most.
func chainBrief(ch HTTPChain, shown map[string]bool) []string {
	if len(ch.Hops) == 0 {
		return []string{ch.Start + "\tfailed: " + ch.Err}
	}
	var lines []string
	for _, h := range ch.Hops {
		if shown[h.URL] {
			return append(lines, h.URL+"\t(same as above)")
		}
		shown[h.URL] = true
		status := strconv.Itoa(h.Status)
		if h.Location != "" {
			status += " → " + h.Location
		}
		var notes []string
		switch {
		case h.cdn != "":
			notes = append(notes, h.cdn+" (CDN)")
		case h.header.Get("Server") != "":
			notes = append(notes, "server: "+h.header.Get("Server"))
		}
		if hsts := h.header.Get("Strict-Transport-Security"); hsts != "" {
			days, _ := ParseHSTS(hsts)
			notes = append(notes, fmt.Sprintf("HSTS %dd", days))
		}
		lines = append(lines, strings.Join(append([]string{h.URL + "\t" + status}, notes...), "  "))
	}
	if ch.Err != "" {
		lines = append(lines, "\t(stopped: "+ch.Err+")")
	}
	return lines
}

func isRedirect(status int) bool {
	switch status {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	}
	return false
}

// resolveLocation turns a Location header, which may be relative ("/home"), into an absolute URL.
func resolveLocation(current, loc string) (string, error) {
	base, err := url.Parse(current)
	if err != nil {
		return "", err
	}
	ref, err := url.Parse(loc)
	if err != nil {
		return "", err
	}
	return base.ResolveReference(ref).String(), nil
}

// canonicalURL gives an empty path as "/", so https://example.com and https://example.com/ count as the same page.
func canonicalURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String()
}

// ParseHSTS reads max-age (in days) and the preload flag from a Strict-Transport-Security value such as "max-age=31536000; preload".
func ParseHSTS(v string) (days int, preload bool) {
	for _, part := range strings.Split(v, ";") {
		part = strings.ToLower(strings.TrimSpace(part))
		if age, ok := strings.CutPrefix(part, "max-age="); ok {
			if secs, err := strconv.Atoi(strings.Trim(age, `"`)); err == nil {
				days = secs / 86400
			}
		}
		if part == "preload" {
			preload = true
		}
	}
	return days, preload
}

// missingSecurityHeaders lists the browser protection headers h doesn't send. A CSP frame-ancestors directive counts as X-Frame-Options.
func missingSecurityHeaders(h http.Header) []string {
	var missing []string
	csp := h.Get("Content-Security-Policy")
	if h.Get("X-Frame-Options") == "" && !strings.Contains(strings.ToLower(csp), "frame-ancestors") {
		missing = append(missing, "X-Frame-Options")
	}
	if h.Get("X-Content-Type-Options") == "" {
		missing = append(missing, "X-Content-Type-Options")
	}
	if csp == "" {
		missing = append(missing, "Content-Security-Policy")
	}
	return missing
}

func shorten(s string) string {
	if r := []rune(s); len(r) > maxHeaderValue {
		return string(r[:maxHeaderValue-1]) + "…"
	}
	return s
}

// shortError trims Go's wrapped URL errors ("Head \"https://…\": dial tcp: …") down to the cause.
func shortError(err error) string {
	if ue, ok := err.(*url.Error); ok {
		return ue.Err.Error()
	}
	return err.Error()
}
