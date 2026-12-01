// Package providers identifies the organisation behind a hostname, such as a
// CDN or managed DNS service, using the patterns in providers.json. Add new
// providers to that file; no code changes are needed.
package providers

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path"
	"strings"
)

//go:embed providers.json
var embedded []byte

// Provider is an organisation and the role it plays, e.g. Cloudflare as a CDN.
type Provider struct {
	Name string `json:"name"`
	Role string `json:"role"`
	// Hostnames are suffixes matched on whole labels: "cloudflare.net" matches "x.cloudflare.net" but not "notcloudflare.net". A label may contain * wildcards, e.g. "awsdns-*.com".
	Hostnames []string `json:"hostnames,omitempty"`
	// Headers match HTTP response headers. "cf-ray" matches if the header is present; "server: BigIP" also checks its value. Values are case-insensitive and may contain * wildcards, e.g. "via: *1.1 google*".
	Headers []string `json:"headers,omitempty"`
}

// Set is a list of providers to match against.
type Set struct {
	providers []Provider
}

// Default returns the providers embedded from providers.json. The file is
// checked by the package tests, so a bad entry can't reach a build.
func Default() *Set {
	s, err := Parse(embedded)
	if err != nil {
		panic("providers.json: " + err.Error())
	}
	return s
}

// Parse reads and validates a providers file.
func Parse(data []byte) (*Set, error) {
	var ps []Provider
	if err := json.Unmarshal(data, &ps); err != nil {
		return nil, err
	}
	for i, p := range ps {
		if p.Name == "" || p.Role == "" {
			return nil, fmt.Errorf("entry %d: name and role are required", i)
		}
		if len(p.Hostnames) == 0 && len(p.Headers) == 0 {
			return nil, fmt.Errorf("%s (%s): at least one hostname or header pattern is required", p.Name, p.Role)
		}
		for _, h := range p.Hostnames {
			if err := validatePattern(h); err != nil {
				return nil, fmt.Errorf("%s (%s): pattern %q: %w", p.Name, p.Role, h, err)
			}
		}
		for _, h := range p.Headers {
			if name, _, _ := strings.Cut(h, ":"); strings.TrimSpace(name) == "" || strings.ContainsAny(name, " *") {
				return nil, fmt.Errorf("%s (%s): header pattern %q needs a header name before any value", p.Name, p.Role, h)
			}
		}
	}
	return &Set{providers: ps}, nil
}

func validatePattern(p string) error {
	if p != strings.ToLower(p) || strings.HasPrefix(p, ".") || strings.HasSuffix(p, ".") {
		return errors.New("must be lowercase with no leading or trailing dot")
	}
	for _, label := range strings.Split(p, ".") {
		if label == "" {
			return errors.New("empty label")
		}
		if _, err := path.Match(label, ""); err != nil {
			return err
		}
	}
	return nil
}

// MatchHost returns the provider whose pattern matches host. When several match, the most specific pattern (the most labels) wins, so
// "ns.cloudflare.com" beats a broader "cloudflare.com".
func (s *Set) MatchHost(host string) (Provider, bool) {
	hostLabels := strings.Split(strings.TrimSuffix(strings.ToLower(host), "."), ".")
	var best Provider
	bestLen := 0
	for _, p := range s.providers {
		for _, pattern := range p.Hostnames {
			patLabels := strings.Split(pattern, ".")
			if len(patLabels) > bestLen && suffixMatch(patLabels, hostLabels) {
				best, bestLen = p, len(patLabels)
			}
		}
	}
	return best, bestLen > 0
}

func suffixMatch(pattern, host []string) bool {
	if len(pattern) > len(host) {
		return false
	}
	host = host[len(host)-len(pattern):]
	for i, p := range pattern {
		if ok, _ := path.Match(p, host[i]); !ok {
			return false
		}
	}
	return true
}

// MatchHeaders returns every provider with a header pattern matching h, in file order, each at most once.
// A response can involve several providers, e.g. a load balancer in front of a CDN.
func (s *Set) MatchHeaders(h http.Header) []Provider {
	var found []Provider
	for _, p := range s.providers {
		for _, pattern := range p.Headers {
			if headerMatch(pattern, h) {
				found = append(found, p)
				break
			}
		}
	}
	return found
}

func headerMatch(pattern string, h http.Header) bool {
	name, want, hasValue := strings.Cut(pattern, ":")
	values := h.Values(strings.TrimSpace(name))
	if !hasValue {
		return len(values) > 0
	}
	want = strings.ToLower(strings.TrimSpace(want))
	for _, v := range values {
		if globMatch(want, strings.ToLower(v)) {
			return true
		}
	}
	return false
}

// globMatch reports whether s matches pattern, where * matches any run of characters (including none).
// Unlike path.Match, * also matches "/", which header values like "nginx/1.25" need.
func globMatch(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return s == pattern
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	last := parts[len(parts)-1]
	for _, part := range parts[1 : len(parts)-1] {
		i := strings.Index(s, part)
		if i < 0 {
			return false
		}
		s = s[i+len(part):]
	}
	return strings.HasSuffix(s, last)
}
