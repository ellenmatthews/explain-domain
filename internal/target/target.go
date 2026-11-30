// Package target turns user input into a normalised domain name.
package target

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"golang.org/x/net/idna"
)

// maxDomainLength is the longest a domain name can be in text form (RFC 1035).
const maxDomainLength = 253

// Domain is a normalised domain name: lowercase ASCII (punycode for IDNs) with no scheme, path, port or trailing dot.
type Domain string

// String returns the domain as a plain string.
func (d Domain) String() string {
	return string(d)
}

// WWW returns the www. form of the domain.
func (d Domain) WWW() Domain {
	return "www." + d
}

// Normalise accepts a domain, hostname or URL, such as "https://Example.com:443/path" and returns the bare domain name ("example.com").
func Normalise(input string) (Domain, error) {
	s := strings.TrimSpace(input)
	if s == "" {
		return "", errors.New("no domain given")
	}

	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", fmt.Errorf("%q isn't a valid URL: %w", input, err)
		}
		s = u.Host
	} else {
		if i := strings.IndexAny(s, "/?#"); i >= 0 {
			s = s[:i]
		}
		if i := strings.LastIndex(s, "@"); i >= 0 {
			s = s[i+1:]
		}
	}

	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.Trim(s, "[]")
	s = strings.TrimSuffix(s, ".")

	if s == "" {
		return "", fmt.Errorf("no domain found in %q", input)
	}
	if net.ParseIP(s) != nil {
		return "", fmt.Errorf("%q is an IP address; give a domain name like example.com", s)
	}

	ascii, err := idna.Lookup.ToASCII(s)
	if err != nil {
		return "", fmt.Errorf("%q isn't a valid domain name: %w", s, err)
	}
	if len(ascii) > maxDomainLength {
		return "", fmt.Errorf("%q is longer than %d characters", s, maxDomainLength)
	}
	if !strings.Contains(ascii, ".") {
		return "", fmt.Errorf("%q needs to be a full domain name like example.com", s)
	}
	return Domain(ascii), nil
}
