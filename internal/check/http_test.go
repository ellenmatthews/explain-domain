package check

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/ellenmatthews/explain-domain/internal/lookup"
	"github.com/ellenmatthews/explain-domain/internal/providers"
	"github.com/ellenmatthews/explain-domain/internal/target"
)

// stubHTTP answers from a fixed table keyed by URL. URLs not in the table fail like an unreachable server.
type stubHTTP map[string]lookup.HTTPResponse

func (s stubHTTP) Head(_ context.Context, url string) (lookup.HTTPResponse, error) {
	if resp, ok := s[url]; ok {
		return resp, nil
	}
	return lookup.HTTPResponse{}, errors.New("connection refused")
}

// resp builds a response from alternating header names and values.
func resp(status int, kv ...string) lookup.HTTPResponse {
	h := http.Header{}
	for i := 0; i+1 < len(kv); i += 2 {
		h.Add(kv[i], kv[i+1])
	}
	return lookup.HTTPResponse{Status: status, Proto: "HTTP/2.0", Header: h}
}

func TestHTTP(t *testing.T) {
	allProtections := []string{
		"Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload",
		"X-Frame-Options", "DENY",
		"X-Content-Type-Options", "nosniff",
		"Content-Security-Policy", "default-src 'self'",
	}
	tests := []struct {
		name         string
		domain       target.Domain
		http         stubHTTP
		wantStatus   Status
		wantValues   []string // "label: value" substrings, in order
		wantFindings []string
		notFindings  []string
	}{
		{
			name:   "bare redirects to www behind a CDN",
			domain: "example.com",
			http: stubHTTP{
				"https://example.com/": resp(302, "Location", "https://www.example.com/", "Server", "BigIP",
					"Strict-Transport-Security", "max-age=31536000"),
				"https://www.example.com/": resp(200, "Server", "cloudflare", "Cf-Ray", "0123abcd-LHR",
					"Strict-Transport-Security", "max-age=15768000", "X-Frame-Options", "DENY"),
			},
			wantStatus: StatusOK,
			wantValues: []string{
				"https://example.com/: HTTP/2.0 302 Found → https://www.example.com/",
				"  server: BigIP",
				"  (provider): F5 BIG-IP (Load balancer)",
				"https://www.example.com/: HTTP/2.0 200 OK",
				"  cf-ray: 0123abcd-LHR",
				"  (provider): Cloudflare (CDN)",
				"https://www.example.com/: (same as above)",
			},
			wantFindings: []string{
				"https://example.com ends up at https://www.example.com/ after 1 temporary redirect",
				`The Server header ("BigIP") names the software or device`,
				"Responses come through Cloudflare's CDN",
				"https://www.example.com/ sends HSTS, so browsers that have visited will only use HTTPS for it for the next 182 days",
				"https://www.example.com/ doesn't send X-Content-Type-Options, Content-Security-Policy",
			},
			notFindings: []string{`"cloudflare"`},
		},
		{
			name:   "permanent redirects, all protections, preload",
			domain: "example.com",
			http: stubHTTP{
				"https://example.com/":         resp(301, "Location", "https://www.example.com/"),
				"https://www.example.com/":     resp(308, "Location", "/home"),
				"https://www.example.com/home": resp(200, append([]string{"Server", "example.com"}, allProtections...)...),
			},
			wantStatus: StatusOK,
			wantFindings: []string{
				"https://example.com ends up at https://www.example.com/home after 2 permanent redirects",
				"https://www.example.com ends up at https://www.example.com/home after 1 permanent redirect",
				"for the next 365 days. That stops an attacker downgrading them to plain HTTP to read their traffic. It also asks to be on browsers' built-in preload list",
			},
			notFindings: []string{"Server header", "doesn't send"},
		},
		{
			name:   "server version and downgrade to plain HTTP",
			domain: "example.com",
			http: stubHTTP{
				"https://example.com/":     resp(301, "Location", "http://example.com/"),
				"http://example.com/":      resp(200, "Server", "nginx/1.25.3"),
				"https://www.example.com/": resp(200, append([]string{"Server", "nginx/1.25.3"}, allProtections...)...),
			},
			wantStatus: StatusOK,
			wantFindings: []string{
				"A redirect leads to http://example.com/, which is plain HTTP",
				`The Server header ("nginx/1.25.3") names the software and its version`,
			},
		},
		{
			name:   "frame-ancestors counts as X-Frame-Options",
			domain: "example.com",
			http: stubHTTP{
				"https://example.com/": resp(200, "Content-Security-Policy", "frame-ancestors 'none'",
					"X-Content-Type-Options", "nosniff"),
				"https://www.example.com/": resp(200, "Content-Security-Policy", "frame-ancestors 'none'",
					"X-Content-Type-Options", "nosniff"),
			},
			wantStatus:   StatusOK,
			wantFindings: []string{"https://example.com/ doesn't send HSTS"},
			notFindings:  []string{"X-Frame-Options"},
		},
		{
			name:   "www doesn't respond",
			domain: "example.com",
			http: stubHTTP{
				"https://example.com/": resp(200, allProtections...),
			},
			wantStatus: StatusOK,
			wantValues: []string{"https://www.example.com: failed: connection refused"},
			wantFindings: []string{
				"https://www.example.com couldn't be reached (connection refused)",
			},
		},
		{
			name:   "redirect loop is stopped",
			domain: "example.com",
			http: stubHTTP{
				"https://example.com/":     resp(302, "Location", "https://www.example.com"),
				"https://www.example.com/": resp(302, "Location", "https://example.com"),
			},
			wantStatus: StatusOK,
			wantValues: []string{"(stopped): redirect loop at https://example.com/"},
		},
		{
			name:       "nothing responds",
			domain:     "example.com",
			http:       stubHTTP{},
			wantStatus: StatusError,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := NewHTTP(tt.http, providers.Default()).Run(context.Background(), tt.domain)
			if r.Status != tt.wantStatus {
				t.Fatalf("status %q error %q, want %q", r.Status, r.Err, tt.wantStatus)
			}
			if !slices.Equal(r.Commands, []string{"curl -sIL https://example.com", "curl -sIL https://www.example.com"}) {
				t.Errorf("commands = %v", r.Commands)
			}
			var values, findings []string
			for _, f := range r.Values {
				values = append(values, f.Label+": "+f.Value)
			}
			for _, f := range r.Findings {
				findings = append(findings, f.Text)
			}
			containsInOrder(t, "values", values, tt.wantValues)
			containsInOrder(t, "findings", findings, tt.wantFindings)
			for _, not := range tt.notFindings {
				for _, f := range findings {
					if strings.Contains(f, not) {
						t.Errorf("finding %q shouldn't mention %q", f, not)
					}
				}
			}
		})
	}
}

func TestHTTPBrief(t *testing.T) {
	h := stubHTTP{
		"https://example.com/": resp(302, "Location", "https://www.example.com/", "Server", "BigIP"),
		"https://www.example.com/": resp(200, "Server", "cloudflare", "Cf-Ray", "0123abcd-LHR",
			"Strict-Transport-Security", "max-age=15768000"),
	}
	r := NewHTTP(h, providers.Default()).Run(context.Background(), "example.com")
	want := []string{
		"https://example.com/\t302 → https://www.example.com/  server: BigIP",
		"https://www.example.com/\t200  Cloudflare (CDN)  HSTS 182d",
		"https://www.example.com/\t(same as above)",
	}
	if !slices.Equal(r.Brief, want) {
		t.Errorf("brief =\n  %q\nwant\n  %q", r.Brief, want)
	}
}

func TestParseHSTS(t *testing.T) {
	tests := []struct {
		in          string
		wantDays    int
		wantPreload bool
	}{
		{"max-age=31536000", 365, false},
		{"max-age=31536000; includeSubDomains; preload", 365, true},
		{`max-age="15768000"`, 182, false},
		{"MAX-AGE=86400; Preload", 1, true},
		{"includeSubDomains", 0, false},
	}
	for _, tt := range tests {
		days, preload := ParseHSTS(tt.in)
		if days != tt.wantDays || preload != tt.wantPreload {
			t.Errorf("ParseHSTS(%q) = %d, %v; want %d, %v", tt.in, days, preload, tt.wantDays, tt.wantPreload)
		}
	}
}
