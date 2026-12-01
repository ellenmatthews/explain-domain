package providers

import (
	"net/http"
	"slices"
	"strings"
	"testing"
)

func TestDefaultFileIsValid(t *testing.T) {
	if _, err := Parse(embedded); err != nil {
		t.Fatalf("providers.json is invalid: %v", err)
	}
}

func TestMatchHost(t *testing.T) {
	s := Default()
	tests := []struct {
		host     string
		wantName string
		wantRole string
	}{
		{"ns1.ns.cloudflare.com", "Cloudflare", "DNS"},
		{"www.example.com.cdn.cloudflare.net", "Cloudflare", "CDN"},
		{"WWW.EXAMPLE.COM.CDN.CLOUDFLARE.NET.", "Cloudflare", "CDN"},
		{"ns-12.awsdns-34.co.uk", "Amazon Route 53", "DNS"},
		{"ns-12.awsdns-34.org", "Amazon Route 53", "DNS"},
		{"dns1.p01.nsone.net", "NS1", "DNS"},
		{"ae1.example-rbr1.ja.net", "Jisc", "Network"},
		{"ja.net", "Jisc", "Network"},
		{"notja.net", "", ""},
		{"ns1.example.com", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.host, func(t *testing.T) {
			p, ok := s.MatchHost(tt.host)
			if ok != (tt.wantName != "") || p.Name != tt.wantName || p.Role != tt.wantRole {
				t.Errorf("MatchHost(%q) = %+v, %v; want %q (%q)", tt.host, p, ok, tt.wantName, tt.wantRole)
			}
		})
	}
}

func TestMostSpecificPatternWins(t *testing.T) {
	s, err := Parse([]byte(`[
		{"name": "Broad", "role": "Hosting", "hostnames": ["example.net"]},
		{"name": "Narrow", "role": "DNS", "hostnames": ["dns.example.net"]}
	]`))
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := s.MatchHost("ns1.dns.example.net"); p.Name != "Narrow" {
		t.Errorf("got %q, want the more specific pattern to win", p.Name)
	}
	if p, _ := s.MatchHost("www.example.net"); p.Name != "Broad" {
		t.Errorf("got %q, want the broad pattern for other hosts", p.Name)
	}
}

func TestParseRejectsBadEntries(t *testing.T) {
	tests := []struct {
		name    string
		json    string
		wantErr string
	}{
		{"not JSON", `{`, "unexpected end"},
		{"missing role", `[{"name": "X", "hostnames": ["example.net"]}]`, "name and role are required"},
		{"no patterns", `[{"name": "X", "role": "DNS"}]`, "at least one hostname or header"},
		{"header without a name", `[{"name": "X", "role": "CDN", "headers": [": cache-*"]}]`, "needs a header name"},
		{"uppercase", `[{"name": "X", "role": "DNS", "hostnames": ["Example.net"]}]`, "lowercase"},
		{"leading dot", `[{"name": "X", "role": "DNS", "hostnames": [".example.net"]}]`, "leading or trailing dot"},
		{"empty label", `[{"name": "X", "role": "DNS", "hostnames": ["example..net"]}]`, "empty label"},
		{"bad wildcard", `[{"name": "X", "role": "DNS", "hostnames": ["ex[ample.net"]}]`, "syntax error in pattern"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.json))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestMatchHeaders(t *testing.T) {
	s := Default()
	tests := []struct {
		name   string
		header http.Header
		want   []string // "Name (Role)"
	}{
		{"Cloudflare by header presence", http.Header{"Cf-Ray": {"0123456789abcdef-LHR"}}, []string{"Cloudflare (CDN)"}},
		{"Fastly by value prefix", http.Header{"X-Served-By": {"cache-lhr-example1-LHR"}}, []string{"Fastly (CDN)"}},
		{"value is case-insensitive", http.Header{"Server": {"BigIP"}}, []string{"F5 BIG-IP (Load balancer)"}},
		{"several providers in one response", http.Header{
			"Via":         {"HTTP/2 edgeproxy, 1.1 google, 1.1 varnish"},
			"X-Served-By": {"cache-man-example1-MAN"},
		}, []string{"Fastly (CDN)", "Google Cloud (Load balancer)"}},
		{"value must match", http.Header{"X-Served-By": {"web01"}}, nil},
		{"nothing known", http.Header{"Server": {"nginx/1.25.3"}}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			for _, p := range s.MatchHeaders(tt.header) {
				got = append(got, p.Name+" ("+p.Role+")")
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("MatchHeaders = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestGlobMatch(t *testing.T) {
	tests := []struct {
		pattern, s string
		want       bool
	}{
		{"nginx", "nginx", true},
		{"nginx", "nginx/1.25", false},
		{"nginx*", "nginx/1.25", true},
		{"*1.1 google*", "http/2 edgeproxy, 1.1 google, 1.1 varnish", true},
		{"*google", "1.1 google", true},
		{"*google", "1.1 google, 1.1 varnish", false},
		{"a*b*c", "a-x-b-y-c", true},
		{"a*b*c", "a-x-c-y-b", false},
		{"*", "", true},
	}
	for _, tt := range tests {
		if got := globMatch(tt.pattern, tt.s); got != tt.want {
			t.Errorf("globMatch(%q, %q) = %v, want %v", tt.pattern, tt.s, got, tt.want)
		}
	}
}
