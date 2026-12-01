package providers

import (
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
		{"no hostnames", `[{"name": "X", "role": "DNS"}]`, "at least one hostname"},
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
