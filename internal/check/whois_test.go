package check

import "testing"

func TestParseWHOIS(t *testing.T) {
	f := parseWHOIS(`% comment line
# another comment
inetnum:        192.0.2.0 - 192.0.2.255
netname:        EXAMPLE-NET
descr:          Example Organisation
descr:          Second line
OriginAS:
Key With Spaces: value
not a field line
`)
	tests := []struct {
		keys []string
		want string
	}{
		{[]string{"inetnum"}, "192.0.2.0 - 192.0.2.255"},
		{[]string{"org-name", "descr"}, "Example Organisation"},
		{[]string{"originas"}, ""}, // empty values are dropped
		{[]string{"key with spaces"}, "value"},
		{[]string{"missing"}, ""},
	}
	for _, tt := range tests {
		if got := f.first(tt.keys...); got != tt.want {
			t.Errorf("first(%v) = %q, want %q", tt.keys, got, tt.want)
		}
	}
}

func TestReferral(t *testing.T) {
	tests := []struct {
		name, reply, want string
	}{
		{"IANA refer", "refer:        whois.arin.net\n", "whois.arin.net"},
		{"ARIN ReferralServer", "ReferralServer:  whois://whois.ripe.net\n", "whois.ripe.net"},
		{"ARIN transferred block", "ResourceLink:  https://apps.db.ripe.net/db-web-ui/query\nResourceLink:  whois.ripe.net\n", "whois.ripe.net"},
		{"registrar", "   Registrar WHOIS Server: whois.example-registrar.com\n", "whois.example-registrar.com"},
		{"port 43 is fine", "ReferralServer: whois://whois.example.net:43\n", "whois.example.net"},
		{"rwhois on another port is skipped", "ReferralServer: rwhois://rwhois.example.net:4321\n", ""},
		{"empty refer", "refer:\n", ""},
		{"nothing", "netname: EXAMPLE\n", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := parseWHOIS(tt.reply).referral(); got != tt.want {
				t.Errorf("referral() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestParseWHOISIndentedValues(t *testing.T) {
	// Jisc style: key alone, value on the next line indented with a tab.
	jisc := parseWHOIS("Domain:\n\texample.ac.uk\n\nRegistered By:\n\tExample Registrar Ltd\n\nServers:\n\tns1.example.ac.uk\t2001:db8::1\n\nRenewal date:\n\tTuesday 7th Sep 2027\n")
	// Nominet style: nested blocks, some children are fields themselves.
	nominet := parseWHOIS("    Registrar:\n        Example Registrar Ltd [Tag = EXAMPLE]\n        URL: https://www.example.net\n\n    Relevant dates:\n        Registered on: before Aug-1996\n        Expiry date:  13-Dec-2034\n")
	tests := []struct {
		name string
		f    whoisFields
		key  string
		want string
	}{
		{"jisc value", jisc, "registered by", "Example Registrar Ltd"},
		{"jisc nameserver line isn't a field", jisc, "servers", "ns1.example.ac.uk\t2001:db8::1"},
		{"jisc date", jisc, "renewal date", "Tuesday 7th Sep 2027"},
		{"nominet value", nominet, "registrar", "Example Registrar Ltd [Tag = EXAMPLE]"},
		{"nominet nested field", nominet, "expiry date", "13-Dec-2034"},
		{"nominet nested field 2", nominet, "registered on", "before Aug-1996"},
		{"nested field isn't a value of its parent", nominet, "relevant dates", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.f.first(tt.key); got != tt.want {
				t.Errorf("first(%q) = %q, want %q", tt.key, got, tt.want)
			}
		})
	}
	if _, ok := jisc["ns1.example.ac.uk\t2001"]; ok {
		t.Error("a nameserver line was parsed as a field")
	}
}
