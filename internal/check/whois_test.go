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
