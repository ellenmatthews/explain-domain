package lookup

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// reply builds a made-up DNS reply to query with the given answers.
func reply(t *testing.T, query []byte, rcode dnsmessage.RCode, truncated bool, answers ...dnsmessage.Resource) []byte {
	t.Helper()
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil {
		t.Fatal(err)
	}
	q, err := p.Question()
	if err != nil {
		t.Fatal(err)
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID: h.ID, Response: true, RecursionAvailable: true, RCode: rcode, Truncated: truncated,
	})
	must(t, b.StartQuestions())
	must(t, b.Question(q))
	must(t, b.StartAnswers())
	for _, a := range answers {
		a.Header.Name = q.Name
		a.Header.Class = dnsmessage.ClassINET
		a.Header.TTL = 300
		switch body := a.Body.(type) {
		case *dnsmessage.AResource:
			must(t, b.AResource(a.Header, *body))
		case *dnsmessage.AAAAResource:
			must(t, b.AAAAResource(a.Header, *body))
		case *dnsmessage.NSResource:
			must(t, b.NSResource(a.Header, *body))
		case *dnsmessage.CNAMEResource:
			must(t, b.CNAMEResource(a.Header, *body))
		case *dnsmessage.PTRResource:
			must(t, b.PTRResource(a.Header, *body))
		case *dnsmessage.UnknownResource:
			a.Header.Type = body.Type
			must(t, b.UnknownResource(a.Header, *body))
		}
	}
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func mustName(s string) dnsmessage.Name { return dnsmessage.MustNewName(s) }

// fakeExchange answers each query with respond and records the networks used.
type fakeExchange struct {
	networks []string
	respond  func(network string, query []byte) ([]byte, error)
}

func (f *fakeExchange) exchange(_ context.Context, network, _ string, query []byte) ([]byte, error) {
	f.networks = append(f.networks, network)
	return f.respond(network, query)
}

func newTestClient(f *fakeExchange) *DNSClient {
	return &DNSClient{server: "192.0.2.53:53", exchange: f.exchange}
}

func TestLookupParsesRecordTypes(t *testing.T) {
	tests := []struct {
		name   string
		qtype  dnsmessage.Type
		answer dnsmessage.Resource
		want   string
	}{
		{"A", dnsmessage.TypeA,
			dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Type: dnsmessage.TypeA}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 10}}},
			"192.0.2.10"},
		{"AAAA", dnsmessage.TypeAAAA,
			dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Type: dnsmessage.TypeAAAA}, Body: &dnsmessage.AAAAResource{AAAA: [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1}}},
			"2001:db8::1"},
		{"NS", dnsmessage.TypeNS,
			dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Type: dnsmessage.TypeNS}, Body: &dnsmessage.NSResource{NS: mustName("NS1.Example.NET.")}},
			"ns1.example.net"},
		{"CNAME", dnsmessage.TypeCNAME,
			dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Type: dnsmessage.TypeCNAME}, Body: &dnsmessage.CNAMEResource{CNAME: mustName("example.net.cdn.example.org.")}},
			"example.net.cdn.example.org"},
		{"PTR", dnsmessage.TypePTR,
			dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Type: dnsmessage.TypePTR}, Body: &dnsmessage.PTRResource{PTR: mustName("host.example.com.")}},
			"host.example.com"},
		{"DS", TypeDS,
			dnsmessage.Resource{Body: &dnsmessage.UnknownResource{Type: TypeDS, Data: []byte{0x30, 0x39, 13, 2, 0xab, 0xcd}}},
			"3039 0d02abcd"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeExchange{respond: func(_ string, q []byte) ([]byte, error) {
				return reply(t, q, dnsmessage.RCodeSuccess, false, tt.answer), nil
			}}
			resp, err := newTestClient(f).Lookup(context.Background(), "example.com", tt.qtype)
			if err != nil {
				t.Fatal(err)
			}
			if len(resp.Answers) != 1 {
				t.Fatalf("got %d answers, want 1", len(resp.Answers))
			}
			got := resp.Answers[0]
			want := strings.ReplaceAll(tt.want, " ", "")
			if got.Value != want || got.Name != "example.com" || got.Type != tt.qtype || got.TTL != 300 {
				t.Errorf("got %+v, want value %q for example.com", got, want)
			}
		})
	}
}

func TestLookupFallsBackToTCPWhenTruncated(t *testing.T) {
	f := &fakeExchange{respond: func(network string, q []byte) ([]byte, error) {
		if network == "udp" {
			return reply(t, q, dnsmessage.RCodeSuccess, true), nil
		}
		return reply(t, q, dnsmessage.RCodeSuccess, false,
			dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Type: dnsmessage.TypeA}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 10}}}), nil
	}}
	resp, err := newTestClient(f).Lookup(context.Background(), "example.com", dnsmessage.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.networks, []string{"udp", "tcp"}) {
		t.Errorf("networks used = %v, want [udp tcp]", f.networks)
	}
	if len(resp.Answers) != 1 {
		t.Errorf("got %d answers after TCP retry, want 1", len(resp.Answers))
	}
}

func TestLookupNXDOMAINIsNotAnError(t *testing.T) {
	f := &fakeExchange{respond: func(_ string, q []byte) ([]byte, error) {
		return reply(t, q, dnsmessage.RCodeNameError, false), nil
	}}
	resp, err := newTestClient(f).Lookup(context.Background(), "nope.example.com", dnsmessage.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	if resp.RCode != dnsmessage.RCodeNameError || len(resp.Answers) != 0 {
		t.Errorf("got rcode %v with %d answers, want NXDOMAIN with none", resp.RCode, len(resp.Answers))
	}
}

func TestLookupRejectsMismatchedReplies(t *testing.T) {
	tests := []struct {
		name    string
		respond func(t *testing.T, q []byte) []byte
		wantErr string
	}{
		{"wrong ID", func(t *testing.T, q []byte) []byte {
			r := reply(t, q, dnsmessage.RCodeSuccess, false)
			r[0] ^= 0xff
			return r
		}, "doesn't match the query"},
		{"wrong question", func(t *testing.T, q []byte) []byte {
			other, err := buildQuery(0, "example.org", dnsmessage.TypeA)
			if err != nil {
				t.Fatal(err)
			}
			copy(other, q[:2]) // same ID, different question
			return reply(t, other, dnsmessage.RCodeSuccess, false)
		}, "different question"},
		{"garbage", func(*testing.T, []byte) []byte { return []byte{1, 2, 3} }, "malformed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeExchange{respond: func(_ string, q []byte) ([]byte, error) { return tt.respond(t, q), nil }}
			_, err := newTestClient(f).Lookup(context.Background(), "example.com", dnsmessage.TypeA)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestLookupNetworkError(t *testing.T) {
	f := &fakeExchange{respond: func(string, []byte) ([]byte, error) { return nil, errors.New("i/o timeout") }}
	_, err := newTestClient(f).Lookup(context.Background(), "example.com", dnsmessage.TypeA)
	if err == nil || !strings.Contains(err.Error(), "querying 192.0.2.53:53: i/o timeout") {
		t.Errorf("error = %v, want it to name the resolver and the cause", err)
	}
}

func TestBuildQuery(t *testing.T) {
	q, err := buildQuery(1234, "example.com", dnsmessage.TypeNS)
	if err != nil {
		t.Fatal(err)
	}
	var m dnsmessage.Message
	if err := m.Unpack(q); err != nil {
		t.Fatal(err)
	}
	if m.Header.ID != 1234 || !m.Header.RecursionDesired || m.Header.Response {
		t.Errorf("header = %+v, want ID 1234, recursion desired, not a response", m.Header)
	}
	if len(m.Questions) != 1 || m.Questions[0].Name.String() != "example.com." || m.Questions[0].Type != dnsmessage.TypeNS {
		t.Errorf("questions = %v, want one NS question for example.com.", m.Questions)
	}
	if len(m.Additionals) != 1 || m.Additionals[0].Header.Type != dnsmessage.TypeOPT || m.Additionals[0].Header.Class != ednsUDPSize {
		t.Errorf("additionals = %v, want an EDNS0 OPT record advertising %d bytes", m.Additionals, ednsUDPSize)
	}
}

func TestParseResolvConf(t *testing.T) {
	tests := []struct {
		name    string
		conf    string
		want    string
		wantErr bool
	}{
		{"first nameserver wins", "# comment\nsearch example.com\nnameserver 192.0.2.53\nnameserver 192.0.2.54\n", "192.0.2.53:53", false},
		{"IPv6", "nameserver 2001:db8::53\n", "[2001:db8::53]:53", false},
		{"none listed", "search example.com\n", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseResolvConf(strings.NewReader(tt.conf))
			if (err != nil) != tt.wantErr || got != tt.want {
				t.Errorf("got %q, %v; want %q (error: %v)", got, err, tt.want, tt.wantErr)
			}
		})
	}
}
