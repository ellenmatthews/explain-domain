package check

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ellenmatthews/explain-domain/internal/lookup"
	"github.com/ellenmatthews/explain-domain/internal/providers"
)

// stubCommander returns fixed output. If wait is set, it blocks until ctx
// ends, like a slow traceroute, and then returns its output so far.
type stubCommander struct {
	stdout, stderr string
	err            error
	wait           bool
	gotArgs        []string
}

func (s *stubCommander) Run(ctx context.Context, name string, args ...string) (string, string, error) {
	s.gotArgs = append([]string{name}, args...)
	if s.wait {
		<-ctx.Done()
		return s.stdout, s.stderr, ctx.Err()
	}
	return s.stdout, s.stderr, s.err
}

// Made-up traceroute output in each system's style.
const (
	// macOS: header on stderr, two probes per hop.
	macHeader = "traceroute to example.com (192.0.2.10), 20 hops max, 40 byte packets\n"
	macRoute  = ` 1  router.home (192.168.1.1)  3.174 ms  3.002 ms
 2  * *
 3  core1.example-isp.net (198.51.100.1)  8.647 ms  13.638 ms
 4  ae1.leeds-rbr1.ja.net (203.0.113.1)  12.1 ms *
 5  edge.example.com (192.0.2.10)  14.2 ms  13.9 ms
`
	// Linux: header on stdout, three probes, bare addresses, "!H" flags and
	// two routers answering for one hop.
	linuxRoute = `traceroute to example.com (192.0.2.10), 20 hops max, 60 byte packets
 1  _gateway (10.0.0.1)  0.389 ms  0.349 ms  0.336 ms
 2  198.51.100.9  5.1 ms  5.0 ms *
 3  a.example.net (203.0.113.8)  6.0 ms b.example.net (203.0.113.9)  6.2 ms  6.1 ms
 4  * * *
 5  * * *
`
)

// newUnixTraceroute is the route check set to run traceroute whatever system
// the tests run on, since NewTraceroute picks the command for the real one.
func newUnixTraceroute(cmd lookup.Commander) *Traceroute {
	c := NewTraceroute(cmd, providers.Default())
	c.goos = "linux"
	return c
}

func TestParseTraceroute(t *testing.T) {
	mac := parseTraceroute(macRoute + "\n" + macHeader)
	linux := parseTraceroute(linuxRoute)

	if mac.Address != "192.0.2.10" || linux.Address != "192.0.2.10" {
		t.Errorf("addresses = %q, %q; want 192.0.2.10 from the header on either stream", mac.Address, linux.Address)
	}
	tests := []struct {
		name string
		got  TraceHop
		want string // fmt of responders and rtt
	}{
		{"named hop", mac.Hops[0], "[{router.home 192.168.1.1}] 3.002"},
		{"no reply", mac.Hops[1], "[] 0"},
		{"one probe lost", mac.Hops[3], "[{ae1.leeds-rbr1.ja.net 203.0.113.1}] 12.1"},
		{"bare address", linux.Hops[1], "[{ 198.51.100.9}] 5"},
		{"two routers", linux.Hops[2], "[{a.example.net 203.0.113.8} {b.example.net 203.0.113.9}] 6"},
		{"three stars", linux.Hops[4], "[] 0"},
	}
	for _, tt := range tests {
		if got := fmt.Sprintf("%v %v", tt.got.Responders, tt.got.RTT); got != tt.want {
			t.Errorf("%s: got %s, want %s", tt.name, got, tt.want)
		}
	}
	if len(mac.Hops) != 5 || len(linux.Hops) != 5 {
		t.Errorf("got %d and %d hops, want 5 each", len(mac.Hops), len(linux.Hops))
	}
}

func TestTraceroute(t *testing.T) {
	tests := []struct {
		name         string
		cmd          *stubCommander
		wantStatus   Status
		wantErr      string
		wantValues   []string
		wantFindings []string
		notFindings  []string
	}{
		{
			name:       "reaches the server",
			cmd:        &stubCommander{stdout: macRoute, stderr: macHeader},
			wantStatus: StatusOK,
			wantValues: []string{
				"1: router.home (192.168.1.1)  3.0 ms  [private network]",
				"2: *  (no reply)",
				"4: ae1.leeds-rbr1.ja.net (203.0.113.1)  12.1 ms  [Jisc]",
			},
			wantFindings: []string{
				"passes through: private network → example-isp.net → Jisc → example.com, reaching the server in 5 hops",
				"One router along the way didn't reply",
				"Router names along the route are public",
			},
			notFindings: []string{"firewall"},
		},
		{
			name:       "last hops filtered",
			cmd:        &stubCommander{stdout: linuxRoute},
			wantStatus: StatusOK,
			wantFindings: []string{
				", over 5 hops",
				"The last 2 hops didn't reply. That usually means a firewall",
			},
			notFindings: []string{"along the way didn't reply"},
		},
		{
			name:         "time limit keeps partial output",
			cmd:          &stubCommander{stdout: " 1  router.home (192.168.1.1)  3.1 ms\n", wait: true},
			wantStatus:   StatusOK,
			wantFindings: []string{"hit its time limit"},
		},
		{
			name:       "not installed",
			cmd:        &stubCommander{err: fmt.Errorf("traceroute %w", lookup.ErrNotInstalled)},
			wantStatus: StatusUnavailable,
			wantErr:    "apt install traceroute",
		},
		{
			name:       "needs permission",
			cmd:        &stubCommander{err: fmt.Errorf("traceroute %w", lookup.ErrNeedsPermission)},
			wantStatus: StatusUnavailable,
			wantErr:    "needs extra permissions",
		},
		{
			name:       "fails with no output",
			cmd:        &stubCommander{stderr: "traceroute: unknown host example.com\n", err: errors.New("exit status 1")},
			wantStatus: StatusError,
			wantErr:    "unknown host",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newUnixTraceroute(tt.cmd)
			c.runLimit = 20 * time.Millisecond
			r := c.Run(context.Background(), "example.com")

			if r.Status != tt.wantStatus || !strings.Contains(r.Err, tt.wantErr) {
				t.Fatalf("status %q error %q, want %q with %q", r.Status, r.Err, tt.wantStatus, tt.wantErr)
			}
			if want := "traceroute -m 20 -q 2 -w 1 example.com"; len(r.Commands) != 1 || r.Commands[0] != want {
				t.Errorf("commands = %v, want [%s]", r.Commands, want)
			}
			if got := strings.Join(tt.cmd.gotArgs, " "); got != "traceroute -m 20 -q 2 -w 1 example.com" {
				t.Errorf("ran %q", got)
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

func TestTracerouteBrief(t *testing.T) {
	r := newUnixTraceroute(&stubCommander{stdout: macRoute, stderr: macHeader}).Run(context.Background(), "example.com")
	want := "5 hops: private network → example-isp.net → Jisc → example.com (reached)"
	if len(r.Brief) != 1 || r.Brief[0] != want {
		t.Errorf("brief = %q, want [%q]", r.Brief, want)
	}
}

func TestTracerouteOneHop(t *testing.T) {
	r := NewTraceroute(&stubCommander{
		stdout: " 1  edge.example.com (192.0.2.10)  1.0 ms\n",
		stderr: macHeader,
	}, providers.Default()).Run(context.Background(), "example.com")
	if want := "1 hop: example.com (reached)"; len(r.Brief) != 1 || r.Brief[0] != want {
		t.Errorf("brief = %q, want [%q]", r.Brief, want)
	}
	if !strings.Contains(r.Findings[0].Text, "reaching the server in 1 hop.") {
		t.Errorf("finding = %q, want \"1 hop\"", r.Findings[0].Text)
	}
}

func TestTracerouteAsksForLongerTimeout(t *testing.T) {
	var c Check = NewTraceroute(&stubCommander{}, providers.Default())
	if to, ok := c.(Timeouter); !ok || to.Timeout() <= traceRunLimit {
		t.Errorf("traceroute should ask for more time than its command limit (%s)", traceRunLimit)
	}
}

// Made-up tracert output in Windows' style: bracketed addresses, "<1 ms",
// one router per hop and "Request timed out." for silent hops.
const windowsRoute = `
Tracing route to example.com [192.0.2.10]
over a maximum of 20 hops:

  1    <1 ms    <1 ms    <1 ms  router.home [192.168.1.1]
  2     *        *        *     Request timed out.
  3     8 ms     9 ms     8 ms  203.0.113.7
  4    12 ms     *       13 ms  ae1.leeds-rbr1.ja.net [203.0.113.1]
  5    14 ms    14 ms    15 ms  edge.example.com [192.0.2.10]

Trace complete.
`

func TestParseTracert(t *testing.T) {
	got := parseTraceroute(windowsRoute)
	if got.Address != "192.0.2.10" {
		t.Errorf("address = %q, want 192.0.2.10 from the header", got.Address)
	}
	if len(got.Hops) != 5 {
		t.Fatalf("got %d hops, want 5", len(got.Hops))
	}
	tests := []struct {
		name string
		got  TraceHop
		want string
	}{
		{"named hop, under 1 ms", got.Hops[0], "[{router.home 192.168.1.1}] 1"},
		{"timed out", got.Hops[1], "[] 0"},
		{"bare address", got.Hops[2], "[{ 203.0.113.7}] 8"},
		{"one probe lost", got.Hops[3], "[{ae1.leeds-rbr1.ja.net 203.0.113.1}] 12"},
	}
	for _, tt := range tests {
		if g := fmt.Sprintf("%v %v", tt.got.Responders, tt.got.RTT); g != tt.want {
			t.Errorf("%s: got %s, want %s", tt.name, g, tt.want)
		}
	}
}

func TestTracerouteCommand(t *testing.T) {
	tests := []struct {
		goos     string
		wantName string
		wantArgs string
	}{
		{"windows", "tracert", "-h 20 -w 1000 example.com"},
		{"linux", "traceroute", "-m 20 -q 2 -w 1 example.com"},
		{"darwin", "traceroute", "-m 20 -q 2 -w 1 example.com"},
	}
	for _, tt := range tests {
		name, args := traceCommand(tt.goos, "example.com")
		if name != tt.wantName || strings.Join(args, " ") != tt.wantArgs {
			t.Errorf("%s: got %s %v, want %s %s", tt.goos, name, args, tt.wantName, tt.wantArgs)
		}
	}
}

func TestTracerouteRunsTracertOnWindows(t *testing.T) {
	cmd := &stubCommander{stdout: windowsRoute}
	c := &Traceroute{cmd: cmd, providers: providers.Default(), runLimit: time.Second, goos: "windows"}
	r := c.Run(context.Background(), "example.com")
	if r.Status != StatusOK {
		t.Fatalf("status = %v (%s), want ok", r.Status, r.Err)
	}
	if cmd.gotArgs[0] != "tracert" {
		t.Errorf("ran %q, want tracert", cmd.gotArgs[0])
	}
	if len(r.Commands) != 1 || !strings.HasPrefix(r.Commands[0], "tracert ") {
		t.Errorf("commands = %v, want one starting with tracert", r.Commands)
	}
}
