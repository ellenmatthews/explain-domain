package check

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/ellenmatthews/explain-domain/internal/explain"
	"github.com/ellenmatthews/explain-domain/internal/lookup"
	"github.com/ellenmatthews/explain-domain/internal/providers"
	"github.com/ellenmatthews/explain-domain/internal/target"
)

const (
	traceMaxHops = 20
	traceProbes  = 2 // per hop; the default of 3 makes slow routes very slow
	traceWait    = 1 // seconds to wait for each probe
	// traceRunLimit stops the command itself, a little before the check's
	// own time limit, so hops found so far can still be shown.
	traceRunLimit   = 45 * time.Second
	traceCheckLimit = 50 * time.Second
)

// privateNetwork labels hops with private addresses, such as a home router.
const privateNetwork = "private network"

// Traceroute runs the system traceroute and explains the route.
type Traceroute struct {
	cmd       lookup.Commander
	providers *providers.Set
	runLimit  time.Duration
	goos      string // which system's command and flags to use; runtime.GOOS unless a test says otherwise
}

// NewTraceroute returns the route check.
func NewTraceroute(cmd lookup.Commander, p *providers.Set) *Traceroute {
	return &Traceroute{cmd: cmd, providers: p, runLimit: traceRunLimit, goos: runtime.GOOS}
}

// ID implements Check.
func (c *Traceroute) ID() string { return "traceroute" }

// Timeout implements Timeouter: traceroute waits on each hop in turn.
func (c *Traceroute) Timeout() time.Duration { return traceCheckLimit }

// TraceData is the route check's machine-readable result.
type TraceData struct {
	Target  string     `json:"target"`
	Address string     `json:"address,omitempty"`
	Hops    []TraceHop `json:"hops"`
	Reached bool       `json:"reached"`
}

// TraceHop is one line of traceroute output.
type TraceHop struct {
	Number     int              `json:"number"`
	Responders []TraceResponder `json:"responders,omitempty"` // empty when nothing replied
	RTT        float64          `json:"rtt_ms,omitempty"`     // fastest reply, in milliseconds
	Operator   string           `json:"operator,omitempty"`   // provider, registrable domain or "private network"
}

// TraceResponder is a router that replied for a hop.
type TraceResponder struct {
	Name string `json:"name,omitempty"`
	IP   string `json:"ip"`
}

// Run implements Check.
func (c *Traceroute) Run(ctx context.Context, d target.Domain) Result {
	name, args := traceCommand(c.goos, d)
	r := Result{Commands: []string{name + " " + strings.Join(args, " ")}}

	runCtx, cancel := context.WithTimeout(ctx, c.runLimit)
	defer cancel()
	stdout, stderr, err := c.cmd.Run(runCtx, name, args...)
	switch {
	case errors.Is(err, lookup.ErrNotInstalled):
		r.Status, r.Err = StatusUnavailable, explain.TraceNotInstalled
		return r
	case errors.Is(err, lookup.ErrNeedsPermission):
		r.Status, r.Err = StatusUnavailable, explain.TraceNeedsPermission
		return r
	}

	data := parseTraceroute(stdout + "\n" + stderr)
	data.Target = string(d)
	if len(data.Hops) == 0 {
		msg := strings.TrimSpace(stderr)
		if msg == "" && err != nil {
			msg = err.Error()
		}
		r.Status, r.Err = StatusError, msg
		return r
	}
	for i := range data.Hops {
		data.Hops[i].Operator = c.operator(data.Hops[i])
	}
	if last := data.Hops[len(data.Hops)-1]; data.Address != "" {
		for _, resp := range last.Responders {
			data.Reached = data.Reached || resp.IP == data.Address
		}
	}
	r.Status, r.Data = StatusOK, data

	for _, h := range data.Hops {
		r.Values = append(r.Values, Field{strconv.Itoa(h.Number), describeHop(h)})
	}
	r.Findings = traceFindings(data, runCtx.Err() != nil)
	r.Brief = []string{traceBrief(data)}
	return r
}

// traceCommand returns the route command for a system. Windows has tracert,
// which takes its hop limit and timeout in different flags (the timeout is in
// milliseconds) and always sends three probes per hop.
func traceCommand(goos string, d target.Domain) (string, []string) {
	if goos == "windows" {
		return "tracert", []string{"-h", strconv.Itoa(traceMaxHops), "-w", strconv.Itoa(traceWait * 1000), string(d)}
	}
	return "traceroute", []string{"-m", strconv.Itoa(traceMaxHops), "-q", strconv.Itoa(traceProbes), "-w", strconv.Itoa(traceWait), string(d)}
}

func (c *Traceroute) operator(h TraceHop) string {
	if len(h.Responders) == 0 {
		return ""
	}
	resp := h.Responders[0]
	if ip, err := netip.ParseAddr(resp.IP); err == nil && (ip.IsPrivate() || ip.IsLoopback()) {
		return privateNetwork
	}
	if p, ok := c.providers.MatchHost(resp.Name); ok && resp.Name != "" {
		return p.Name
	}
	if strings.Contains(resp.Name, ".") && resp.Name != resp.IP {
		return registrableDomain(resp.Name)
	}
	return ""
}

func traceFindings(data TraceData, timedOut bool) []Finding {
	var fs []Finding

	// The networks crossed, in order, without repeats.
	var path []string
	for _, h := range data.Hops {
		if h.Operator != "" && (len(path) == 0 || path[len(path)-1] != h.Operator) {
			path = append(path, h.Operator)
		}
	}
	if len(path) > 0 {
		fs = append(fs, Finding{Text: explain.TracePath(strings.Join(path, " → "), len(data.Hops), data.Reached)})
	}

	trailing := 0
	for i := len(data.Hops) - 1; i >= 0 && len(data.Hops[i].Responders) == 0; i-- {
		trailing++
	}
	silent := 0
	for _, h := range data.Hops[:len(data.Hops)-trailing] {
		if len(h.Responders) == 0 {
			silent++
		}
	}
	switch {
	case data.Reached:
	case timedOut:
		fs = append(fs, Finding{Text: explain.TraceStopped})
	case trailing > 0:
		fs = append(fs, Finding{explain.TraceFiltered(trailing), Recon})
	case len(data.Hops) >= traceMaxHops:
		fs = append(fs, Finding{Text: explain.TraceHopLimit})
	}
	if silent > 0 {
		fs = append(fs, Finding{Text: explain.TraceSilent(silent)})
	}
	for _, h := range data.Hops {
		if len(h.Responders) > 0 && h.Responders[0].Name != "" && h.Operator != privateNetwork {
			fs = append(fs, Finding{explain.TraceRouterNames, Recon})
			break
		}
	}
	return fs
}

func describeHop(h TraceHop) string {
	if len(h.Responders) == 0 {
		return "*  (no reply)"
	}
	var parts []string
	for _, resp := range h.Responders {
		if resp.Name != "" {
			parts = append(parts, fmt.Sprintf("%s (%s)", resp.Name, resp.IP))
		} else {
			parts = append(parts, resp.IP)
		}
	}
	s := strings.Join(parts, ", ") + fmt.Sprintf("  %.1f ms", h.RTT)
	if h.Operator != "" {
		s += "  [" + h.Operator + "]"
	}
	return s
}

var (
	// Windows' tracert writes "Tracing route to example.com [192.0.2.10]" and
	// puts addresses in square brackets rather than parentheses.
	traceHeader = regexp.MustCompile(`(?:traceroute6? to \S+ \(|Tracing route to \S+ \[)([0-9A-Fa-f:.]+)[)\]]`)
	traceHop    = regexp.MustCompile(`^\s*(\d+)\s+(.*)$`)
	traceNamed  = regexp.MustCompile(`(\S+)\s+[(\[]([0-9A-Fa-f:.]+)[)\]]`)
	traceRTT    = regexp.MustCompile(`([\d.]+)\s*ms`) // tracert's "<1 ms" reads as 1 ms
)

// parseTraceroute reads macOS, Linux and Windows (tracert) output. The first
// three lines below are macOS and Linux style, and a Windows example follows:
//
//	traceroute to example.com (192.0.2.10), 20 hops max, 40 byte packets
//	 1  router.example.net (198.51.100.1)  1.234 ms  1.100 ms
//	 2  * *
//	 3  203.0.113.7  5.1 ms *
//	 4  a.example.net (203.0.113.8)  6.0 ms b.example.net (203.0.113.9)  6.2 ms
//
// Windows:
//
//	Tracing route to example.com [192.0.2.10]
//	over a maximum of 20 hops:
//	  1    <1 ms    <1 ms    <1 ms  router.example.net [198.51.100.1]
//	  2     *        *        *     Request timed out.
//	  3     5 ms     6 ms     5 ms  203.0.113.7
func parseTraceroute(out string) TraceData {
	var data TraceData
	for _, line := range strings.Split(out, "\n") {
		if m := traceHeader.FindStringSubmatch(line); m != nil {
			data.Address = m[1]
			continue
		}
		m := traceHop.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		n, _ := strconv.Atoi(m[1])
		hop := TraceHop{Number: n}
		rest := m[2]

		if named := traceNamed.FindAllStringSubmatch(rest, -1); named != nil {
			for _, nm := range named {
				hop.Responders = appendResponder(hop.Responders, TraceResponder{Name: nm[1], IP: nm[2]})
			}
		} else {
			for _, tok := range strings.Fields(rest) {
				if _, err := netip.ParseAddr(tok); err == nil {
					hop.Responders = appendResponder(hop.Responders, TraceResponder{IP: tok})
				}
			}
		}
		// A name in parentheses that's just the address again carries no
		// extra information.
		for i, resp := range hop.Responders {
			if resp.Name == resp.IP {
				hop.Responders[i].Name = ""
			}
		}
		for _, rtt := range traceRTT.FindAllStringSubmatch(rest, -1) {
			if v, err := strconv.ParseFloat(rtt[1], 64); err == nil && (hop.RTT == 0 || v < hop.RTT) {
				hop.RTT = v
			}
		}
		data.Hops = append(data.Hops, hop)
	}
	return data
}

func appendResponder(list []TraceResponder, r TraceResponder) []TraceResponder {
	for _, existing := range list {
		if existing.IP == r.IP {
			return list
		}
	}
	return append(list, r)
}

// traceBrief is the compact view: the hop count and networks crossed.
func traceBrief(data TraceData) string {
	var path []string
	for _, h := range data.Hops {
		if h.Operator != "" && (len(path) == 0 || path[len(path)-1] != h.Operator) {
			path = append(path, h.Operator)
		}
	}
	s := fmt.Sprintf("%d hops", len(data.Hops))
	if len(data.Hops) == 1 {
		s = "1 hop"
	}
	if len(path) > 0 {
		s += ": " + strings.Join(path, " → ")
	}
	if data.Reached {
		return s + " (reached)"
	}
	return s + " (didn't reach the server)"
}
