// Package lookup holds the interfaces checks use to reach the network, and
// the real implementations behind them. It is the only package that opens
// network connections, so checks can be tested with stubs.
package lookup

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// DNS sends a single query to a recursive resolver.
type DNS interface {
	Lookup(ctx context.Context, name string, t dnsmessage.Type) (DNSResponse, error)
}

// DNSResponse is the part of a DNS reply the checks use.
type DNSResponse struct {
	RCode   dnsmessage.RCode // e.g. RCodeNameError for NXDOMAIN, which isn't a Go error
	Answers []Record
}

// Record is one answer record in a simplified form.
type Record struct {
	Name  string // owner name, lowercase, no trailing dot
	Type  dnsmessage.Type
	TTL   uint32
	Value string // target name for NS/CNAME/PTR, address for A/AAAA, hex for other types
}

// TypeDS is the DNSSEC delegation signer record type, which dnsmessage
// doesn't define a constant for.
const TypeDS dnsmessage.Type = 43

// ednsUDPSize is the largest UDP reply we ask for. 1232 bytes avoids IP
// fragmentation on almost every network (the DNS Flag Day 2020 value).
const ednsUDPSize = 1232

// defaultTimeout applies when the caller's context has no deadline.
const defaultTimeout = 5 * time.Second

// DNSClient talks to one resolver, over UDP first and TCP if the answer was
// too big for UDP.
type DNSClient struct {
	server   string // host:port
	exchange func(ctx context.Context, network, server string, query []byte) ([]byte, error)
}

// NewDNSClient returns a client for the resolver at server ("host:port").
func NewDNSClient(server string) *DNSClient {
	return &DNSClient{server: server, exchange: exchange}
}

// Server returns the resolver address the client sends queries to.
func (c *DNSClient) Server() string { return c.server }

// Lookup asks the resolver for records of type t for name.
func (c *DNSClient) Lookup(ctx context.Context, name string, t dnsmessage.Type) (DNSResponse, error) {
	// A random ID, along with the random source port the OS picks, makes it
	// harder for an attacker to forge a reply (cache poisoning).
	id := uint16(rand.Uint32())
	query, err := buildQuery(id, name, t)
	if err != nil {
		return DNSResponse{}, err
	}

	raw, err := c.exchange(ctx, "udp", c.server, query)
	if err != nil {
		return DNSResponse{}, fmt.Errorf("querying %s: %w", c.server, err)
	}
	resp, truncated, err := parseResponse(raw, id, name, t)
	if err != nil {
		return DNSResponse{}, err
	}
	if !truncated {
		return resp, nil
	}

	// The reply didn't fit in a UDP packet (common with DNSSEC), so the
	// resolver set the TC bit. Ask again over TCP, which has no size limit.
	raw, err = c.exchange(ctx, "tcp", c.server, query)
	if err != nil {
		return DNSResponse{}, fmt.Errorf("querying %s over TCP: %w", c.server, err)
	}
	resp, _, err = parseResponse(raw, id, name, t)
	return resp, err
}

func buildQuery(id uint16, name string, t dnsmessage.Type) ([]byte, error) {
	n, err := dnsmessage.NewName(strings.TrimSuffix(name, ".") + ".")
	if err != nil {
		return nil, fmt.Errorf("invalid DNS name %q: %w", name, err)
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(dnsmessage.Question{Name: n, Type: t, Class: dnsmessage.ClassINET}); err != nil {
		return nil, err
	}
	// EDNS0 tells the resolver we can accept replies bigger than the
	// original 512-byte UDP limit.
	if err := b.StartAdditionals(); err != nil {
		return nil, err
	}
	var opt dnsmessage.ResourceHeader
	if err := opt.SetEDNS0(ednsUDPSize, dnsmessage.RCodeSuccess, false); err != nil {
		return nil, err
	}
	if err := b.OPTResource(opt, dnsmessage.OPTResource{}); err != nil {
		return nil, err
	}
	return b.Finish()
}

// parseResponse checks that raw answers our query and extracts the answer
// records. truncated reports that the reply had the TC bit set.
func parseResponse(raw []byte, id uint16, name string, t dnsmessage.Type) (resp DNSResponse, truncated bool, err error) {
	var p dnsmessage.Parser
	h, err := p.Start(raw)
	if err != nil {
		return DNSResponse{}, false, fmt.Errorf("malformed DNS reply: %w", err)
	}
	if !h.Response || h.ID != id {
		return DNSResponse{}, false, errors.New("DNS reply doesn't match the query")
	}
	q, err := p.Question()
	if err != nil {
		return DNSResponse{}, false, fmt.Errorf("malformed DNS reply: %w", err)
	}
	if q.Type != t || !strings.EqualFold(trimDot(q.Name.String()), trimDot(name)) {
		return DNSResponse{}, false, errors.New("DNS reply is for a different question")
	}
	if h.Truncated {
		return DNSResponse{}, true, nil
	}
	if err := p.SkipAllQuestions(); err != nil {
		return DNSResponse{}, false, fmt.Errorf("malformed DNS reply: %w", err)
	}
	answers, err := p.AllAnswers()
	if err != nil {
		return DNSResponse{}, false, fmt.Errorf("malformed DNS reply: %w", err)
	}

	resp.RCode = h.RCode
	for _, a := range answers {
		r := Record{
			Name: strings.ToLower(trimDot(a.Header.Name.String())),
			Type: a.Header.Type,
			TTL:  a.Header.TTL,
		}
		switch b := a.Body.(type) {
		case *dnsmessage.AResource:
			r.Value = netip.AddrFrom4(b.A).String()
		case *dnsmessage.AAAAResource:
			r.Value = netip.AddrFrom16(b.AAAA).String()
		case *dnsmessage.NSResource:
			r.Value = strings.ToLower(trimDot(b.NS.String()))
		case *dnsmessage.CNAMEResource:
			r.Value = strings.ToLower(trimDot(b.CNAME.String()))
		case *dnsmessage.PTRResource:
			r.Value = strings.ToLower(trimDot(b.PTR.String()))
		case *dnsmessage.UnknownResource:
			r.Value = hex.EncodeToString(b.Data)
		default:
			continue // a type no check asks for, e.g. MX in an unrelated answer
		}
		resp.Answers = append(resp.Answers, r)
	}
	return resp, false, nil
}

// exchange sends one query and returns the raw reply.
func exchange(ctx context.Context, network, server string, query []byte) ([]byte, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultTimeout)
		defer cancel()
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}

	if network == "tcp" {
		// Over TCP each message is prefixed with its length (RFC 1035 4.2.2).
		msg := binary.BigEndian.AppendUint16(nil, uint16(len(query)))
		if _, err := conn.Write(append(msg, query...)); err != nil {
			return nil, err
		}
		var size [2]byte
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return nil, err
		}
		reply := make([]byte, binary.BigEndian.Uint16(size[:]))
		_, err := io.ReadFull(conn, reply)
		return reply, err
	}

	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		// Ignore packets whose ID doesn't match: they're stale replies or
		// forgeries, and the real answer may still be on its way.
		if n >= 2 && buf[0] == query[0] && buf[1] == query[1] {
			return buf[:n], nil
		}
	}
}

// SystemResolver returns the first resolver listed in /etc/resolv.conf as
// "host:port".
func SystemResolver() (string, error) {
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return "", fmt.Errorf("finding a DNS resolver: %w", err)
	}
	defer f.Close()
	return parseResolvConf(f)
}

func parseResolvConf(r io.Reader) (string, error) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 2 && fields[0] == "nameserver" {
			return net.JoinHostPort(fields[1], "53"), nil
		}
	}
	if err := sc.Err(); err != nil {
		return "", fmt.Errorf("reading resolv.conf: %w", err)
	}
	return "", errors.New("no nameserver listed in /etc/resolv.conf")
}

func trimDot(s string) string { return strings.TrimSuffix(s, ".") }
