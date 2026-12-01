package lookup

import (
	"context"
	"fmt"
	"io"
	"net"
)

// maxWHOISReply caps how much of a WHOIS reply is read.
const maxWHOISReply = 1 << 20

// WHOIS sends one query to one WHOIS server.
type WHOIS interface {
	Query(ctx context.Context, server, query string) (string, error)
}

// WHOISClient is the real WHOIS implementation: a plain TCP connection to port 43 (RFC 3912).
// The protocol is just "send a line, read until the server closes the connection".
type WHOISClient struct{}

// NewWHOISClient returns a WHOIS client.
func NewWHOISClient() *WHOISClient { return &WHOISClient{} }

// Query implements WHOIS.
func (c *WHOISClient) Query(ctx context.Context, server, query string) (string, error) {
	return queryWHOIS(ctx, net.JoinHostPort(server, "43"), query)
}

func queryWHOIS(ctx context.Context, addr, query string) (string, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultTimeout)
		defer cancel()
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return "", err
	}
	if _, err := fmt.Fprintf(conn, "%s\r\n", query); err != nil {
		return "", err
	}
	b, err := io.ReadAll(io.LimitReader(conn, maxWHOISReply))
	return string(b), err
}
