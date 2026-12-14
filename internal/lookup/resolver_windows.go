//go:build windows

package lookup

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"
)

// errStopDial ends the throwaway lookup in SystemResolver once the resolver's
// address is known.
var errStopDial = errors.New("stop dial")

// SystemResolver returns the DNS server Windows is configured to use, as
// "host:port".
//
// Windows has no /etc/resolv.conf. Go's own resolver reads the adapters'
// DNS settings from the OS, then calls Dial with the server it picked, so a
// Dial that records the address and refuses to connect gets that server
// without running any commands or adding a dependency. No query is sent.
func SystemResolver() (string, error) {
	var server string
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			server = address
			return nil, errStopDial
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// The lookup is expected to fail; only the address passed to Dial matters.
	_, _ = r.LookupHost(ctx, "resolver-probe.invalid")
	if server == "" {
		return "", fmt.Errorf("finding a DNS resolver: no DNS server found in the Windows network settings")
	}
	return server, nil
}
