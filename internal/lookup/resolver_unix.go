//go:build !windows

package lookup

import (
	"fmt"
	"os"
)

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
