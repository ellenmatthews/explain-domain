package lookup

import (
	"context"
	"errors"
	"testing"
)

func TestRunReportsMissingCommand(t *testing.T) {
	_, _, err := NewExecCommander().Run(context.Background(), "explain-domain-no-such-command")
	if !errors.Is(err, ErrNotInstalled) {
		t.Errorf("error = %v, want ErrNotInstalled", err)
	}
}

func TestRunCapturesOutput(t *testing.T) {
	// "echo" exists on every system the tool supports and doesn't touch the network.
	stdout, _, err := NewExecCommander().Run(context.Background(), "echo", "hello")
	if err != nil || stdout != "hello\n" {
		t.Errorf("got %q, %v; want \"hello\\n\"", stdout, err)
	}
}

func TestNeedsPermission(t *testing.T) {
	tests := []struct {
		stderr string
		want   bool
	}{
		{"traceroute: socket: Operation not permitted", true},
		{"You do not have enough privileges: Permission denied", true},
		{"traceroute: unknown host example.invalid", false},
	}
	for _, tt := range tests {
		if got := needsPermission(tt.stderr); got != tt.want {
			t.Errorf("needsPermission(%q) = %v, want %v", tt.stderr, got, tt.want)
		}
	}
}
