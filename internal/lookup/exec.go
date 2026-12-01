package lookup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

var (
	// ErrNotInstalled means the command couldn't be found.
	ErrNotInstalled = errors.New("not installed")
	// ErrNeedsPermission means the command ran but the OS refused it, e.g.
	// because it needs root on this system.
	ErrNeedsPermission = errors.New("needs extra permissions")
)

// extraPaths are searched when a command isn't on PATH. traceroute lives in
// /usr/sbin on both macOS and Linux, which isn't always on a normal user's
// PATH.
var extraPaths = []string{"/usr/sbin", "/sbin", "/usr/bin"}

// Commander runs a system command.
type Commander interface {
	// Run returns everything the command wrote, even if it failed or was
	// stopped by ctx part-way through.
	Run(ctx context.Context, name string, args ...string) (stdout, stderr string, err error)
}

// ExecCommander is the real Commander.
type ExecCommander struct{}

// NewExecCommander returns a Commander that runs real programs.
func NewExecCommander() *ExecCommander { return &ExecCommander{} }

// Run implements Commander.
func (ExecCommander) Run(ctx context.Context, name string, args ...string) (string, string, error) {
	path, err := findCommand(name)
	if err != nil {
		return "", "", err
	}
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err = cmd.Run()
	if err != nil && needsPermission(stderr.String()) {
		err = fmt.Errorf("%s %w", name, ErrNeedsPermission)
	}
	return stdout.String(), stderr.String(), err
}

func findCommand(name string) (string, error) {
	if path, err := exec.LookPath(name); err == nil {
		return path, nil
	}
	for _, dir := range extraPaths {
		path := filepath.Join(dir, name)
		if info, err := os.Stat(path); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return path, nil
		}
	}
	return "", fmt.Errorf("%s %w", name, ErrNotInstalled)
}

func needsPermission(stderr string) bool {
	s := strings.ToLower(stderr)
	return strings.Contains(s, "operation not permitted") ||
		strings.Contains(s, "permission denied") ||
		strings.Contains(s, "must be root") ||
		strings.Contains(s, "requires root")
}
