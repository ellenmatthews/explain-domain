package main

import (
	"context"
	"strings"
	"testing"

	"github.com/ellenmatthews/explain-domain/internal/check"
)

func noChecks() ([]check.Check, error) { return nil, nil }

func TestRun(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{"domain", []string{"https://Example.com/"}, 0, "explain-domain: example.com", ""},
		{"flag after domain", []string{"example.com", "--timeout", "5s"}, 0, "explain-domain: example.com", ""},
		{"flag before domain", []string{"--timeout=5s", "example.com"}, 0, "explain-domain: example.com", ""},
		{"explain flag", []string{"example.com", "--explain"}, 0, "explain-domain: example.com", ""},
		{"no domain", nil, 2, "", "no domain given"},
		{"two domains", []string{"example.com", "example.org"}, 2, "", "extra arguments"},
		{"invalid domain", []string{"192.0.2.1"}, 2, "", "IP address"},
		{"unknown flag", []string{"--nope", "example.com"}, 2, "", "flag provided but not defined"},
		{"help", []string{"-h"}, 0, "", "Usage: explain-domain"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr strings.Builder
			code := run(context.Background(), tt.args, &stdout, &stderr, noChecks)
			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d (stderr: %s)", code, tt.wantCode, stderr.String())
			}
			if !strings.Contains(stdout.String(), tt.wantStdout) {
				t.Errorf("stdout = %q, want it to contain %q", stdout.String(), tt.wantStdout)
			}
			if !strings.Contains(stderr.String(), tt.wantStderr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr.String(), tt.wantStderr)
			}
		})
	}
}
