package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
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
		{"two domains compare", []string{"example.com", "example.org"}, 0, "COMPARISON", ""},
		{"flag between domains", []string{"example.com", "--timeout", "5s", "example.org"}, 0, "COMPARISON", ""},
		{"same domain twice", []string{"example.com", "https://EXAMPLE.com/"}, 0, "explain-domain: example.com", ""},
		{"compare with json", []string{"example.com", "example.org", "--json"}, 2, "", "aren't supported when comparing"},
		{"compare with out", []string{"example.com", "example.org", "--out", "results"}, 2, "", "aren't supported when comparing"},
		{"compare with invalid domain", []string{"example.com", "192.0.2.1"}, 2, "", "IP address"},
		{"invalid domain", []string{"192.0.2.1"}, 2, "", "IP address"},
		{"unknown flag", []string{"--nope", "example.com"}, 2, "", "flag provided but not defined"},
		{"help", []string{"-h"}, 0, "", "Usage: explain-domain"},
		{"version", []string{"--version"}, 0, "explain-domain dev", ""},
		{"version after domain", []string{"example.com", "--version"}, 0, "explain-domain dev", ""},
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

func TestRunCompareReports(t *testing.T) {
	tests := []struct {
		name        string
		args        []string
		wantReports bool
	}{
		{"table only", []string{"example.com", "example.org"}, false},
		{"reports then table", []string{"example.com", "example.org", "--reports"}, true},
		{"explained reports then table", []string{"--reports", "--explain", "example.com", "example.org"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr strings.Builder
			if code := run(context.Background(), tt.args, &stdout, &stderr, noChecks); code != 0 {
				t.Fatalf("exit code %d, stderr: %s", code, stderr.String())
			}
			out := stdout.String()
			table := strings.Index(out, "COMPARISON")
			if table < 0 {
				t.Fatalf("no comparison table in:\n%s", out)
			}
			for _, d := range []string{"example.com", "example.org"} {
				i := strings.Index(out, "explain-domain: "+d)
				if got := i >= 0; got != tt.wantReports {
					t.Errorf("report for %s printed = %v, want %v", d, got, tt.wantReports)
				}
				if i > table {
					t.Errorf("report for %s comes after the table", d)
				}
			}
		})
	}
}

func TestRunReportsOneDomain(t *testing.T) {
	var with, without, stderr strings.Builder
	run(context.Background(), []string{"example.com", "--reports"}, &with, &stderr, noChecks)
	run(context.Background(), []string{"example.com"}, &without, &stderr, noChecks)
	if with.String() != without.String() {
		t.Errorf("--reports changed single-domain output:\n%s\nwant:\n%s", with.String(), without.String())
	}
}

func TestRunJSON(t *testing.T) {
	var stdout, stderr strings.Builder
	if code := run(context.Background(), []string{"example.com", "--json"}, &stdout, &stderr, noChecks); code != 0 {
		t.Fatalf("exit code %d, stderr: %s", code, stderr.String())
	}
	var out struct {
		Domain string `json:"domain"`
	}
	if err := json.Unmarshal([]byte(stdout.String()), &out); err != nil || out.Domain != "example.com" {
		t.Errorf("got %q, %v; want JSON for example.com", stdout.String(), err)
	}
}

func TestRunOut(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "results") // doesn't exist yet
	var stdout, stderr strings.Builder
	if code := run(context.Background(), []string{"example.com", "--out", dir}, &stdout, &stderr, noChecks); code != 0 {
		t.Fatalf("exit code %d, stderr: %s", code, stderr.String())
	}
	files, err := filepath.Glob(filepath.Join(dir, "example.com-*.md"))
	if err != nil || len(files) != 1 {
		t.Fatalf("got files %v (%v), want one example.com report", files, err)
	}
	content, err := os.ReadFile(files[0])
	if err != nil || !strings.HasPrefix(string(content), "# explain-domain: example.com") {
		t.Errorf("report starts %q, want the markdown title", content)
	}
	if !strings.Contains(stderr.String(), "saved report to "+files[0]) {
		t.Errorf("stderr = %q, want it to say where the report went", stderr.String())
	}
	if !strings.Contains(stdout.String(), "explain-domain: example.com") {
		t.Errorf("--out should still print the normal output, got %q", stdout.String())
	}
}
