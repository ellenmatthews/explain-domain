package report

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ellenmatthews/explain-domain/internal/check"
)

var update = flag.Bool("update", false, "rewrite expected output files in testdata/")

func TestText(t *testing.T) {
	results := []check.Result{
		{
			ID:       "ns",
			Title:    "Nameservers",
			About:    "The servers that hold the domain's official DNS records.\nIf they all go down, the domain stops resolving.",
			Commands: []string{"dig NS example.com +short"},
			Status:   check.StatusOK,
			Values: []check.Field{
				{Label: "Nameserver", Value: "ns1.example.net"},
				{Label: "Nameserver", Value: "ns2.example.org"},
				{Label: "Providers", Value: "2"},
			},
			Findings: []check.Finding{
				{Text: "Two independent DNS providers are used.", Concept: check.Availability},
				{Text: "Nameserver names reveal who runs DNS.", Concept: check.Recon},
				{Text: "Both nameservers answered."},
			},
		},
		{
			ID:       "traceroute",
			Title:    "Traceroute",
			About:    "The route packets take from this machine to the server, one router at a time.",
			Status:   check.StatusUnavailable,
			Err:      "traceroute isn't installed",
			Commands: []string{"traceroute -m 20 example.com"},
		},
		{
			ID:     "cname",
			Title:  "CNAME",
			About:  "An alias that points one name at another name.",
			Status: check.StatusOK,
		},
	}

	var b strings.Builder
	summary := []check.Finding{
		{Text: "DNS is run by example.net.", Concept: check.Availability},
		{Text: "Not checked: Traceroute (unavailable)."},
	}
	if err := Text(&b, "example.com", results, summary); err != nil {
		t.Fatal(err)
	}

	compareWithFile(t, "text_output.txt", b.String())
}

// compareWithFile checks got against the expected output in testdata/<name>.
// After an intentional change to the output, run
// "go test ./internal/report -update" to rewrite the file, then review the diff before committing.
func compareWithFile(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading expected output (run with -update to create it): %v", err)
	}
	if got != string(want) {
		t.Errorf("output doesn't match %s\n--- got ---\n%s\n--- want ---\n%s", path, got, want)
	}
}

func TestWrap(t *testing.T) {
	long := strings.Repeat("word ", 30)
	for _, line := range strings.Split(wrap(long, "  • ", "    "), "\n") {
		if n := len([]rune(line)); n > wrapWidth {
			t.Errorf("line is %d characters, want at most %d: %q", n, wrapWidth, line)
		}
	}
	tests := []struct {
		in, want string
	}{
		{"short", "  • short"},
		{"first\nsecond", "  • first\n    second"},
		{strings.Repeat("x", 100), "  • " + strings.Repeat("x", 100)}, // a word too long to wrap is left whole
	}
	for _, tt := range tests {
		if got := wrap(tt.in, "  • ", "    "); got != tt.want {
			t.Errorf("wrap(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}
