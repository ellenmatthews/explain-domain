// Command explain-domain runs passive public lookups against a domain and
// explains what each result means.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"time"

	"github.com/ellenmatthews/explain-domain/internal/check"
	"github.com/ellenmatthews/explain-domain/internal/lookup"
	"github.com/ellenmatthews/explain-domain/internal/providers"
	"github.com/ellenmatthews/explain-domain/internal/report"
	"github.com/ellenmatthews/explain-domain/internal/summary"
	"github.com/ellenmatthews/explain-domain/internal/target"
)

const usage = `Usage: explain-domain [flags] <domain>

Runs passive, public lookups (DNS, WHOIS, HTTP, traceroute) against a domain
and explains what each result means.

Examples:
  explain-domain example.com
  explain-domain example.com --explain
  explain-domain example.com --json
  explain-domain example.com --out results

Flags:
`

// version is set at build time by GoReleaser (-ldflags "-X main.version=…").
var version = "dev"

// buildVersion returns the release version: GoReleaser's, or the module
// version when installed with "go install …@v0.1.0".
func buildVersion() string {
	if version != "dev" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return version
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr, realChecks))
}

// realChecks builds the checks with real network lookups.
func realChecks() ([]check.Check, error) {
	resolver, err := lookup.SystemResolver()
	if err != nil {
		return nil, err
	}
	dns := lookup.NewDNSClient(resolver)
	whois := lookup.NewWHOISClient()
	p := providers.Default()
	return []check.Check{
		check.NewNS(dns, p),
		check.NewAddr(dns),
		check.NewCNAME(dns, p),
		check.NewDNSSEC(dns),
		check.NewReverse(dns),
		check.NewHTTP(lookup.NewHTTPClient(), p),
		check.NewIPWhois(dns, whois),
		check.NewDomainWhois(whois),
		check.NewTraceroute(lookup.NewExecCommander(), p),
	}, nil
}

// run is main without the process exit, so tests can call it. newChecks
// builds the checks to run; tests pass stubs so they never touch the network.
func run(ctx context.Context, args []string, stdout, stderr io.Writer, newChecks func() ([]check.Check, error)) int {
	fs := flag.NewFlagSet("explain-domain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, usage)
		fs.PrintDefaults()
	}
	timeout := fs.Duration("timeout", 15*time.Second, "time limit for each check")
	explainFlag := fs.Bool("explain", false, "explain what each check is and what its result means")
	jsonFlag := fs.Bool("json", false, "print machine-readable JSON instead of text")
	outDir := fs.String("out", "", "also save a markdown report in this `directory`")
	versionFlag := fs.Bool("version", false, "print the version and exit")

	// --version works on its own, without a domain.
	if err := fs.Parse(args); err == nil && *versionFlag {
		fmt.Fprintf(stdout, "explain-domain %s\n", buildVersion())
		return 0
	}
	input, err := parseArgs(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(stderr, "explain-domain: %v\n", err)
		return 2
	}
	if *versionFlag { // given after the domain
		fmt.Fprintf(stdout, "explain-domain %s\n", buildVersion())
		return 0
	}

	d, err := target.Normalise(input)
	if err != nil {
		fmt.Fprintf(stderr, "explain-domain: %v\n", err)
		return 2
	}

	checks, err := newChecks()
	if err != nil {
		fmt.Fprintf(stderr, "explain-domain: %v\n", err)
		return 1
	}
	results := check.RunAll(ctx, checks, d, *timeout)

	sum := summary.Build(d, results)
	now := time.Now()

	var werr error
	switch {
	case *jsonFlag:
		werr = report.JSON(stdout, d, results, sum, now)
	case *explainFlag:
		werr = report.Text(stdout, d, results, sum)
	default:
		werr = report.Compact(stdout, d, results, sum)
	}
	if werr != nil {
		fmt.Fprintf(stderr, "explain-domain: writing output: %v\n", werr)
		return 1
	}

	if *outDir != "" {
		path, err := saveMarkdown(*outDir, d, results, sum, now)
		if err != nil {
			fmt.Fprintf(stderr, "explain-domain: saving report: %v\n", err)
			return 1
		}
		fmt.Fprintf(stderr, "explain-domain: saved report to %s\n", path)
	}
	return 0
}

// saveMarkdown writes the markdown report to dir, named after the domain
// and time so repeated runs don't overwrite each other.
func saveMarkdown(dir string, d target.Domain, results []check.Result, sum []check.Finding, now time.Time) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	path := filepath.Join(dir, fmt.Sprintf("%s-%s.md", d, now.Format("20060102-150405")))
	f, err := os.Create(path)
	if err != nil {
		return "", err
	}
	if err := report.Markdown(f, d, results, sum, now); err != nil {
		f.Close()
		return "", err
	}
	return path, f.Close()
}

// parseArgs parses flags and the single domain argument.
// Flags may come before or after the domain ("explain-domain example.com --timeout 5s"), which the standard flag package doesn't allow on its own.
func parseArgs(fs *flag.FlagSet, args []string) (string, error) {
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return "", errors.New("no domain given")
	}
	input := fs.Arg(0)
	if err := fs.Parse(fs.Args()[1:]); err != nil {
		return "", err
	}
	if fs.NArg() > 0 {
		return "", fmt.Errorf("expected one domain, got extra arguments: %v", fs.Args())
	}
	return input, nil
}
