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
	"slices"
	"time"

	"github.com/ellenmatthews/explain-domain/internal/check"
	"github.com/ellenmatthews/explain-domain/internal/lookup"
	"github.com/ellenmatthews/explain-domain/internal/providers"
	"github.com/ellenmatthews/explain-domain/internal/report"
	"github.com/ellenmatthews/explain-domain/internal/summary"
	"github.com/ellenmatthews/explain-domain/internal/target"
)

const usage = `Usage: explain-domain [flags] <domain> [<domain>...]

Runs passive, public lookups (DNS, WHOIS, HTTP, traceroute) against a domain
and explains what each result means.

Give two or more domains to compare them: the checks run for each domain in
turn, then a table lines up the key facts side by side. Add --reports to
print each domain's report before the table. --json and --out work with one
domain only for now.

Examples:
  explain-domain example.com
  explain-domain example.com --explain
  explain-domain example.com --json
  explain-domain example.com --out results
  explain-domain example.com example.net
  explain-domain example.com example.net --reports --explain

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
	reportsFlag := fs.Bool("reports", false, "when comparing, also print each domain's report before the table")
	versionFlag := fs.Bool("version", false, "print the version and exit")

	// --version works on its own, without a domain.
	if err := fs.Parse(args); err == nil && *versionFlag {
		fmt.Fprintf(stdout, "explain-domain %s\n", buildVersion())
		return 0
	}
	inputs, err := parseArgs(fs, args)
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

	var domains []target.Domain
	for _, in := range inputs {
		d, err := target.Normalise(in)
		if err != nil {
			fmt.Fprintf(stderr, "explain-domain: %v\n", err)
			return 2
		}
		if !slices.Contains(domains, d) {
			domains = append(domains, d)
		}
	}
	if len(domains) > 1 && (*jsonFlag || *outDir != "") {
		fmt.Fprintln(stderr, "explain-domain: --json and --out aren't supported when comparing domains yet")
		return 2
	}

	checks, err := newChecks()
	if err != nil {
		fmt.Fprintf(stderr, "explain-domain: %v\n", err)
		return 1
	}
	if len(domains) > 1 {
		return compare(ctx, domains, checks, *timeout, *reportsFlag, *explainFlag, stdout, stderr)
	}

	d := domains[0]
	results := check.RunAll(ctx, checks, d, *timeout)

	sum := summary.Build(d, results)
	now := time.Now()

	var werr error
	if *jsonFlag {
		werr = report.JSON(stdout, d, results, sum, now)
	} else {
		werr = writeReport(stdout, d, results, sum, *explainFlag)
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

// writeReport writes one domain's terminal report: the full version with
// --explain, otherwise the compact one.
func writeReport(w io.Writer, d target.Domain, results []check.Result, sum []check.Finding, explain bool) error {
	if explain {
		return report.Text(w, d, results, sum)
	}
	return report.Compact(w, d, results, sum)
}

// compare runs the checks for each domain in turn and prints the comparison
// table. With reports, each domain's report is printed as soon as its checks
// finish, then the table comes last.
func compare(ctx context.Context, domains []target.Domain, checks []check.Check, timeout time.Duration, reports, explain bool, stdout, stderr io.Writer) int {
	facts := make([]summary.Facts, 0, len(domains))
	for _, d := range domains {
		results := check.RunAll(ctx, checks, d, timeout)
		f := summary.Gather(d, results)
		facts = append(facts, f)
		if reports {
			err := writeReport(stdout, d, results, summary.Sentences(f), explain)
			if err == nil {
				_, err = fmt.Fprintln(stdout)
			}
			if err != nil {
				fmt.Fprintf(stderr, "explain-domain: writing output: %v\n", err)
				return 1
			}
		}
	}
	if err := report.Compare(stdout, facts); err != nil {
		fmt.Fprintf(stderr, "explain-domain: writing output: %v\n", err)
		return 1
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

// parseArgs parses flags and one or more domain arguments.
// Flags may come before, between or after the domains ("explain-domain example.com --timeout 5s"), which the standard flag package doesn't allow on its own.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	var inputs []string
	for fs.NArg() > 0 {
		inputs = append(inputs, fs.Arg(0))
		if err := fs.Parse(fs.Args()[1:]); err != nil {
			return nil, err
		}
	}
	if len(inputs) == 0 {
		fs.Usage()
		return nil, errors.New("no domain given")
	}
	return inputs, nil
}
