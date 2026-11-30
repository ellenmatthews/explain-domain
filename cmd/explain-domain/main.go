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
	"time"

	"github.com/ellenmatthews/explain-domain/internal/check"
	"github.com/ellenmatthews/explain-domain/internal/report"
	"github.com/ellenmatthews/explain-domain/internal/target"
)

const usage = `Usage: explain-domain [flags] <domain>

Runs passive, public lookups (DNS, WHOIS, HTTP, traceroute) against a domain
and explains what each result means.

Example:
  explain-domain example.com

Flags:
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("explain-domain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, usage)
		fs.PrintDefaults()
	}
	timeout := fs.Duration("timeout", 15*time.Second, "time limit for each check")

	input, err := parseArgs(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(stderr, "explain-domain: %v\n", err)
		return 2
	}

	d, err := target.Normalise(input)
	if err != nil {
		fmt.Fprintf(stderr, "explain-domain: %v\n", err)
		return 2
	}

	var checks []check.Check // added one at a time as each check is built
	results := check.RunAll(ctx, checks, d, *timeout)

	if err := report.Text(stdout, d, results); err != nil {
		fmt.Fprintf(stderr, "explain-domain: writing output: %v\n", err)
		return 1
	}
	return 0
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
