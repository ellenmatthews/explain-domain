# CLAUDE.md

Guidance for Claude Code (and any other contributor) working in this repo.

## What this is

`explain-domain` is a Go CLI. Given a domain, it runs passive public lookups and,
for each check, prints:

- **What it is**: a short plain-English explanation of the record or check
- **Result**: the raw values
- **Meaning**: a rule-based interpretation of this specific result

It is a portfolio piece and a deliberate example of AI-assisted development, so
the process matters as much as the code: small reviewed commits, with the key
decisions summarised in the README's "How this was built" section.

## Hard rules

- **Passive, public lookups only.** DNS, WHOIS/RDAP, HTTP HEAD/GET of the site's
  front page, and system traceroute. No port scanning, subdomain brute-forcing,
  vulnerability probing or anything else beyond that.
- **Never commit real lookup results or personal data.** Real WHOIS output contains
  people's names, emails and phone numbers.
  - Saved results go in `results/` (gitignored).
  - Test fixtures must be made up. Use `example.com`/`example.net`/`example.org`,
    documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`,
    `2001:db8::/32`) and private-use ASNs (`64496`–`64511`).
  - README and doc examples use `example.com`.
  - WHOIS parsing extracts only the fields we need and records whether contacts are
    redacted. Never store or print contact names, emails, phones or addresses, and
    never put raw WHOIS text in `--json` or `--out` output.
- **Tests must not touch the network.** All lookups sit behind interfaces in
  `internal/lookup`, and tests use stubs.
- **Fail gracefully.** Every lookup has a timeout. Give clear messages when
  traceroute is missing or needs permissions. One failed check must never stop the
  others (the runner recovers panics).
- **Normalise input.** Strip scheme, path, port and trailing dot, lowercase it, and
  convert IDNs to punycode.
- **Interpretations are observations, not verdicts.** Passive lookups can't prove a
  weakness. Write "this address is publicly visible, which may let someone reach
  the server directly", not "this site is vulnerable". Where relevant, tie findings
  to availability/resilience, integrity, confidentiality or reconnaissance exposure.

## Layout

```
cmd/explain-domain/   main: flags, wiring, exit codes
internal/target/      input normalisation
internal/lookup/      interfaces + real network implementations (only package that touches the network)
internal/providers/   providers.json (go:embed) + hostname/header/ASN matcher
internal/check/       Check interface, Result types, runner, one file per check
internal/explain/     text.go: ALL "What it is" / "Meaning" prose lives here and nowhere else
internal/report/      text, JSON and markdown renderers, end-of-run summary
```

Core types (in `internal/check`):

```go
type Check interface {
    ID() string
    Run(ctx context.Context, d target.Domain) Result
}
```

`Result` carries `About` (what it is), `Values` (result), `Data` (typed, for JSON),
`Findings` (meaning, each tagged with a security concept) and a `Status` of
`ok | skipped | unavailable | error`. There is deliberately no pass/fail.

Checks don't share state. A check gets the lookup interfaces it needs through its
constructor and does its own queries (e.g. PTR resolves the A record itself).

## Technical decisions

- Go standard library first. The only dependency is `golang.org/x/net`
  (`dns/dnsmessage` for every DNS query including DS, `publicsuffix` for grouping
  nameservers by registrable domain, `idna` for normalisation).
- WHOIS is a native port-43 client with an explicit referral chain
  (`refer:`, `whois:`, `Registrar WHOIS Server:`, `ReferralServer:`, `ResourceLink:`),
  a depth limit and loop detection. A small override table covers TLDs where
  IANA gives no referral (`.ac.uk`/`.gov.uk` -> Jisc, other `.uk` -> Nominet).
  RIPE-style registries are queried with `-r` so contact objects are never
  returned. An RDAP fallback is on the Later list.
- Traceroute calls the system `traceroute` with a max-hop limit. The parser
  handles macOS and Linux output, and `* * *` means a hop didn't respond, not that
  the check failed.
- Provider detection lives in the data file `internal/providers/providers.json`,
  so new providers don't need code changes.

## Workflow

1. Build one check at a time.
2. After each step run:
   ```
   gofmt -l .
   go vet ./...
   go test ./...
   ```
3. Summarise what changed and suggest a short, clear commit message.
4. Feature work happens on its own branch (e.g. `compare-domains`), not on
   `main`. The owner merges it when it's done.
5. **Never run `git commit` or `git push`.** The owner reviews, stages and commits
   every change themselves. Keep each step small enough to be one commit.
6. Write idiomatic Go and table-driven tests. Match the surrounding code.

## Later (agreed, after the basic tool works)

- Traceroute both the bare domain and www
- Compare nameserver addresses with the website's (same subnet or not)
- TLS version, certificate issuer and expiry
- Cookie flags (Secure, HttpOnly, SameSite)
- Match reverse DNS names against providers.json (e.g. googleusercontent.com -> Google Cloud)
- RDAP fallback for domain WHOIS when port 43 gives nothing (e.g. registrars that have turned WHOIS off)
- Tag v0.1.0 as a GitHub release once --json/--out are done, with GoReleaser (GitHub Action) attaching macOS and Linux binaries
