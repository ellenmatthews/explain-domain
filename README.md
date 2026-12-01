# explain-domain

A command-line tool that looks up a domain's public DNS, WHOIS and HTTP setup, and explains what each result means in plain English.

Work in progress!

## Why I built it

For my Network Security module, I did an independent learning "domain deep dive": I ran `dig`, `whois`, `curl` and `traceroute` by hand against a couple of domains and wrote up what each result told me about how the organisation had set things up. Comparing how different organisations build their public infrastructure turned out to be really interesting, so I wanted a tool that does the lookups and the explaining in one go, and that I could keep using to learn how websites are set up.

I already know Go from my year in industry, and I didn't want to spend ages on plumbing and getting terminal output to line up. So this was also a chance to try building something real with Claude Code: I focus on the networking and on steering the tool, and Claude writes most of the code.

## What it does

By default it prints a compact table of the results, one row per check, followed by a short summary of the overall setup. Add `--explain` and for each check it also prints:

- **What it is**: a short explanation of the record or lookup, plus the command you'd run to do it by hand
- **Result**: the raw values
- **Meaning**: an interpretation of this particular result, linked to security ideas like availability, integrity, confidentiality and reconnaissance (linking back to the main focus of my university module which inspired this project)

For example, part of the output for `example.com --explain`:

```
── Aliases (CNAME) ─────────────────────────────────────────
What it is
  A CNAME makes one name an alias for another, so lookups of it continue at
  the target name instead. Comparing the bare domain with www shows whether
  they're served the same way, or whether one goes through a CDN or other
  provider.

  Example usage:
    dig CNAME example.com +short
    dig CNAME www.example.com +short

Result
  example.com      no CNAME
  www.example.com  no CNAME

Meaning
  • Neither name is an alias, and both point at the same addresses, so
    they're set up the same way.
```

Meanings are written as observations, not verdicts. Passive lookups can show how something is set up, but they can't prove a weakness.

## Usage

Needs Go 1.25 or later.

```
go install github.com/ellenmatthews/explain-domain/cmd/explain-domain@latest
explain-domain example.com
```

You can pass a domain or a URL (`https://www.example.com/page` works too).

| Flag | |
|---|---|
| `--explain` | explain what each check is and what its result means |
| `--json` | print machine-readable JSON instead of text |
| `--out <dir>` | also save a full markdown report in that folder, e.g. `--out results` |
| `--timeout` | time limit for each check (default 15s) |

## Passive lookups only

It only makes normal, public requests: DNS queries, WHOIS lookups, HEAD requests to the website's home page, and a traceroute using your system's `traceroute` command. No port scanning, subdomain guessing or vulnerability probing.

WHOIS records often include people's names and phone numbers. The tool only reads the few fields it needs, and reports whether contact details are public or redacted without ever showing or storing them.

## How it's being built

Claude Code writes most of the code; my job is deciding what to build, keeping it in scope and checking it's right. In practice that means:

- **Planning first.** I had Claude read the repo and propose a plan before writing anything, and set the rules up front in [CLAUDE.md](CLAUDE.md): passive lookups only, no personal data in the repo, no network access in tests.
- **One check at a time.** Each step gets tested and reviewed by me before I commit it myself.
- **Checking against my own work.** I compare the tool's output with my manual lookups from the module. That caught a real mistake: `.ac.uk` domains need Jisc's WHOIS server, not Nominet's.
- **Saying no.** Extra features Claude suggests go on a "Later" list until the basics work.

