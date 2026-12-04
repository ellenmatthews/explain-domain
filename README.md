# explain-domain

A command-line tool that looks up a domain's public DNS, WHOIS and HTTP setup, and explains what each result means in plain English.

## Why I built it

For my Network Security module, I did an independent learning "domain deep dive": I ran `dig`, `whois`, `curl` and `traceroute` by hand against a couple of domains and wrote up what each result told me about how the organisation had set things up. Comparing how different organisations build their public infrastructure turned out to be really interesting, so I wanted a tool that does the lookups and the explaining in one go, and that I could keep using to learn how websites are set up.

I already know Go from my year in industry, and I didn't want to spend ages on plumbing and getting terminal output to line up. So this was also a chance to try building something real with Claude Code: I focus on the networking and on steering the tool, and Claude writes most of the code.

## What it checks

- **Nameservers**: who runs the domain's DNS, and whether it's spread across more than one organisation
- **Addresses**: the IPv4 and IPv6 addresses the domain points to
- **Aliases**: whether the bare domain and `www` are set up differently, e.g. one behind a CDN
- **DNSSEC**: whether the domain is signed (a DS record exists), so its DNS answers can be verified
- **Reverse DNS**: the name for each of the domain's IPv4 addresses, and whether it points back
- **Web server**: every hop of the HTTPS redirect chain, plus headers like `Server`, HSTS and CDN markers
- **Address owner**: who holds the IP address block, following WHOIS referrals from IANA to the right registry
- **Registration**: registrar, dates, transfer locks, and whether contact details are public
- **Route**: a traceroute, labelled with the networks it passes through

Then it ends with a short summary of the overall setup. Give it two or more domains and it lines them up side by side instead.

## What it looks like

By default you get a compact table and the summary. This one's made up, but it's the real format:

```
explain-domain: example.com

NAMESERVERS   ns1.example.com  example.com, self-hosted
              ns2.example.com  example.com, self-hosted
              ns1.example.net  example.net
ADDRESSES     IPv4  192.0.2.10
              IPv6  2001:db8::10
CNAME         example.com      no CNAME
              www.example.com  → www.example.com.cdn.cloudflare.net  (Cloudflare, CDN)
DNSSEC        not signed
REVERSE DNS   192.0.2.10  → web.example.com  (points back)
HTTP          https://example.com/      302 → https://www.example.com/  server: nginx  HSTS 365d
              https://www.example.com/  200  Cloudflare (CDN)  HSTS 182d
              https://www.example.com/  (same as above)
IP OWNER      192.0.2.0 - 192.0.2.255  Example Organisation  AS64500
              IANA → RIPE NCC
REGISTRATION  Example Registrar Ltd  created 2003-09-17  expires 2027-09-07
              contacts: redacted, transfer-locked
ROUTE         12 hops: private network → example-isp.net → example.net (reached)

SUMMARY
  • DNS is run by example.com and example.net (2 separate organisations),
    and isn't signed with DNSSEC. [availability]
  • example.com is served from Example Organisation's own network (192.0.2.0
    - 192.0.2.255).
  • www.example.com goes through Cloudflare's CDN. [availability]
  • example.com points straight at its server, while www.example.com goes
    through Cloudflare. The bare domain's address is publicly visible, which
    may let someone reach that server directly without passing through
    Cloudflare's caching and filtering. [reconnaissance]
  • Visitors end up at https://www.example.com/, which tells browsers to
    stick to HTTPS for 182 days (HSTS). [confidentiality]
  • The domain is registered through Example Registrar Ltd, due for renewal
    on 2027-09-07, locked against transfer and with contact details
    redacted.
  • Visible to anyone who looks: the Server header "nginx" and router names
    along the route. [reconnaissance]
```

Add `--explain` and for each check it also prints:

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

Needs Go 1.25 or later, and `traceroute` for the route check. It's built into macOS; on Debian or Ubuntu, `sudo apt install traceroute`. Without it, the other checks still run.

```
go install github.com/ellenmatthews/explain-domain/cmd/explain-domain@latest
explain-domain example.com
```

Or download a prebuilt binary for macOS or Linux from the [releases page](https://github.com/ellenmatthews/explain-domain/releases).

You can pass a domain or a URL (`https://www.example.com/page` works too).

| Flag | |
|---|---|
| `--explain` | explain what each check is and what its result means |
| `--json` | print machine-readable JSON instead of text |
| `--out <dir>` | also save a full markdown report in that folder, e.g. `--out results` |
| `--reports` | when comparing domains, also print each domain's report before the table |
| `--timeout` | time limit for each check (default 15s; traceroute gets longer) |

Results depend on where you run it from. Some networks give their own users a different view of their own domains (split-horizon DNS). On my university's network, for example, the university's website skips the CDN that everyone else goes through.

### Comparing domains

Pass more than one domain to compare them:

```
explain-domain example.com example.net
```

The checks run for each domain in turn, then you get a table of the key facts. Again, this one's made up:

```
COMPARISON

               example.com                                        example.net
DNS RUN BY     example.com, example.net                           Example DNS
DNSSEC         not signed                                         signed
IPV6           yes                                                not checked
HOSTED BY      Example Org (own network)                          not checked
WWW            Cloudflare CDN, bare domain bypasses it            alias for the bare domain
ENDS UP AT     https://www.example.com/                           https://example.net/
HSTS           182 days                                           none
REGISTRAR      Example Registrar Ltd                              not listed
RENEWAL DUE    2027-01-31                                         not listed
TRANSFER LOCK  locked                                             not locked
CONTACTS       redacted                                           not shown
ROUTE          9 hops: private network → AS64500 Example Transit  not checked
```

"Not checked" means that check didn't work for that domain, so it's not the same as "no". Add `--reports` to see each domain's full report before the table. `--json` and `--out` only work with one domain for now.

## Passive lookups only

It only makes normal, public requests: DNS queries, WHOIS lookups, HEAD requests to the website's home page and wherever it redirects to, and a traceroute using your system's `traceroute` command. No port scanning, subdomain guessing or vulnerability probing.

WHOIS records often include people's names and phone numbers. The tool only reads the few fields it needs, and reports whether contact details are public or redacted without ever showing or storing them. When it looks up who holds an IP address in Europe, Asia-Pacific or Africa, it doesn't even ask for them.

## How it works

```mermaid
flowchart TD
    input["example.com or a URL"] --> runner["Normalise it, then run every check at once,<br/>each with its own time limit"]

    runner --> dns["DNS checks<br/>nameservers, addresses, aliases,<br/>DNSSEC, reverse DNS<br/><br/>asks your DNS resolver"]
    runner --> whois["WHOIS checks<br/>address owner, registration<br/><br/>asks IANA, then<br/>the right registry"]
    runner --> web["Web server<br/><br/>HEAD requests to the site,<br/>following redirects"]
    runner --> route["Route<br/><br/>runs your system's<br/>traceroute"]

    dns & whois & web & route --> summary["Results, plus a summary<br/>combining what the checks found"]
    summary --> output["Compact table by default,<br/>or --explain, --json, --out"]
```

Each check runs on its own, so a slow or failing lookup never holds up the others. The checks compare hostnames and response headers against [`providers.json`](internal/providers/providers.json) to recognise CDNs, DNS providers and networks, and the summary then combines what several checks found, for example a bare domain that bypasses the CDN its `www` uses.

## How it was built

Claude Code wrote most of the code; my job was deciding what to build, keeping it in scope and checking it was right. In practice that meant:

- **Planning first.** I had Claude read the repo and propose a plan before writing anything, and set the rules up front in [CLAUDE.md](CLAUDE.md): passive lookups only, no personal data in the repo, no network access in tests.
- **One check at a time.** Each step was tested and reviewed by me before I committed it myself.
- **Testing ideas before committing to them.** Rather than take the first suggestion for WHOIS, I had Claude try the options side by side. That showed IANA doesn't list a WHOIS server for `.uk`, so the macOS `whois` command gets stuck at IANA for domains like `bbc.co.uk`. That's why the tool has its own small table of `.uk` servers.
- **Checking against my own work.** I compared the tool's output with my manual lookups from the module. That caught a real mistake: `.ac.uk` domains need Jisc's WHOIS server, not Nominet's.
- **Using it myself.** Running it on campus showed York's network giving a different view of its own domain, and the long output led me to open [issue #1](https://github.com/ellenmatthews/explain-domain/issues/1), which became the compact default and `--explain`.
- **Saying no.** Extra features Claude suggested went on a "Later" list in CLAUDE.md until the basics worked.

## Development

```
go test ./...
```

The tests don't make any real lookups. Every lookup goes through an interface, and the tests use stubs with made-up data.

## Licence

MIT, see [LICENSE](LICENSE).
