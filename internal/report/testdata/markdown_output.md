# explain-domain: example.com

_Generated 2026-12-01 14:03 UTC. Passive, public lookups only._

## Summary

- DNS is run by example.net, and is signed with DNSSEC. _(availability)_
- Not checked: Route (traceroute) (unavailable).

## DNSSEC (DS)

DNSSEC adds digital signatures to DNS records.

```
dig DS example.com +short
```

**Result**

```
DS  key 12345, ECDSA P-256, SHA-256 digest
```

**Meaning**

- A DS record for example.com is published in the com zone. _(authenticity)_

## Web server (HTTP)

**Result**

```
https://example.com/  HTTP/2.0 301 Moved Permanently → https://www.example.com/
  server              example-server
```

## Aliases (CNAME)

**Result:** nothing found

## Route (traceroute)

**Result:** unavailable (traceroute isn't installed)
