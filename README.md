# cspwarden

[![CI](https://github.com/sriharifortitude/cspwarden/actions/workflows/ci.yml/badge.svg)](https://github.com/sriharifortitude/cspwarden/actions/workflows/ci.yml)

Analyse `Content-Security-Policy` headers the way browsers read them. It reports
what a policy fails to do, and the mistakes that make a browser silently drop a
restriction its author thought was in force. C# on .NET 10, no dependencies, MIT.

## Why

CSP is a security control whose text and behaviour diverge:

- `script-src 'unsafe-inline' 'nonce-abc'` looks like it allows inline script. It
  does not: browsers ignore `'unsafe-inline'` when the same list has a nonce, a
  hash or `'strict-dynamic'`.
- `default-src 'self' 'unsafe-inline'` looks like it only affects the default. With no
  `script-src`, that is the script policy too.
- `script-src self` is a host named "self". `'self'` needs its quotes.
- `script-src 'self' object-src 'none'` is missing a semicolon, so `object-src` is
  a source, and no `object-src` is set at all.
- `frame-ancestors` in a `<meta>` tag is ignored, and `base-uri` and
  `frame-ancestors` have no fallback to `default-src`.

A text search for `unsafe-inline` is wrong in both directions: it reports the safe
modern policy and misses the broken one. cspwarden applies the CSP Level 3
fallback lists and the rules for what neutralises what
([ADR 1](docs/adr/0001-judge-what-the-browser-enforces.md)).

## What it finds

Two fixtures: a response-header dump (a policy and a report-only one) and an HTML
page with a `<meta>` policy.

<!-- demo:start -->
```
testdata/headers.txt:4
  HIGH    CSP002  script-src allows 'unsafe-inline' with no nonce, hash or 'strict-dynamic' to switch it off
  HIGH    CSP005  script-src allows https://cdn.jsdelivr.net, which serves any published package
  MEDIUM  CSP006  no object-src, so default-src applies and it is not 'none'
  LOW     CSP007  base-uri is not set (it has no fallback to default-src)
  MEDIUM  CSP009  script-src lists self without quotes, which is a host named "self", not 'self'

testdata/headers.txt:5 (report-only)
  MEDIUM  CSP006  neither object-src nor default-src is set, so plugin content is unrestricted
  MEDIUM  CSP007  base-uri is not set, so an injected <base> can redirect nonced scripts with relative URLs
  LOW     CSP008  frame-ancestors is not set (it has no fallback to default-src)
  HIGH    CSP010  script-src contains object-src: a missing ';' makes it a source, so object-src is never set
  MEDIUM  CSP011  nonce "r4nd0m" carries at most 36 bits; at least 128 (22 base64 characters) are needed
  LOW     CSP012  this policy is Report-Only: it reports violations and blocks nothing
  LOW     CSP014  script-src lists 'none' with other sources, so 'none' is ignored

testdata/page.html:5 <meta>
  MEDIUM  CSP003  script-src allows 'unsafe-eval'
  MEDIUM  CSP006  neither object-src nor default-src is set, so plugin content is unrestricted
  LOW     CSP007  base-uri is not set (it has no fallback to default-src)
  MEDIUM  CSP010  "script_src" is not a directive browsers know, so it is ignored
  MEDIUM  CSP010  frame-ancestors is ignored in a <meta> policy; send it as a header
  MEDIUM  CSP013  script-src allows http://legacy.example.com over plain HTTP

18 finding(s): 3 high, 10 medium, 5 low, in 3 policies
```
<!-- demo:end -->

| Rule | Severity | What |
| --- | --- | --- |
| CSP000 | high | no Content-Security-Policy at all |
| CSP001 | high | nothing restricts scripts (no `script-src`, no `default-src`) |
| CSP002 | high | `'unsafe-inline'` with no nonce, hash or `'strict-dynamic'` to switch it off |
| CSP003 | medium | `'unsafe-eval'` |
| CSP004 | high | `*`, `https:`, `data:` ... in the script list (ignored under `'strict-dynamic'`) |
| CSP005 | high | an open CDN (cdnjs, jsDelivr, unpkg, ajax.googleapis.com) in the script list |
| CSP006 | medium | `object-src` not `'none'` |
| CSP007 | low, medium | `base-uri` not set (medium with a nonce policy: `<base>` can redirect nonced scripts) |
| CSP008 | low | `frame-ancestors` not set |
| CSP009 | medium | a keyword written without quotes |
| CSP010 | low to high | ignored: unknown directive, repeat, missing semicolon, `<meta>`-incompatible directive |
| CSP011 | medium | nonce shorter than 128 bits |
| CSP012 | low | policy is Report-Only |
| CSP013 | medium | sources allowed over plain `http` |
| CSP014 | low | `'none'` listed with other sources |

`cspwarden rules` prints each with why it matters and how to fix it.

## Usage

```bash
dotnet tool install --global --add-source ./nupkg CspWarden   # after: dotnet pack src/CspWarden -o nupkg
# or run from source:
dotnet run --project src/CspWarden -- check "default-src 'self'; script-src 'unsafe-inline'"

cspwarden check "script-src 'nonce-AAAAAAAAAAAAAAAAAAAAAA' 'strict-dynamic'; object-src 'none'; base-uri 'none'"
cspwarden check --headers response-headers.txt          # curl -sI output
cspwarden check --html index.html                       # <meta http-equiv="Content-Security-Policy">
cspwarden check --url https://example.com/              # headers and <meta> of one page
cspwarden check --format json --fail-on medium --url https://example.com/
```

A header value may hold several comma-separated policies, and a response may carry
a header and a `<meta>`; each is analysed separately and reported with its origin
(`headers.txt:4`, `page.html:5 <meta>`, the URL).

Exit codes: 0 nothing at or above `--fail-on` (default `high`), 1 at least one
finding is, 2 a usage error or an input that could not be read. A page with **no**
policy is a finding (CSP000), and an unreadable input exits 2 even when everything
else is clean: a security check must never look clean because it saw nothing
([ADR 2](docs/adr/0002-each-policy-alone-and-no-policy-is-a-finding.md)).

## Run on real sites

I pointed it at the homepages of 22 well-known sites (one `GET` each) on
2026-10-05. 21 answered and one failed its TLS handshake from this machine, which
it reported as an input error. Of the 21, **17 sent a policy and 4 sent none to this request** (a site can answer a script differently from a browser). The
17 sent 20 policies, 2 of them report-only.

Sites with at least one finding of each kind: 11 `'unsafe-eval'` (CSP003), 8 with
no `frame-ancestors` (CSP008), 7 with `'unsafe-inline'` and nothing to disable it
(CSP002), 6 with no `object-src 'none'` (CSP006), 6 with no `base-uri` (CSP007), 6
allowing plain `http:` sources (CSP013), 5 with a broad script source (CSP004), 2
with an open CDN (CSP005), and 1 whose nonce is 8 characters, about 48 bits
(CSP011).

I am not naming sites. A finding is evidence that a policy reads a certain way, not
that the site is exploitable: policies are layered, and a site may be protected by
another mechanism. What this does show is that the rules fire on real,
sophisticated policies at plausible rates, and that most of them are not clean.

Running it found a false positive in my first version, now fixed with a test: it
reported `'none'` beside `'report-sample'` as "none is ignored", but
`'report-sample'` allows nothing, so `script-src-attr 'none' 'report-sample'` is a
valid, effective policy that a major site sends.

## Tested

```bash
dotnet test -c Release   # 127 tests; the build treats warnings as errors
```

The parser has tests for token classification (including the quoted/unquoted
distinction), every fallback list, repeats and unknown names. Each rule has cases
that must fire and cases that must not, including what nonces, hashes and
`'strict-dynamic'` neutralise. URL fetching is tested through a fake HTTP handler, so
the suite needs no network. Sixteen of the tests were run against deliberately broken
copies of the code to check they fail: first-wins duplicates, unquoted keywords, the
`worker-src` fallback, nonce and `'strict-dynamic'` disabling `'unsafe-inline'`, `data:`
as a broad scheme, `object-src`, `frame-ancestors` in `<meta>`, the 128-bit nonce
limit, the `<meta>`-incompatible directives, `http:` reported once, `'report-sample'` beside
`'none'`, the file size cap, report-only headers, a missing policy as a finding, and the
`--fail-on` threshold. All sixteen were caught.

**Not tested:** against a real browser. I have not loaded pages under these policies
to confirm what is blocked; the rules follow the CSP Level 3 specification and
published research on policy bypasses (for example "CSP Is Dead, Long Live CSP!",
CCS 2016, on allowlist-based policies), not my own browser experiments. I have not
compared the output with Google's CSP Evaluator.

## Not covered

- Several policies on one response are judged one by one. A gap in one may be
  closed by another, so the tool can over-report on layered deployments.
- It reads headers and `<meta>`; it does not see a policy set by a service worker, a
  reverse proxy that rewrites it after the response, or on other pages.
- It cannot see whether a long nonce is regenerated for every response, or whether a
  hash still matches the script (CSP011 checks length only).
- Host allowlist bypasses are checked for four open CDNs; a JSONP endpoint or
  Angular gadget on a host you listed is not found.
- Trusted Types (`require-trusted-types-for`) and `sandbox` flags are parsed, not
  analysed.
- `--url` reads one page, follows up to five redirects, and uses a 15-second timeout.

See [`docs/adr/`](docs/adr/) for the decisions behind it.

## Licence

MIT.
