# Changelog

All notable changes to FalseAlarm are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.1.0] - 2026-12-22

FalseAlarm now concentrates on one thing: the API behind a web app. There is no
version 2.0.

### Added
- **New JavaScript engine** (`core/js_program.py`). Files are parsed with
  tree-sitter and read together: names are resolved through scopes, imports,
  classes, webpack modules, React hooks, Vue stores and Angular services, and
  functions that pass their arguments on to a request are followed to every
  caller. On six published products it finds 1,256 of 1,812 server routes; the
  old one found 5. `tests/benchmark` repeats the measurement.
- **`access` module.** Asks every `GET` endpoint without login and as each account
  given, and reports private data without login, objects of another account
  (IDOR/BOLA) and admin endpoints open to an ordinary account.
- `--user2` for the second account, `--api` for an API-only scan, `--api-calls` to
  test more than 50 discovered calls.
- The API table shows who may call each endpoint.
- API base URLs known only at runtime are found by trying the usual places.
- Injection checks use ids and field values taken from the application.

### Fixed
- `js_analysis` crashed on strings that look like broken URLs, which are common in
  libraries, and then reported nothing. This affected four of the six products.
- It stopped after 60 files and cut files off at 2 MB. The limits are now 800 files
  and 12 MB each.
- It missed scripts imported as `"./chunk.js"` and those of Next.js.
- 42 of 46 "Generic API Key" findings in real products were words. These keys must
  now look generated, and are rated medium.

### Changed
- New dependencies: `tree-sitter` and `tree-sitter-javascript`. Wheels exist for
  Linux, macOS and Windows.
- Reading a very large app (20 MB of JavaScript) takes about 20 seconds and 1 GB of
  memory.

## [1.8.0] - 2026-12-22 (published as part of 2.1.0)

### Security
- **Payloads could reach other sites.** Forms whose action is on another site
  (newsletter, payment, search providers) were filled in and submitted. They are
  now skipped, and so are forms outside `--scope`.
- **`subdomain` accepted names of other owners.** For `example.com` it took
  `notexample.com` from certificates, and later modules scanned it.
- A `--scope` URL such as `https://example.com` also allowed
  `https://example.com.evil.net`. URL rules now end at the host or path segment.
- `websocket` and the TLS certificate check ignored `--proxy` and showed your
  real address. The first now uses the proxy; the second is skipped with a note.
  `portscan` and `dns` cannot use a proxy and now say so.
- Text chosen by a scanned site could send control sequences to the terminal,
  and a page title such as `[/x]` crashed the result output.

### Added
- **`lfi` module**: path traversal, proven by the content of a system file.
- **`cmdi` module**: OS command injection, proven by a calculation the shell did
  twice. Blind, time-based checks run with `--depth deep`.
- **`openapi` module**: finds OpenAPI 3 and Swagger 2 documents (JSON or YAML)
  and lists their endpoints. `--openapi` reads a given file or URL.
- Injection checks now cover REST path values, JSON bodies of discovered logins,
  and archived URLs with parameters.
- `--test-writes` also tests discovered POST, PUT and PATCH forms and calls. Off
  by default, because it changes data. DELETE is never sent.
- Every finding has a `curl` command that repeats it, advice and a CWE in the
  HTML, Markdown and SARIF reports. Session values are never written into it.
- `--ignore FILE` leaves accepted findings out of all reports.
- `--ports`, for example `--ports 80,443,8000-8100`.
- New findings: site without HTTPS, certificate about to expire, weak session
  cookie flags, public API documentation, WebSocket open to any site.
- `crawl` reads `robots.txt` and the sitemap; `cors` also tests API endpoints.

### Fixed
- `sqli` missed blind injection in most quoted values, brackets and `LIKE`.
- **False alarms** in `sqli` and `nosqli` on sites with alternating servers,
  random content, rate limits or sporadic errors. Suspicious differences are now
  repeated in an irregular order, and one-off database errors do not count.
- `websocket` never reported endpoints that require a login, and did not send
  your session or respect the rate limit.
- `ssl` recorded a missing HTTPS redirect but never reported it.
- A mixed port list such as `80,8000-8100` silently scanned the default ports.
- A redirect loop was requested three times over.

### Changed
- `-d` works with every injection module except `xss`, and warns if no selected
  module uses it.
- `portscan` also checks ports 3000, 5000, 5601, 8081, 9000, 9090, 9443 and 10443.
- The `websockets` package is no longer needed.

## [1.7.0] - 2026-12-22

### Security
- **Session headers and cookies (`-H`, `-b`) were sent to third parties** since
  1.3.0: `crt.sh` and `web.archive.org`, which `subdomain` and `wayback` query.
  They now go only to the target's own site and to hosts named in `--scope`.
  If you ran `-A`, `--depth deep`, `-m subdomain` or `-m wayback` with `-H` or
  `-b`, revoke those sessions and tokens.
- Requests no longer follow redirects out of `--scope`.

### Added
- **`crawl` module.** Follows the site's links (GET only) and hands every page
  with parameters, GET form and login page to the injection checks. Before,
  scanning a home page left them nothing to test. Links that change state
  (log out, delete, ...) are skipped and unknown POST forms are only listed.
  `--crawl-pages` sets the limit (default 100).
- **`xss` module.** Reflected XSS in HTML, attributes, URLs and scripts, reported
  only when the parsed page proves that the input changed its structure.
- GET endpoints with parameters found in JavaScript are tested automatically.
- `-T auto`: detect the target's technology and run the community templates that
  fit it, plus those tagged `exposure` and `misconfig`.
- `openredirect` recognises protocol-relative and backslash redirects.
- `tests/lab`: a small vulnerable site with safe twins, scanned end to end in CI.

### Fixed
- Ctrl+C threw away all results, and on Python 3.10 the program then hung. The
  scan now stops, prints and saves what it found; a second Ctrl+C quits.
- `--resume` ran every module against the start URL only. It now continues the
  pipeline where it stopped and writes the same reports as a normal scan.
- SARIF listed every page and service as a result. It now contains findings only.
- `favicon` hashed decoded text, so hashes of real icons never matched Shodan.
- `tech` no longer mistakes any cookie containing "session" for Flask or any page
  mentioning Jenkins for Jenkins, and sees every cookie a response sets.
- A module that fails midway keeps the findings it had already confirmed.
- The Go engine process is stopped together with the scan.

### Changed
- The scan database, which holds session cookies, is readable only by its owner.
- `crawl` and `xss` are part of `--depth deep` and `-A`.
- `openredirect` tests the parameters a URL already has, and the usual parameter
  names only on pages without any.
- With a session set, `dirfuzz` does not request log-out paths and uses the
  Python engine, because the Go engine cannot send the session.

## [1.6.0] - 2026-12-22

### Added
- **API discovery from JavaScript bundles.** `js_analysis` now reads the request
  calls (axios-style clients, `fetch`, XHR, `$.ajax`, WebSocket) in minified
  Vite, webpack and esbuild output and reports method, URL, query parameters
  and JSON body fields. It resolves `baseURL`, follows lazily loaded chunks, and
  flags APIs on another domain. The API itself is never called.
- The terminal summary, HTML and Markdown reports list these endpoints. For a
  login API on the target's site the terminal prints the ready-made
  `-m sqli,nosqli -d '{...}'` command.
- **Automatic releases.** A push to `main` with a version that is not on PyPI is
  tested and published to PyPI, GHCR and GitHub Releases, including the prebuilt
  Go engines that `falsealarm build-engine` downloads.

### Fixed
- **Large responses were cut off at random** (since 1.3.0). The engine kept only
  the bytes that had arrived at the first read, often 32-96 KB, so every module
  could miss content and page sizes changed between requests. Bodies are now
  read completely, up to `max_body`.
- JavaScript whose strings are all in backticks (current Vite) yielded no
  endpoints at all.
- FalseAlarm did not start on Python 3.10, which it claims to support.
- The Docker image is built with the Go version the engine requires.

## [1.5.2] - 2026-11-25

### Fixed
- **DNS module always reported "No DNS records".** The pipeline passes URLs
  (`https://example.com`), and the module queried that whole string as a DNS
  name. It now resolves the bare hostname, so records, SPF/DMARC and zone
  transfer checks actually run.
- **Every host was scanned twice (http:// and https://).** httpprobe recorded
  no redirect target (redirects aren't followed and `Location` was ignored), so
  an `http://` URL that merely redirects to `https://` was sent downstream as a
  separate target, doubling all downstream requests. httpprobe now records the
  `Location` header, and downstream targets drop an http:// URL that redirects
  to, or serves the same page as, its https:// twin, plus off-host redirects.
  Verified end to end: one dirfuzz run instead of two, same findings.
- **Wayback Machine lookups could hang for minutes.** The CDX query is now
  bounded (`wayback_limit`, default 5000) and limited to successful captures.
- The DNS module no longer prints a duplicate records table (the scan summary
  already renders it).

## [1.5.1] - 2026-11-21

### Fixed
- **dirfuzz no longer reports rate-limit / error pages as found directories.**
  Behind a CDN/WAF (e.g. Cloudflare) every path can return HTTP 429 (or 5xx);
  these were listed as hundreds of bogus "Found" paths. dirfuzz now reports
  only statuses that indicate a real resource (2xx, 3xx redirects, 401/403/405
  and a few others), counts 429s as rate-limited, and drops other noise. The Go
  engine applies the same filter.

## [1.5.0] - 2026-11-21

### Added
- **JSON / form request-body injection** (`-X/--method`, `-d/--data`). Point
  `sqli`, `nosqli` (and `ssti`) straight at an API that takes a body — e.g. a
  **JSON login API** a SPA uses — and each field is injected and re-verified:
  - **JSON login auth-bypass**: NoSQL operator objects
    (`{"email":{"$ne":null}}`, `$gt`/`$regex`/`$gte`) and SQL tautology strings
    (`' OR '1'='1`). A SQL hit is reported as `sqli`, a NoSQL hit as `nosqli`.
    Re-verified with a control payload, and never flagged when bogus
    credentials already look authenticated.
  - Per-field SQL error/boolean/time injection and NoSQL operator injection on
    JSON (nested paths) and urlencoded bodies.
- **AI triage via any OpenAI-compatible endpoint.** `--ai-triage` now reads
  `LLM_API_KEY`, `LLM_API_BASE` and `FALSEALARM_LLM` (`provider/model`, also
  `OPENAI_*` aliases) to use a local gateway / proxy / OpenAI, taking
  precedence over Gemini. No key is written to disk.

## [1.4.1] - 2026-11-20

### Fixed
- **Brotli responses no longer break every request.** On sites/CDNs that reply
  with `Content-Encoding: br`, aiohttp needs the Brotli package to decode the
  body; without it every request failed (`Can not decode content-encoding:
  brotli`) and modules found nothing. `brotli` is now a dependency, and the
  request fingerprint only advertises `Accept-Encoding` values it can actually
  decode (so even without Brotli installed, `br` is never requested).

## [1.4.0] - 2026-11-20

Injection detection and out-of-band testing.

### Added
- **`ssti` module** — server-side template injection detection. Injects
  arithmetic payloads in each major engine's syntax (Jinja2, Twig, Freemarker,
  Velocity, ERB, Mako, Razor, EL, Handlebars) and reports only when the server
  evaluates **two different products**, so a page that merely contains the
  number is never a false positive. Identifies the engine.
- **`nosqli` module** — NoSQL (MongoDB-style) injection: operator injection
  (`id[$ne]` vs `id[$eq]`), `$where` JS boolean, driver error signatures, and
  login auth-bypass via operator payloads. Each hit re-verified.
- **Out-of-band testing (interactsh/OAST)** for `vulnscan`: `--oast` registers
  with a public interactsh server (or `--oast-server`/`--oast-token` for a
  self-hosted one), substitutes `{{interactsh-url}}`, polls for DNS/HTTP
  callbacks and judges `interactsh_protocol`/`interactsh_request` matchers —
  making ~430 blind-SSRF/RCE/XXE templates runnable. Needs
  `pip install 'falsealarm[oast]'` (the `cryptography` package). OAST findings
  are only reported on a real callback.
- `ssti` and `nosqli` run on `--depth deep` and `insane`, and share the sqli
  parameter/form-discovery framework.

## [1.3.0] - 2026-11-20

SQL injection, authenticated and scoped scanning.

### Added
- **`sqli` module** — SQL injection detection across URL query parameters, GET
  and POST form fields, and **login auth-bypass** (`' OR '1'='1`). Four
  techniques: error-based (DBMS signatures), boolean-based blind
  (response-similarity), time-based blind (with a confirmation probe so a
  uniformly slow app is not a false positive), and auth-bypass. Every hit is
  re-verified. Flags `--sqli-technique`, `--sqli-delay`; runs in `--depth deep`
  and `insane`. It is a detector, not an exploitation/dump tool.
- **Authenticated scanning**: `-H/--header` (repeatable) and `-b/--cookie`
  apply to every request in every module.
- **Scope guard**: `--scope` / `--exclude-scope` (host, `*.wildcard`, CIDR, URL
  prefix) bound the scan and every auto-discovered downstream target.
- **User config**: `~/.falsealarm/config.yaml` with layered precedence
  (defaults → config → `-c` profile → CLI flags); `falsealarm config init` /
  `config path`. Scan history, config and templates live under
  `~/.falsealarm/` (override with `FALSEALARM_HOME` / `FALSEALARM_DB` /
  `FALSEALARM_CONFIG`), so `--diff`/`--resume`/`list-scans` work from any dir.
- **`--parallel N`**: scan N targets concurrently (buffered, non-interleaved
  output per target).
- Response bodies are capped (`max_body`, default 2 MB) so a huge or streamed
  response cannot exhaust memory.

### Fixed
- `echo host | falsealarm --pipe …` failed validation ("Target … must be
  specified") because stdin was read after the config was validated.

## [1.2.0] - 2026-11-20

Live terminal UI, shareable reports, CI gate.

### Added
- **Live terminal dashboard.** Current module and target, progress bar
  (templates done/total), live req/s, HTTP status mix and findings by
  severity. Disabled automatically without a TTY, or with `--no-progress`.
- **Findings stream** as one coloured, copy-friendly line each (nuclei style),
  and every scan ends with a **summary panel** plus a severity-sorted findings
  table. Raw dict dumps are replaced by curated per-module views that never
  truncate URLs.
- **`--html report.html`**: self-contained, offline HTML report with severity
  cards, filter chips and search. All target-controlled data is escaped and
  the page ships a strict Content-Security-Policy.
- **`--fail-on <severity>`**: CI gate, exits with code 2 on findings at or
  above the threshold.
- `--no-banner`, `--no-progress`.
- Unified findings model (`falsealarm.core.findings`) shared by the terminal
  summary, Markdown report, HTML report and the CI gate; also covers open
  redirects, GraphQL introspection and invalid TLS certificates.

### Changed
- Colours are only forced when `FORCE_COLOR` is set; redirected output and CI
  logs are plain text (`NO_COLOR` is honoured).

## [1.1.0] - 2026-11-20

Nuclei-compatible template engine.

### Added
- **Nuclei-compatible `vulnscan`.** The template engine now runs nuclei HTTP
  templates: `http:`/`requests:` blocks, `path` lists and `raw` requests,
  `payloads` with batteringram/pitchfork/clusterbomb attacks, `variables`,
  multi-step templates with named/internal extractors (`{{csrf}}`),
  `req-condition` with `body_1`/`status_code_2` history, `stop-at-first-match`,
  redirects, and `word`/`regex`/`status`/`size`/`binary`/`dsl` matchers
  (`part`, `condition`, `negative`, `case-insensitive`, `internal`).
  Extractors: `regex` (with `group`), `kval`, `json` (jq subset), `dsl`.
- **Sandboxed DSL evaluator** covering the nuclei helper functions used by the
  community templates (`contains*`, `regex`, `compare_versions`, `mmh3`,
  hashing/encoding, `rand_*`, …). Expressions are parsed with a strict AST
  whitelist: no attribute access, imports or builtins.
- **`falsealarm templates update`** (clone/update nuclei-templates) and
  **`falsealarm templates validate`** (runnable vs. skipped, with reasons).
- Scan flags `-T/--templates`, `--tags`, `--exclude-tags`, `-s/--severity`,
  `--template-id`, `--exclude-id`.
- Findings now carry `tags`, `description`, `reference`, `classification`
  (CVE/CWE/CVSS), `remediation`, `matcher_name` and the triggering `payload`.

### Changed
- Template loading runs in a worker thread so the event loop and dashboard stay
  responsive.
- Identical GET requests issued by different templates are sent once per
  target and shared (response cache), which removes most of the duplicate
  traffic when running thousands of templates.
- Template requests are sent byte-for-byte (`%2e`, `..` are no longer
  normalised away by yarl), so path-traversal templates work.

### Notes
- Templates needing `flow:`, `self-contained`, headless, DNS/TCP/SSL/code/
  javascript protocols or xpath are skipped and reported, never half-executed.
  With `--oast`, interactsh templates are runnable; overall ~81% of
  nuclei-templates run.

## [1.0.6] - 2026-09-19

### Added
- **Bundled FalseAlarm agent skill.** The wheel and source distribution now
  include scoped operating, troubleshooting, extension, and testing guidance
  for AI coding agents.
- **`falsealarm install-skill`.** Installs the bundled skill for Codex, Claude,
  a project-local `.agents/skills` directory, or a custom destination. Existing
  installations require an explicit `--force` update.

### Changed
- The repository skill now points to the packaged canonical copy, preventing
  the development and PyPI versions from drifting apart.

### Fixed
- **Global `--version`.** `falsealarm --version` now reports the package
  version instead of being rejected as an unknown root option.

## [1.0.5] - 2026-09-14

### Fixed
- **AI triage actually ships the model fix now.** The `gemini-3.1-pro-preview`
  default and `GEMINI_MODEL` override were intended for 1.0.4 but did not make
  it into that build, which still called the retired `gemini-1.5-pro` and
  returned a 404 under `--ai-triage`. This release contains the corrected
  provider.

## [1.0.4] - 2026-09-14

### Fixed
- **AI triage no longer points at a retired model.** The Gemini provider
  defaulted to `gemini-1.5-pro`, which the Gemini API no longer serves, so
  `--ai-triage` returned a 404 instead of an analysis. The default is now
  `gemini-3.1-pro-preview`.

### Added
- **`GEMINI_MODEL` environment variable.** Overrides the triage model without
  touching code (e.g. `GEMINI_MODEL=gemini-3.8-flash` for cheaper, faster
  triage).

## [1.0.3] - 2026-09-11

### Fixed
- **Deterministic catch-all detection via response-body signatures.** A catch-all
  page served at randomly varying sizes (an SPA behind a CDN) could still leak
  bogus 200 hits when the baseline probes happened to sample only one size.
  `dirfuzz` now matches hits against the catch-all's *structural* body signature
  (stable across sizes), so one probe recognises every variant; the statistical
  net also fires on any implausibly crowded same-size 200 cluster.

## [1.0.2] - 2026-09-11

### Fixed
- **Hardened catch-all detection against multi-size soft-404 pages.** SPAs that
  echo the requested path into their fallback page serve the "not found" page at
  several different sizes; `dirfuzz` now calibrates its baseline from multiple
  probes (so it learns *every* catch-all size and survives a single blocked
  probe) and the statistical safety net triggers sooner, so those pages no
  longer leak bogus directory hits.

## [1.0.1] - 2026-09-11

### Fixed
- **Eliminated soft-200 / catch-all false positives.** Targets that answer
  every path with HTTP 200 (SPAs, WAF/CDN edges) no longer produce a storm of
  bogus directory hits: `dirfuzz` now detects a catch-all statistically and
  drops indistinguishable 200s while keeping redirects, 403s, and rare-sized
  outliers — even when the up-front baseline probe is blocked.
- **Bundled vulnerability templates now AND their matchers.** `.env`,
  `.git/config`, AWS-keys and CVE-2021-41773 set `matchers-condition: and`, so a
  bare 200 response can no longer trigger a critical/high finding on a catch-all
  page.

## [1.0.0] - 2026-09-11

First stable release. FalseAlarm is a polyglot (Python + Go), fully
asynchronous web-reconnaissance framework with a modular auto-discovery
architecture, a nuclei-style YAML vulnerability engine, and optional LLM triage.

### Added
- **Async core engine** (`aiohttp` + `asyncio`) with connection pooling,
  token-bucket rate limiting (per-host + adaptive back-off), request
  fingerprint/User-Agent rotation, and HTTP/SOCKS5 proxy orchestration with
  up-front proxy-pool health checks.
- **Polyglot fuzzing** — a Go/`fasthttp` `dirfuzz` engine streaming NDJSON,
  with a graceful fallback to the Python fuzzer when the binary is absent.
- **13 recon modules**: `dns`, `subdomain`, `httpprobe`, `tech`, `dirfuzz`,
  `js_analysis`, `cors`, `portscan`, `websocket`, `vulnscan`, `favicon`,
  `graphql`, `openredirect` — each runnable in isolation or orchestrated as a
  DAG pipeline via `-A`.
- **YAML vulnerability templates** (regex / header / negative matchers +
  extractors) with a starter template set.
- **Pipe mode** (`--pipe`): reads targets from stdin, streams NDJSON to stdout,
  logs to stderr — composes with `subfinder`, `httpx`, `jq`, etc.
- **Scan monitoring**: `--diff` between runs + `--notify` (Discord / Slack /
  Telegram) to alert only on new assets, ports, or findings.
- **Output formats**: JSON, JSONL/NDJSON, SARIF (GitHub Code Scanning), and a
  Markdown pentester handoff report.
- **AI triage** (`--ai-triage`) via Gemini / OpenAI / Anthropic providers.
- **State tracking** in WAL-mode SQLite, with `--resume` for interrupted scans.
- Cross-platform prebuilt Go engine binaries and PyPI / Docker (GHCR) release
  automation; CI across Linux + Windows on Python 3.10 and 3.13.

### Fixed
- `--adaptive-rate` now actually reaches the rate limiter (the flag was
  previously dropped, so adaptive throttling never engaged).
- Port-scan results on non-default web ports (8000/8008/8080/8443/8888) are now
  promoted into the downstream pipeline instead of being silently dropped.
- CORS bypass origins are built from the hostname, producing well-formed
  suffix/prefix bypass payloads (`https://host.evil.com`, `https://evil-host`).
- Scan-diff keys port findings by `(target, port)`, so identical ports on
  different hosts no longer collide.
- The Go fuzzing engine honours the same `--proxy`, rate limit, and User-Agent
  as the Python core, closing an IP-leak when scanning through a proxy chain.

### Removed
- Dropped the unmaintained `pyjsparser` dependency (it broke `pip install` on
  modern setuptools and contributed nothing — regex handling covers JS scanning).

[1.0.6]: https://github.com/reikageisme/falsealarm/releases/tag/v1.0.6
[1.0.5]: https://github.com/reikageisme/falsealarm/releases/tag/v1.0.5
[1.0.4]: https://github.com/reikageisme/falsealarm/releases/tag/v1.0.4
[1.0.3]: https://github.com/reikageisme/falsealarm/releases/tag/v1.0.3
[1.0.2]: https://github.com/reikageisme/falsealarm/releases/tag/v1.0.2
[1.0.1]: https://github.com/reikageisme/falsealarm/releases/tag/v1.0.1
[1.0.0]: https://github.com/reikageisme/falsealarm/releases/tag/v1.0.0
