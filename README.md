<div align="center">
  <img src="https://raw.githubusercontent.com/reikageisme/falsealarm/main/assets/Falsealarm.png" alt="FalseAlarm logo" width="600">

  <h1>FalseAlarm</h1>
  <p><strong>Web reconnaissance and vulnerability detection for authorized pentests and bug bounty work.</strong></p>

  <p>
    <a href="https://pypi.org/project/falsealarm/"><img src="https://img.shields.io/badge/pypi-v1.8.0-2563eb?style=for-the-badge&logo=pypi&logoColor=white" alt="PyPI version"></a>
    <a href="https://pypi.org/project/falsealarm/"><img src="https://img.shields.io/pypi/dm/falsealarm?style=for-the-badge&color=8b5cf6&label=downloads" alt="PyPI downloads"></a>
    <a href="https://github.com/reikageisme/falsealarm/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/reikageisme/falsealarm/ci.yml?branch=main&style=for-the-badge&label=tests" alt="CI status"></a>
    <a href="#license"><img src="https://img.shields.io/badge/license-MIT-16a34a.svg?style=for-the-badge" alt="License"></a>
    <img src="https://img.shields.io/badge/python-3.10+-blue?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.10+">
  </p>

  <a href="#quickstart">Quickstart</a> •
  <a href="#installation">Installation</a> •
  <a href="#modules">Modules</a> •
  <a href="#usage">Usage</a> •
  <a href="#reports-and-ci">Reports &amp; CI</a> •
  <a href="#ai-triage">AI triage</a> •
  <a href="#configuration">Configuration</a> •
  <a href="https://github.com/reikageisme/falsealarm/blob/main/CHANGELOG.md">Changelog</a>
</div>

---

FalseAlarm runs recon as a pipeline: subdomains and ports feed live-host
probing, live hosts feed fingerprinting, content discovery, API discovery and
vulnerability checks. It runs community [nuclei](https://github.com/projectdiscovery/nuclei-templates)
templates, re-verifies its own injection findings before reporting them, and
filters catch-all pages so a site that answers `200` to everything does not fill
your report with noise.

> **Only scan systems you own or have written permission to test.**

<p align="center">
  <img src="https://raw.githubusercontent.com/reikageisme/falsealarm/main/assets/pipeline.svg" alt="Hosts are found, probed, mapped by the crawler and JavaScript analysis, then checked for vulnerabilities" width="900">
</p>

**Why use it**

- **Point it at a home page.** It crawls the site and reads the API out of the
  JavaScript or the OpenAPI document, then tests the inputs it found. You do not
  have to list URLs.
- **Findings you can trust.** Injection findings are repeated in an irregular
  order before they are reported, and 16 odd but safe sites in the test suite
  must stay free of findings.
- **Careful by default.** 30 requests per second, no log-out or delete links, no
  submitting unknown forms, and your session never leaves the target.
- **One command to a report** you can hand over: HTML, Markdown, SARIF or JSON.

## What's new in v1.8.0

- **Stays on your target.** Earlier versions could put test payloads into forms
  that post to another company's site, and could treat a look-alike domain as a
  subdomain. **Update before your next scan.**
- **Two new checks**: `lfi` (path traversal) and `cmdi` (OS command injection),
  both reported only on proof.
- **Tests the API, not only the pages.** `openapi` reads Swagger and OpenAPI
  documents. REST paths such as `/books/{id}` and JSON logins are tested
  automatically.
- **Finds more SQL injection.** Blind injection in quoted values, brackets and
  `LIKE` searches was missed before.
- **Fewer false alarms.** Sites with alternating servers, random content, rate
  limits or sporadic errors no longer look vulnerable.
- **Reports you can act on.** Each finding has a `curl` command to repeat it, how
  to fix it, and its CWE. `--ignore` leaves out findings you have accepted.

Everything else is in the [changelog](https://github.com/reikageisme/falsealarm/blob/main/CHANGELOG.md).

## Quickstart

```bash
pipx install falsealarm
falsealarm templates update      # once: download the nuclei templates
falsealarm scan -u https://target.example --depth deep -T auto --html report.html
```

<p align="center">
  <img src="https://raw.githubusercontent.com/reikageisme/falsealarm/main/assets/demo.svg" alt="Terminal summary: critical, medium and info findings, each with its location and evidence" width="900">
</p>
<p align="center"><em>The bundled test lab, scanned from its home page.</em></p>

`-T auto` runs the community templates that fit the target. Without `-T`, only a
few bundled ones run. Press Ctrl+C at any time: the report is still written.

## Installation

**pipx (recommended, also on Kali and Debian)**

```bash
pipx install falsealarm
pipx upgrade falsealarm          # later, to update
```

Optional extras:

| Extra | Adds |
|---|---|
| `falsealarm[oast]` | Out-of-band (interactsh) templates |
| `falsealarm[favicon]` | Shodan-compatible favicon hashes |
| `falsealarm[all]` | Both |

```bash
pipx install 'falsealarm[all]'
```

**From source**

```bash
git clone https://github.com/reikageisme/falsealarm.git && cd falsealarm
python3 -m venv .venv && source .venv/bin/activate
pip install -e '.[all]'
```

**Docker**

```bash
docker run -it --rm ghcr.io/reikageisme/falsealarm scan -u https://target.example -q
```

**Go engine (optional).** Directory fuzzing works out of the box in Python. For
the faster Go engine run this once; it compiles with Go if you have it, and
otherwise downloads a prebuilt binary:

```bash
falsealarm build-engine
```

## Modules

Pick modules with `-m name,name`, or a profile:

| Profile | Runs |
|---|---|
| `-q` | `httpprobe`, `ssl` |
| *(default)* | the above, `tech`, `vulnscan`, `cors`, `favicon` |
| `--depth deep` | the above, `crawl`, `js_analysis`, `openapi`, `sqli`, `nosqli`, `ssti`, `xss`, `lfi`, `cmdi`, `openredirect`, `dirfuzz`, `wayback`, `websocket`, `graphql` |
| `-A` | all modules, adding `dns`, `subdomain`, `portscan` |

| Module | What it does |
|---|---|
| `dns` | DNS records, SPF, DMARC, DKIM and zone-transfer check |
| `subdomain` | crt.sh lookup plus DNS brute force with wildcard filtering |
| `portscan` | TCP connect scan of common ports, or your own list (`--ports 80,8000-8100`) |
| `httpprobe` | Live HTTP services, titles, servers, redirects |
| `ssl` | TLS certificate and its expiry, HTTPS redirect, security headers, session cookie flags |
| `tech` | Frameworks, CMS, servers, WAF and CDN |
| `vulnscan` | Nuclei-compatible HTTP templates |
| `dirfuzz` | Paths and `FUZZ` parameters, with catch-all and rate-limit filtering |
| `crawl` | Pages, parameters and forms, from links, `robots.txt` and the sitemap (GET only) |
| `js_analysis` | API endpoints and hardcoded secrets in JavaScript, including lazy chunks |
| `openapi` | Endpoints listed in OpenAPI 3 and Swagger 2 documents |
| `wayback` | Archived URLs; those with parameters are tested |
| `cors` | Origin reflection, null origin and credentialed misconfigurations |
| `openredirect` | Redirect parameters such as `next`, including `//host` and `/\host` forms |
| `xss` | Reflected XSS in HTML, attributes, URLs and scripts |
| `graphql` | GraphQL endpoints and exposed introspection |
| `websocket` | WebSocket endpoints, and whether other sites may connect with your session |
| `favicon` | Favicon hashes for asset pivoting |
| `sqli` | SQL injection: error, boolean, time based, and login bypass |
| `nosqli` | NoSQL operator and `$where` injection, and login bypass |
| `ssti` | Template injection in Jinja2, Twig, Freemarker, ERB, Velocity and others |
| `lfi` | Path traversal, proven by the content of a system file |
| `cmdi` | OS command injection, proven by a calculation; blind checks with `--depth deep` |

## Usage

### Find the API behind a single-page app

A React or Vue login page has no HTML form, so there is nothing to crawl. Read
the API out of its bundle instead:

```bash
falsealarm scan -u https://app.example.com -m httpprobe,js_analysis
```

<p align="center">
  <img src="https://raw.githubusercontent.com/reikageisme/falsealarm/main/assets/api-discovery.svg" alt="API endpoints recovered from a JavaScript bundle with method, URL and fields, and the command to test the login API" width="900">
</p>

If the API has an OpenAPI or Swagger document, `openapi` finds it at the usual
places, or you can name it:

```bash
falsealarm scan -u https://app.example.com -m openapi,sqli,nosqli,lfi --openapi openapi.yaml
```

When an injection module runs too, GET endpoints with input (query parameters and
path values) and login calls are tested. Other POST, PUT and PATCH calls are only
listed, because sending them can change data. On a test system, `--test-writes`
includes them; DELETE is never sent. An API on another domain is listed with a
reminder to check your scope, and not tested.

### Test for injection

```bash
# Crawl a site and test every parameter found
falsealarm scan -u https://app.example.com -m crawl,openapi,sqli,nosqli,ssti,xss,lfi,cmdi

# One URL: its parameters and the forms on the page
falsealarm scan -u "https://app.example.com/item?id=1" -m sqli,nosqli,ssti,xss,lfi,cmdi

# JSON API: each field is tested, including login bypass
falsealarm scan -u https://app.example.com/api/auth/login -m sqli,nosqli \
  -d '{"email":"a@b.com","password":"x"}'

# Add time-based detection (slower)
falsealarm scan -u "https://app.example.com/search?q=x" -m sqli \
  --sqli-technique error,boolean,time --sqli-delay 8
```

The crawler reads up to 100 pages (`--crawl-pages`). It never follows links that
log out or delete, and it lists POST forms without submitting them, except login
forms, which are tried with invalid accounts and bypass payloads. Naming a URL
yourself tests every form on that page, but never a form that posts to another
site.

`-d` works with every injection module except `xss`. Stored and DOM-based XSS are not detected.
These modules detect; to demonstrate impact, continue with `sqlmap` or `tplmap`.

### Run nuclei templates

```bash
# templates for the detected technology, plus exposures and misconfigurations
falsealarm scan -u https://target.example -m vulnscan -T auto

# or choose them yourself
falsealarm scan -u https://target.example -m vulnscan \
  -T ~/.falsealarm/nuclei-templates/http --tags cve -s high,critical

# which templates can run, and why the rest are skipped
falsealarm templates validate ~/.falsealarm/nuclei-templates/http
```

`-T auto` is fast, but it can miss a CVE in software the site does not reveal. For
full coverage, pass the whole folder.

About 77% of the community HTTP templates run, 81% with `--oast`. Templates that
need `flow:`, a browser or another protocol are skipped and counted rather than
half-executed. `dos` and `fuzz` templates run only if you ask with `--tags`.

`--oast` enables blind SSRF, RCE and XXE templates. They report only when the
target really calls back. By default callbacks go to a **public** interactsh
server; use your own with `--oast-server` and `--oast-token`.

```bash
falsealarm scan -u https://target.example -m vulnscan --oast --tags ssrf \
  -T ~/.falsealarm/nuclei-templates/http
```

### Stay logged in, stay in scope

```bash
falsealarm scan -u https://app.example.com --depth deep \
  -H "Authorization: Bearer $TOKEN" -b "session=$SID" \
  --scope example.com --exclude-scope payments.example.com
```

`--scope` accepts hosts (including their subdomains), `*.wildcards`, CIDR ranges
and URL prefixes. It filters your targets, every host the scan discovers, and
redirects. `-H` and `-b` values are sent only to the target's own site and to the
hosts in `--scope`, never to services such as `crt.sh`.

With `--proxy`, all web requests go through the proxy. `portscan` and `dns` cannot
use one and connect directly, so leave them out if your address must stay hidden.

### Rate and load

The default is 30 requests per second. Behind a CDN, or on a small server, go
lower and let the scanner back off on `429` and `503`:

```bash
falsealarm scan -u https://target.example -r 10 --adaptive-rate
```

### Lists, pipes and monitoring

```bash
falsealarm scan -iL targets.txt -q
falsealarm scan -u 192.168.1.0/24 -m portscan,httpprobe

# NDJSON in a pipeline
echo example.com | falsealarm --pipe -m httpprobe | jq -r .url | falsealarm --pipe -m tech

# report what changed since the last scan of the same target
falsealarm scan -u example.com --diff \
  --notify-type discord --notify-webhook "$WEBHOOK_URL"

falsealarm list-scans
falsealarm scan --resume <scan-id>
```

Ctrl+C stops a scan and still writes the reports; press it twice to quit at once.
`--resume` repeats only the steps that had not finished. Saved scans, including
the headers and cookies you passed, stay in `~/.falsealarm/falsealarm.db`,
readable only by you.

More recipes are in the [usage guide](https://github.com/reikageisme/falsealarm/blob/main/docs/USAGE.md); `falsealarm scan --help`
lists every option.

## Reports and CI

| Option | Output |
|---|---|
| `--html report.html` | One self-contained file: findings with `curl` commands and fixes, assets, API endpoints |
| `--report report.md` | Markdown handoff with a manual testing queue |
| `-o out.json -f json` | Raw data; also `jsonl`, `csv`, `txt`, and `sarif` (findings only) |
| `--fail-on high` | Exit code `2` if a finding is at least this severe |

<p align="center">
  <img src="https://raw.githubusercontent.com/reikageisme/falsealarm/main/assets/report.png" alt="HTML report with severity cards and filterable findings" width="900">
</p>

```yaml
# GitHub Actions
- run: pipx install falsealarm && falsealarm templates update
- run: |
    falsealarm scan -u "$STAGING_URL" -m httpprobe,vulnscan \
      -T auto -o falsealarm.sarif -f sarif --fail-on high
```

Findings you have reviewed and accepted can be left out of every report. List
them in a file, one finding ID per line with an optional URL pattern, and pass
`--ignore accepted.txt`. The summary still says how many were left out.

```text
cookie-flags                                    # accepted everywhere
xss-html   https://staging.example.com/old/*    # being removed
```

A clean scan does not prove an application is secure. Authorization, business
logic and session handling still need a human tester.

## AI triage

`--ai-triage` sends the scan results to a language model and prints a prioritized
summary. Results can contain sensitive data about your target, so choose a
provider you may share it with, or a local model.

```bash
# any OpenAI-compatible endpoint: OpenAI, LiteLLM, vLLM, Ollama, ...
export FALSEALARM_LLM="openai/your-model"
export LLM_API_KEY="your-key"
export LLM_API_BASE="http://localhost:4000/v1"

falsealarm scan -u https://target.example --ai-triage
```

`OPENAI_API_KEY`, `OPENAI_BASE_URL` and `OPENAI_MODEL` work too. If none of these
is set, Gemini is used through `GEMINI_API_KEY` (and optionally `GEMINI_MODEL`).

To teach a coding agent how to use FalseAlarm, run
`falsealarm install-skill --target claude` (or `codex`, `project`).

## Configuration

`falsealarm config init` writes `~/.falsealarm/config.yaml`. Its `default` profile
applies to every scan; command-line options win over it.

```yaml
default:
  rate: 20
  templates: ["~/.falsealarm/nuclei-templates/http"]
  exclude_tags: ["intrusive"]
stealth:
  rate: 5
  adaptive_rate: true
```

```bash
falsealarm scan -u https://target.example -c ~/.falsealarm/config.yaml -p stealth
```

Scan history and templates live in `~/.falsealarm` as well. Move it with
`FALSEALARM_HOME`; `falsealarm config path` shows the locations in use.

## Python API

```python
import asyncio

from falsealarm import AsyncEngine, FalseAlarmLogger, ScanConfig, TechDetectModule


async def main():
    target = "https://target.example"
    config = ScanConfig(target=target, rate=10)
    async with AsyncEngine(config) as engine:
        module = TechDetectModule(engine=engine, db=None, config=config, logger=FalseAlarmLogger(silent=True))
        result = await module.run(target)
    print(result.data)


asyncio.run(main())
```

To try changes safely, run the vulnerable test lab from a source checkout with
`python -m tests.lab.app`
and scan `http://127.0.0.1:8000`.

A class that inherits `BaseModule` in `falsealarm/modules/` is discovered
automatically.

## Contributing

Bug reports, templates and modules are welcome. See
[CONTRIBUTING.md](https://github.com/reikageisme/falsealarm/blob/main/CONTRIBUTING.md) and the
[Code of Conduct](https://github.com/reikageisme/falsealarm/blob/main/CODE_OF_CONDUCT.md).

## License

Copyright (c) 2026 **ReiKage (`reikageisme`)** & FalseAlarm Security Engine Contributors.

This project is a combination of open-source components under the **MIT License** (see [LICENSE-MIT](https://github.com/reikageisme/falsealarm/blob/main/LICENSE-MIT)) and framework additions licensed under the **Research & Security Assessment License** (see [LICENSE](https://github.com/reikageisme/falsealarm/blob/main/LICENSE)).

## Legal

FalseAlarm is for authorized penetration testing, research and lawful bug bounty
programs. Scanning systems without explicit permission is illegal. The authors
accept no liability for misuse or damage.
