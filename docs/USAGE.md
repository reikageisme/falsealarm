# FalseAlarm — Usage & Workflow Guide

This guide shows how to fold FalseAlarm into a real reconnaissance workflow:
from a first low-intrusion baseline, through full authorized enumeration, to
continuous monitoring. For installation see the
[README](../README.md#installation).

> **Authorized use only.** Every command below assumes you have explicit,
> written permission to test the target. Layer-7 recon and fuzzing against
> infrastructure you do not own is illegal.

---

## The mental model

FalseAlarm runs recon as a **pipeline (DAG)**, not a pile of unrelated scans.
A discovery in one stage feeds the next:

```
subdomain ─► httpprobe ─► tech ─► [ js_analysis · cors · vulnscan · dirfuzz · … ]
   dns                 portscan ─► (web ports promoted back into httpprobe)
```

Run a single module in isolation with `-m`, the full chain with `-A`, and
control intrusiveness with `--depth` / `-q`.

```bash
falsealarm modules          # list every installed module
falsealarm scan --help      # all flags
```

---

## Workflow 1 — Fast baseline (least intrusive)

Start here. Live services and TLS/security-header posture, no heavy fuzzing.

```bash
falsealarm scan -u example.com -q --report quick-baseline.md
```

- `-q` quick mode (skips aggressive fuzzing)
- `--report` writes a readable Markdown summary

---

## Workflow 2 — Full authorized recon → pentest handoff

The repeatable attack-surface baseline you build *before* manual testing.

```bash
falsealarm scan -u example.com -A --adaptive-rate --diff \
  -o falsealarm.sarif -f sarif \
  --report pentest-handoff.md
```

- `-A` every module
- `--adaptive-rate` backs off automatically on 429/503/timeouts
- `-f sarif` output for GitHub Code Scanning / security CI
- `--report` a handoff that separates automated evidence from a prioritized
  **manual testing queue**

JavaScript analysis is same-origin by default to keep findings in scope. Add
`--include-third-party-js` only when the rules of engagement cover external
assets.

> A clean automated scan is **not** proof an app is secure — authentication,
> session, and business-logic testing still need a human and an intercepting
> proxy.

---

## Workflow 3 — Pipe chaining (compose with your toolkit)

With `--pipe`, FalseAlarm reads targets from stdin and streams NDJSON to
stdout (logs go to stderr), so it drops into any recon chain:

```bash
# Chain FalseAlarm stages
echo example.com | falsealarm --pipe -m httpprobe | jq -r .url \
  | falsealarm --pipe -m tech,vulnscan

# Feed it from other recon tools
subfinder -d example.com | falsealarm --pipe -m httpprobe -o live.jsonl -f jsonl
```

---

## Workflow 4 — Nuclei templates

```bash
falsealarm templates update                       # clone/update nuclei-templates
falsealarm scan -u https://target.example -m vulnscan -T auto   # templates that fit the target
falsealarm templates validate ~/.falsealarm/nuclei-templates/http

falsealarm scan -u https://example.com -m vulnscan \
  -T ~/.falsealarm/nuclei-templates/http \
  --tags exposure,cve --severity medium,high,critical --exclude-tags intrusive
```

| Flag | Meaning |
|------|---------|
| `-T, --templates` | Template files/directories, comma-separated. `bundled` = built-in set (default). |
| `--tags` / `--exclude-tags` | Include / exclude by tag. `dos,fuzz` are excluded by default. |
| `-s, --severity` | `info,low,medium,high,critical` |
| `--template-id` / `--exclude-id` | Pick or drop individual templates. |

The same keys (`templates`, `template_tags`, `exclude_tags`, `severity`,
`template_ids`, `exclude_template_ids`) work as lists in a YAML profile.

---

## Workflow 5 — Authenticated, scoped & SQLi scans

```bash
# Authenticated scan, kept strictly in scope
falsealarm scan -u https://app.example.com -A \
  -H "Authorization: Bearer $TOKEN" -b "session=$SID" \
  --scope app.example.com,*.example.com --exclude-scope logout.example.com

# SQL injection: query params, forms and login auth-bypass
falsealarm scan -u "https://app.example.com/item?id=1" -m sqli
falsealarm scan -u "https://app.example.com/login" -m sqli      # ' OR '1'='1
falsealarm scan -u "https://app.example.com/s?q=x" -m sqli --sqli-technique error,boolean,time
```

| Flag | Meaning |
|------|---------|
| `-H, --header` | Extra request header (repeatable) — authenticated scans. |
| `-b, --cookie` | Cookie header for authenticated scans. |
| `--scope` / `--exclude-scope` | Bound the scan (host/`*.wildcard`/CIDR/URL prefix). |
| `--parallel N` | Scan N targets at once. |
| `--sqli-technique` | `error,boolean,time` (default: error,boolean; +time on `--depth deep`). |
| `--sqli-delay` | Seconds for time-based probes. |
| `-X, --method` / `-d, --data` | Inject into an explicit request body (JSON or form), e.g. a JSON login API. |
| `--api` | Only what a web app's API needs; may be combined with `-m`. |
| `--user2` | Header of a second, ordinary account for the `access` checks (repeatable). |
| `--api-calls` | How many discovered API calls the injection modules test (default 50). |
| `--openapi` | OpenAPI/Swagger file or URL for the `openapi` module, instead of looking for one. |
| `--test-writes` | Also send discovered POST/PUT/PATCH forms and calls. Changes data: test systems only. |
| `--ports` | Ports for `portscan`: `80,443,8000-8100` or `all`. |
| `--ignore` | File of accepted findings: `finding-id [url-pattern]` per line. |
| `--oast` | Enable out-of-band (interactsh) testing for `vulnscan`. |
| `--oast-server` / `--oast-token` | Use a self-hosted interactsh server. |

```bash
# NoSQL injection (operator injection + login bypass) and SSTI
falsealarm scan -u "https://app.example.com/item?id=1" -m nosqli
falsealarm scan -u "https://app.example.com/page?name=x" -m ssti

# Who may call the API? (two accounts)
falsealarm scan -u https://app.example.com --api -b "session=$ALICE" --user2 "Cookie: session=$BOB"

# Path traversal and OS command injection
falsealarm scan -u "https://app.example.com/download?file=a.pdf" -m lfi,cmdi

# Every endpoint of a documented API
falsealarm scan -u https://app.example.com -m openapi,sqli,nosqli,lfi,cmdi --openapi openapi.yaml

# Out-of-band (interactsh) templates for blind SSRF/RCE/XXE
pip install 'falsealarm[oast]'
falsealarm scan -u https://app.example.com -m vulnscan \
  -T ~/.falsealarm/nuclei-templates/http --tags ssrf --oast
```

```bash
# JSON login API (SPA) — operator bypass + SQL tautology, re-verified
falsealarm scan -u "https://app.example.com/api/auth/login" -m sqli,nosqli \
  -d '{"email":"a@b.com","password":"x"}'
```

`sqli`, `nosqli`, `ssti`, `lfi` and `cmdi` are **detectors**: hand confirmed findings to
`sqlmap` / `tplmap`. `--oast` only reports when the target actually calls back.
User defaults live in `~/.falsealarm/config.yaml` (`falsealarm config init`).

### AI triage with a custom LLM

```bash
export FALSEALARM_LLM="openai/your-model"
export LLM_API_KEY="<key>"
export LLM_API_BASE="http://localhost:4000/v1"
falsealarm scan -u https://app.example.com -A --ai-triage
```

Any OpenAI-compatible endpoint works; it takes precedence over Gemini.

---

## Workflow 6 — Reports & CI gate

```bash
# Shareable single-file HTML report + raw JSON
falsealarm scan -u https://example.com --html report.html -o results.json -f json

# Fail the pipeline (exit code 2) on any high or critical finding
falsealarm scan -u "$STAGING_URL" -m httpprobe,vulnscan --fail-on high -f sarif -o falsealarm.sarif
```

| Flag | Meaning |
|------|---------|
| `--html FILE` | Self-contained HTML report (offline, escaped, filterable). |
| `--fail-on SEV` | Exit `2` if a finding ≥ `SEV` (`info`…`critical`) exists. |
| `--no-progress` | Disable the live dashboard (plain scrolling output). |
| `--no-banner` | Skip the ASCII banner. |

Terminal output is plain text automatically when stdout is not a TTY; set
`FORCE_COLOR=1` to keep colours, `NO_COLOR=1` to drop them.

---

## Workflow 7 — Continuous monitoring

FalseAlarm can alert only on **what changed** since the last scan — new
subdomains, new open ports, new findings. Pair `--diff` with `--notify-type`:

```bash
falsealarm scan -u example.com -A --diff \
  --notify-type discord --notify-webhook "$WEBHOOK_URL"
```

Slack and Telegram work too, and the settings can live in a config profile. Then schedule it with cron or a systemd timer:

```cron
# Every night at 02:00 — only pings you when the attack surface changes
0 2 * * *  falsealarm scan -u example.com -A --diff --notify-type discord --notify-webhook "$WEBHOOK_URL" >> ~/falsealarm.log 2>&1
```

This is the "set it and forget it" habit: the tool watches an asset and stays
quiet until something moves.

---

## Stealth & rate control

```bash
# Route through Tor / a SOCKS5 proxy, randomize headers, cap the rate
falsealarm scan -u example.com -A -r 15 -t 20 \
  --proxy socks5://127.0.0.1:9050 --random-agent
```

- `-r` requests/second (token-bucket, per-host aware)
- `-t` concurrency
- `--proxy` HTTP or SOCKS5 (the Go fuzzing engine honours the same proxy)
- `--random-agent` rotate User-Agent / headers

---

## Profiles

Save and reuse scan presets in YAML:

```bash
falsealarm scan -c profile.yaml -p stealth
```

---

## AI triage

Hook an LLM to parse results, cut noise, and highlight chained exploit paths.
Set `GEMINI_API_KEY` / `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` in `.env`, then:

```bash
falsealarm scan -u example.com -A --ai-triage
```

---

## Output formats

| Flag | Format | Use for |
|------|--------|---------|
| `-f json`  | JSON            | scripting / storage |
| `-f jsonl` | JSONL / NDJSON  | streaming, piping |
| `-f sarif` | SARIF           | GitHub Code Scanning, security CI |
| `--report` | Markdown        | human-readable pentest handoff |

```bash
falsealarm list-scans                 # history
falsealarm scan --resume <scan-id>    # continue an interrupted scan
```

---

See the [README](../README.md) for the full flag reference and the
[Python API](../README.md#python-api-integration) for embedding the async core
in your own tooling.
