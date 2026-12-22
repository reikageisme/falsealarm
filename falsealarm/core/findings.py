"""
Unified findings model.

Every module reports in its own shape (``vulnscan`` items, CORS records,
missing headers, leaked JS secrets …). This module normalises them into one
``Finding`` list so the terminal summary, the Markdown/HTML reports and the
``--fail-on`` CI gate all agree on what was found and how severe it is.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from falsealarm.core.advice import advice_for
from falsealarm.core.injection.requests import curl
from falsealarm.core.utils import canonical_url

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info", "unknown")
SEVERITY_RANK = {sev: i for i, sev in enumerate(SEVERITY_ORDER)}


def normalise_severity(value: Any) -> str:
    sev = str(value or "unknown").strip().lower()
    return sev if sev in SEVERITY_RANK else "unknown"


def severity_at_least(severity: str, threshold: str) -> bool:
    """True when *severity* is as bad as or worse than *threshold*."""
    return SEVERITY_RANK[normalise_severity(severity)] <= SEVERITY_RANK[normalise_severity(threshold)]


@dataclass(frozen=True)
class Finding:
    severity: str
    title: str
    location: str
    module: str
    finding_id: str = ""
    evidence: tuple[str, ...] = field(default_factory=tuple)
    detail: str = ""
    curl: str = ""  # a command that reproduces it
    remediation: str = ""  # from the template; otherwise see advice.py

    @property
    def cwe(self) -> str:
        return advice_for(self.finding_id, self.module)[0]

    @property
    def fix(self) -> str:
        return self.remediation or advice_for(self.finding_id, self.module)[1]

    @property
    def rank(self) -> int:
        return SEVERITY_RANK.get(self.severity, len(SEVERITY_ORDER))

    def key(self) -> tuple:
        return (self.severity, self.finding_id or self.title, self.location)

    def to_dict(self) -> dict[str, Any]:
        return {
            "severity": self.severity,
            "title": self.title,
            "location": self.location,
            "module": self.module,
            "id": self.finding_id,
            "evidence": list(self.evidence),
            "detail": self.detail,
            "curl": self.curl,
            "cwe": self.cwe,
            "fix": self.fix,
        }


def _items(results: dict[str, Any], module: str) -> list[dict[str, Any]]:
    value = results.get(module, {})
    if isinstance(value, dict) and isinstance(value.get("data"), list):
        return [item for item in value["data"] if isinstance(item, dict)]
    return []


def _loc(value: Any) -> str:
    text = str(value or "")
    return canonical_url(text) if "://" in text else text


def finding_from_vuln(item: dict[str, Any]) -> Finding:
    evidence = tuple(str(v) for v in (item.get("extracted") or [])[:5])
    detail = str(item.get("matcher_name") or "")
    classification = item.get("classification") or {}
    if isinstance(classification, dict) and classification.get("cve-id"):
        cve = classification["cve-id"]
        cve = ", ".join(cve) if isinstance(cve, list) else str(cve)
        detail = f"{detail} {cve}".strip() if cve.lower() not in str(item.get("vuln_id", "")).lower() else detail
    return Finding(
        severity=normalise_severity(item.get("severity")),
        title=str(item.get("name") or item.get("vuln_id") or "Template match"),
        location=_loc(item.get("url")),
        module="vulnscan",
        finding_id=str(item.get("vuln_id") or ""),
        evidence=evidence,
        detail=detail,
        curl=str(item.get("curl") or ""),
        remediation=str(item.get("remediation") or ""),
    )


_INJECTION_LABELS = {
    "sqli": ("SQL injection", "SQL injection auth-bypass"),
    "nosqli": ("NoSQL injection", "NoSQL injection auth-bypass"),
    "ssti": ("Server-side template injection", "Server-side template injection"),
    "xss": ("Reflected XSS", "Reflected XSS"),
    "lfi": ("Path traversal", "Path traversal"),
    "cmdi": ("OS command injection", "OS command injection"),
}


def finding_from_injection(item: dict[str, Any]) -> Finding:
    """Build a Finding from a sqli / nosqli / ssti result dict."""
    module = str(item.get("type") or "sqli")
    noun, auth_noun = _INJECTION_LABELS.get(module, ("Injection", "Injection auth-bypass"))
    technique = str(item.get("technique") or item.get("engine") or module)
    param = str(item.get("parameter") or "?")
    where = str(item.get("where") or "query")
    loc = _loc(item.get("url"))
    if item.get("method"):
        loc = f"{item['method']} {loc}"
    if technique == "auth-bypass":
        title = f"{auth_noun} ({param})"
    elif module == "lfi":
        title = f"{noun} ({where}: {param})"
    elif module == "ssti":
        engine = str(item.get("engine") or "unknown")
        title = f"{noun} — {engine} ({where}: {param})"
    else:
        title = f"{noun} — {technique} ({where}: {param})"
    dbms = str(item.get("dbms") or item.get("engine") or "")
    evidence = tuple(e for e in (item.get("evidence"), f"payload: {item.get('payload')}") if e)
    return Finding(
        "medium" if module == "xss" else "critical", title, loc, module, f"{module}-{technique}",
        evidence=evidence, detail=dbms if dbms not in ("", "unknown") else "", curl=str(item.get("curl") or ""),
    )


# Findings the user has reviewed and accepted: (finding id pattern, URL pattern).
_IGNORED: list[tuple[str, str]] = []


def load_ignored(path: str | None) -> int:
    """Read an ``--ignore`` file; returns how many rules it holds."""
    _IGNORED.clear()
    if path:
        for line in Path(path).expanduser().read_text(encoding="utf-8").splitlines():
            parts = line.split(" #")[0].split()
            if parts and not parts[0].startswith("#"):
                _IGNORED.append((parts[0], parts[1] if len(parts) > 1 else "*"))
    return len(_IGNORED)


def is_ignored(finding: Finding) -> bool:
    return any(fnmatchcase(finding.finding_id, rule) and fnmatchcase(finding.location, pattern)
               for rule, pattern in _IGNORED)


def access_finding(item: dict[str, Any]) -> Finding:
    return Finding(
        str(item.get("severity") or "medium"), str(item.get("title")), str(item.get("url")), "access",
        f"access-{item.get('issue')}", evidence=tuple(str(e) for e in item.get("evidence") or ()),
        curl=str(item.get("curl") or ""),
    )


def _is_local(url: Any) -> bool:
    host = urlparse(str(url)).hostname or ""
    return host == "localhost" or host.startswith("127.")


def days_left(certificate: dict[str, Any]) -> int | None:
    try:
        end = datetime.strptime(str(certificate.get("valid_to")), "%b %d %H:%M:%S %Y %Z")
    except ValueError:
        return None
    return (end.replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)).days


def collect_findings(results: dict[str, Any], include_ignored: bool = False) -> list[Finding]:
    """Normalise one scan's module results into a sorted, de-duplicated list."""
    found: list[Finding] = []

    for item in _items(results, "vulnscan"):
        found.append(finding_from_vuln(item))

    for module in ("sqli", "nosqli", "ssti", "xss", "lfi", "cmdi"):
        for item in _items(results, module):
            found.append(finding_from_injection(item))

    for item in _items(results, "cors"):
        if item.get("type") == "cors_vulnerability":
            found.append(Finding(
                "high", str(item.get("vulnerability") or "CORS misconfiguration"), _loc(item.get("target")),
                "cors", "cors-misconfig",
                evidence=(f"ACAO: {item.get('acao')}", f"ACAC: {item.get('acac')}"),
                curl=curl(str(item.get("target")), headers={"Origin": str(item.get("origin_tested"))}),
            ))

    for item in _items(results, "openredirect"):
        if item.get("type") == "open_redirect":
            found.append(Finding(
                "medium", f"Open redirect via '{item.get('parameter')}'", _loc(item.get("url")),
                "openredirect", "open-redirect", evidence=(f"Location: {item.get('location')}",),
                curl=curl(str(item.get("url"))),
            ))

    for item in _items(results, "graphql"):
        if item.get("introspection"):
            found.append(Finding(
                "medium", "GraphQL introspection enabled", _loc(item.get("url")), "graphql", "graphql-introspection",
                curl=curl(str(item.get("url")), "POST", '{"query":"{__schema{queryType{name}}}"}', "application/json"),
            ))

    for item in _items(results, "js_analysis"):
        for secret in item.get("secrets") or []:
            value = str(secret.get("value", "")).rstrip("\"'`")
            value = value[max(value.rfind(q) for q in "\"'`") + 1:]
            masked = value[:6] + "…" if len(value) > 8 else value
            # A key of an unknown kind is often one that browsers are meant to have.
            generic = str(secret.get("type", "")).startswith("Generic API")
            found.append(Finding(
                "medium" if generic else "high", "Possible API key in JavaScript" if generic else
                f"Potential client-side secret: {secret.get('type', 'unknown')}",
                _loc(item.get("source")) or "JavaScript asset",
                "js_analysis", "js-secret", evidence=(masked,) if masked else (),
            ))

    for item in _items(results, "ssl"):
        missing = item.get("missing_headers") or []
        if item.get("type") == "security_headers" and missing:
            found.append(Finding(
                "low", f"Missing security headers ({len(missing)})", _loc(item.get("target")),
                "ssl", "missing-security-headers", evidence=tuple(str(m) for m in missing),
            ))
        if item.get("type") == "https_redirect" and not item.get("secure") and not _is_local(item.get("target")):
            found.append(Finding(
                "low", "Site is served without HTTPS", _loc(item.get("target")), "ssl", "no-https",
                evidence=(f"HTTP {item.get('status')}, no redirect to https://",), curl=curl(str(item.get("target"))),
            ))
        if item.get("type") == "cookie_flags":
            found.append(Finding(
                "low", f"Session cookie '{item.get('cookie')}' lacks {', '.join(item.get('missing') or [])}",
                _loc(item.get("target")), "ssl", "cookie-flags", evidence=(str(item.get("cookie")),),
                curl=curl(str(item.get("target"))),
            ))
        if item.get("type") == "ssl_certificate" and item.get("valid") and (days := days_left(item)) is not None \
                and days <= 21:
            found.append(Finding(
                "medium" if days <= 7 else "low", f"TLS certificate expires in {days} days", _loc(item.get("target")),
                "ssl", "tls-expiring", evidence=(str(item.get("valid_to")),),
            ))
        if item.get("type") == "ssl_certificate" and item.get("valid") is False:
            found.append(Finding(
                "medium", "Invalid TLS certificate", _loc(item.get("target")), "ssl", "tls-invalid",
                detail=str(item.get("error") or ""),
            ))

    for item in _items(results, "websocket"):
        if item.get("any_origin"):
            found.append(Finding(
                "medium", "WebSocket accepts connections from any site", str(item.get("url")), "websocket",
                "websocket-origin", evidence=(f"Origin: {item['any_origin']} was accepted with the session cookie",),
            ))

    found += [access_finding(item) for item in _items(results, "access") if item.get("type") == "access_finding"]

    for item in _items(results, "openapi"):
        if item.get("public"):
            found.append(Finding(
                "info", "API documentation is public", _loc(item.get("url")), "openapi", "api-docs-exposed",
                evidence=(f"{len(item.get('api_calls') or [])} operations",), curl=curl(str(item.get("url"))),
            ))

    if not include_ignored:
        found = [f for f in found if not is_ignored(f)]
    unique: dict[tuple, Finding] = {}
    for f in found:
        unique.setdefault(f.key(), f)
    return sorted(unique.values(), key=lambda f: (f.rank, f.title, f.location))


def severity_counts(findings: Iterable[Finding]) -> Counter:
    return Counter(f.severity for f in findings)


def worst_severity(findings: Iterable[Finding]) -> str | None:
    ranked = sorted(findings, key=lambda f: f.rank)
    return ranked[0].severity if ranked else None
