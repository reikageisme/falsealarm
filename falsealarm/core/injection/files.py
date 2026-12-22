"""
Path traversal and command injection detectors.

Both report only on proof the application cannot produce by echoing input:
the first line of a well-known system file, or the *result* of an arithmetic
expression a shell evaluated, confirmed with a second expression.
"""

from __future__ import annotations

import random
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

Sender = Callable[[str], Awaitable[dict]]

_PASSWD = re.compile(r"root:[^:\s]*:0:0:[^:\n]*:[^:\n]*:")
_WIN_INI = re.compile(r"\[(?:fonts|extensions|mci extensions)\]", re.I)
_UP = "../" * 8

TRAVERSAL = [
    (_UP + "etc/passwd", _PASSWD),
    ("/etc/passwd", _PASSWD),
    ("....//" * 8 + "etc/passwd", _PASSWD),   # "../" removed once
    ("%2e%2e%2f" * 8 + "etc/passwd", _PASSWD),  # decoded a second time
    ("file:///etc/passwd", _PASSWD),
    ("..\\" * 8 + "windows\\win.ini", _WIN_INI),
]

# {} is the command. The value is kept in front, so "ping <host>" still works.
COMMAND_CONTEXTS = [";{};", "|{}", "&&{}", "\n{}\n", "$({})", "`{}`", "\";{};\"", "';{};'"]


@dataclass
class ProofResult:
    module: str
    technique: str
    payload: str
    evidence: str
    parameter: str = ""
    where: str = "query"
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"type": self.module, "technique": self.technique, "parameter": self.parameter, "payload": self.payload,
                "evidence": self.evidence, "where": self.where, "severity": "critical", **self.extra}


async def detect_traversal(send: Sender, value: str = "", baseline: str = "") -> ProofResult | None:
    payloads = list(TRAVERSAL)
    if "/" in value.strip("/"):  # "docs/a.txt": the start of the path may be checked
        payloads.insert(1, (f"{value.rsplit('/', 1)[0]}/{_UP}etc/passwd", _PASSWD))
    for payload, proof in payloads:
        if proof.search(baseline):
            continue
        response = await send(payload)
        match = proof.search(response.get("body") or "") if not response.get("error") else None
        if match:
            name = "/etc/passwd" if proof is _PASSWD else "win.ini"
            return ProofResult("lfi", "path-traversal", payload, f"response contains {name}: {match.group(0)}")
    return None


async def detect_command_injection(
    send: Sender, value: str = "", delay: int = 0,
) -> ProofResult | None:
    """*delay* > 0 also tries blind, time-based detection."""
    def command() -> tuple[str, str]:
        a, b = random.randint(1000, 9999), random.randint(1000, 9999)
        return f"echo fa$(({a}*{b}))fa", f"fa{a * b}fa"

    for context in COMMAND_CONTEXTS:
        for attempt in range(2):
            text, expected = command()
            payload = value + context.format(text)
            response = await send(payload)
            if expected not in (response.get("body") or ""):
                break
            if attempt:
                return ProofResult("cmdi", "output", payload, f"the shell calculated {expected.strip('fa')}")

    if delay:
        for context in (";{};", "|{}", "$({})", "\";{};\"", "';{};'"):
            payload = value + context.format(f"sleep {delay}")
            if (await send(payload)).get("elapsed", 0) < delay * 0.9:
                continue
            quick = (await send(value + context.format("sleep 0"))).get("elapsed", 0)
            again = (await send(value + context.format(f"sleep {delay + 2}"))).get("elapsed", 0)
            if quick < delay * 0.5 and again >= (delay + 2) * 0.9:
                return ProofResult("cmdi", "time", payload, f"sleep {delay + 2} took {again:.1f}s, sleep 0 {quick:.1f}s")
    return None
