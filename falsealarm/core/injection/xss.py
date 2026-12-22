"""
Reflected XSS detection.

A parameter is reported only when the *parsed* response proves that the probe
changed the page structure: a new element, a new attribute, or code outside the
JavaScript string it was placed in. A value that is merely echoed, or echoed
with the dangerous characters escaped, is never reported. Probes are inert:
they create a uniquely named element or attribute and execute nothing.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from html.parser import HTMLParser

Sender = Callable[[str], Awaitable[dict]]

_URL_ATTRIBUTES = {"href", "src", "action", "formaction", "data"}


@dataclass
class XSSResult:
    context: str
    payload: str
    evidence: str
    parameter: str = ""
    where: str = "query"
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"type": "xss", "technique": self.context, "parameter": self.parameter, "payload": self.payload,
                "evidence": self.evidence, "where": self.where, "severity": "medium", **self.extra}


class _Structure(HTMLParser):
    """Collects what a browser would build around one marker."""

    def __init__(self, marker: str):
        super().__init__(convert_charrefs=True)
        self.marker = marker
        self.in_script = False
        self.new_tag = False
        self.new_attribute = ""   # element that gained the attribute
        self.script_url = ""      # element whose URL became javascript:
        self.contexts: set[str] = set()
        self.scripts: list[str] = []

    def handle_starttag(self, tag, attrs):
        self.in_script = tag == "script"
        if tag == self.marker:
            self.new_tag = True
        for name, value in attrs:
            value = value or ""
            if name == self.marker:
                self.new_attribute = tag
            if self.marker in value:
                self.contexts.add("url" if name in _URL_ATTRIBUTES else "attribute")
                if name in _URL_ATTRIBUTES and value.strip().lower().startswith(f"javascript:{self.marker}"):
                    self.script_url = tag

    def handle_endtag(self, tag):
        if tag == "script":
            self.in_script = False

    def handle_data(self, data):
        if self.marker in data:
            self.contexts.add("script" if self.in_script else "html")
            if self.in_script:
                self.scripts.append(data)

    def handle_comment(self, data):
        if self.marker in data:
            self.contexts.add("html")


def _parse(body: str, marker: str) -> _Structure:
    parser = _Structure(marker)
    try:
        parser.feed(body)
        parser.close()
    except (AssertionError, ValueError):  # malformed markup: judge what was read
        pass
    return parser


def _is_html(response: dict) -> bool:
    if response.get("error"):
        return False
    kind = next((v for k, v in (response.get("headers") or {}).items() if k.lower() == "content-type"), "text/html")
    return "html" in kind.lower()


def _leaves_string(script: str, quote: str, marker: str) -> bool:
    """True when ``<quote>;<marker>`` ends the JS string it was written into."""
    for m in re.finditer(re.escape(f"{quote};{marker}"), script):
        before = script[:m.start()]
        backslashes = len(before) - len(before.rstrip("\\"))
        if backslashes % 2:
            continue
        # Walk the line to be sure we really were inside a string of this kind.
        inside = ""
        i = before.rfind("\n") + 1 if quote != "`" else 0
        while i < len(before):
            if before[i] == "\\":
                i += 2
                continue
            if inside:
                inside = "" if before[i] == inside else inside
            elif before[i] in "\"'`":
                inside = before[i]
            i += 1
        if inside == quote:
            return True
    return False


async def detect_reflected_xss(send: Sender) -> XSSResult | None:
    marker = "fa" + secrets.token_hex(5)
    first = await send(marker)
    if not _is_html(first) or marker not in (first.get("body") or ""):
        return None
    contexts = _parse(first["body"], marker).contexts

    async def probe(payload: str, new_marker: str) -> _Structure | None:
        response = await send(payload)
        return _parse(response.get("body") or "", new_marker) if _is_html(response) else None

    def fresh() -> str:
        return "fa" + secrets.token_hex(5)

    # New element. The second form first closes elements that hold raw text.
    for prefix in ("", "--></title></textarea></style></script>"):
        m = fresh()
        payload = f"{prefix}<{m}>"
        page = await probe(payload, m)
        if page and page.new_tag:
            return XSSResult("html", payload, "input creates a new HTML element")

    if contexts & {"attribute", "url"}:
        for quote in "\"'":
            m = fresh()
            payload = f"{quote} {m}={quote}1"
            page = await probe(payload, m)
            if page and page.new_attribute:
                return XSSResult("attribute", payload,
                                 f"input adds an attribute to <{page.new_attribute}>, so an event handler can be set")

    if "url" in contexts:
        m = fresh()
        payload = f"javascript:{m}"
        page = await probe(payload, m)
        if page and page.script_url:
            return XSSResult("url", payload, f"input becomes a javascript: URL on <{page.script_url}>")

    if "script" in contexts:
        for quote in "\"'`":
            m = fresh()
            payload = f"{quote};{m}"
            page = await probe(payload, m)
            if page and any(_leaves_string(s, quote, m) for s in page.scripts):
                return XSSResult("script", payload, "input ends the JavaScript string it is written into")
    return None
