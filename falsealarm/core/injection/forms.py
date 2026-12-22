"""
Shared helpers for injection modules: parameter heuristics and HTML form
parsing (used by sqli, ssti and nosqli).
"""

from __future__ import annotations

import re
from html.parser import HTMLParser
from urllib.parse import urlencode, urljoin, urlparse, urlunparse

from falsealarm.core.js_endpoints import same_site
from falsealarm.core.scope import ScopeGuard
from falsealarm.core.utils import changes_state

# Parameter names worth injecting even when the app echoes nothing.
INTERESTING = re.compile(r"id|user|name|email|search|q|query|cat|page|sort|order|file|key|token|num|code", re.I)


class _Form:
    def __init__(self, action: str, method: str):
        self.action = action
        self.method = method.lower() or "get"
        self.fields: dict[str, str] = {}
        self.types: dict[str, str] = {}

    @property
    def is_login(self) -> bool:
        return "password" in self.types.values() or any(
            re.search(r"pass|pwd", n, re.I) for n in self.fields
        )

    def user_field(self) -> str | None:
        for name in self.fields:
            if re.search(r"user|email|login|name|account", name, re.I):
                return name
        # Fall back to the first non-password, non-hidden text field.
        for name, typ in self.types.items():
            if typ not in ("password", "hidden", "submit", "checkbox"):
                return name
        return next(iter(self.fields), None)

    def pass_field(self) -> str | None:
        for name, typ in self.types.items():
            if typ == "password" or re.search(r"pass|pwd", name, re.I):
                return name
        return None


class _FormParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms: list[_Form] = []
        self._cur: _Form | None = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            self._cur = _Form(a.get("action", ""), a.get("method", "get"))
            self.forms.append(self._cur)
        elif tag in ("input", "textarea", "select") and self._cur is not None:
            name = a.get("name")
            if name:
                self._cur.fields[name] = a.get("value", "")
                self._cur.types[name] = a.get("type", "text").lower()

    def handle_endtag(self, tag):
        if tag == "form":
            self._cur = None




def parse_forms(html: str) -> list[_Form]:
    parser = _FormParser()
    if "<form" in html.lower():
        try:
            parser.feed(html)
        except Exception:  # broken markup: use the forms read so far
            pass
    return parser.forms


def form_url(page: str, form: _Form) -> str:
    """The URL a browser requests when the GET *form* on *page* is submitted."""
    action = urlparse(urljoin(page, form.action) if form.action else page)
    fields = {k: v or "1" for k, v in form.fields.items() if form.types.get(k) != "submit"}
    return urlunparse(action._replace(query=urlencode(fields), fragment=""))


def untested_forms(engine, module: str, page: str, html: str) -> list[_Form]:
    """Forms on *page* this module has not tested yet during the scan.

    A search box repeated on every crawled page is tested once. Forms that post
    to another site are never submitted. POST forms on pages found by the
    crawler are left alone unless they are login forms or ``--test-writes`` was
    given: submitting an unknown form can create orders, messages or accounts.
    """
    state = vars(engine)
    seen = state.setdefault("tested_forms", set())
    config = getattr(engine, "config", None)
    scope = ScopeGuard(getattr(config, "scope", None), getattr(config, "exclude_scope", None))
    writes = getattr(config, "test_writes", False)
    discovered = page in state.get("discovered_urls", ())
    fresh = []
    for form in parse_forms(html):
        action = urljoin(page, form.action) if form.action else page.split("?")[0]
        key = (module, form.method, action, tuple(sorted(form.fields)))
        if key in seen or not same_site(action, page) or not scope.allows(action):
            continue
        if discovered and form.method != "get" and not form.is_login and not (writes and not changes_state(action)):
            continue
        seen.add(key)
        fresh.append(form)
    return fresh
