"""
What an injection check sends: one request shape with values to replace.

URL parameters, REST path segments, HTML forms and JSON bodies all become a
:class:`Submission`. A check asks for its :class:`Point`\\ s and calls
``point.send(payload)``; it does not need to know where the value travels, and
``point.curl(payload)`` always describes the request that was really sent.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urljoin, urlparse, urlunparse

from falsealarm.core.injection.body import field_label, leaf_paths, parse_body, serialize, set_path
from falsealarm.core.injection.body import get_path as _get
from falsealarm.core.injection.forms import untested_forms
from falsealarm.core.js_endpoints import PARAM

# Values that are checked before anything else runs: changing them only
# produces "invalid token" pages.
_TOKENS = re.compile(r"csrf|xsrf|authenticity_token|^_token$|__viewstate|__eventvalidation|captcha", re.I)
_UNTYPED = {"submit", "button", "image", "file", "checkbox", "radio", "reset"}
_USER = re.compile(r"user|email|login|account|phone|mobile|name|identifier", re.I)
_PASS = re.compile(r"pass|pwd", re.I)


@dataclass
class Submission:
    engine: Any
    method: str
    url: str                      # may hold PARAM in its path, never a query
    query: list[tuple[str, str]] = field(default_factory=list)
    kind: str = ""                # body: "json", "form" or "" for none
    body: Any = None
    skip: set[str] = field(default_factory=set)
    login: bool = False
    follow: bool = True
    headers: dict[str, str] = field(default_factory=dict)
    values: list[str] = field(default_factory=list)  # what the PARAMs in the path stand for

    # -- where values can go ------------------------------------------------
    def points(self) -> list["Point"]:
        found = [Point(self, "path", (i,), self._default(i)) for i in range(self.url.count(PARAM))]
        if self.kind:
            paths = leaf_paths(self.body) if self.kind == "json" else [(k,) for k in self.body]
            found += [Point(self, "body", p, _get(self.body, p)) for p in paths]
        found += [Point(self, "query", (k,), v) for k, v in dict(self.query).items()]
        return [p for p in found if p.where == "path" or not (
            str(p.path[-1]) in self.skip or _TOKENS.search(str(p.path[-1])))]

    def _default(self, index: int) -> str:
        return self.values[index] if index < len(self.values) else "1"

    def credentials(self) -> tuple["Point | None", "Point | None"]:
        points = [p for p in self.points() if p.where != "path"]
        secret = next((p for p in points if _PASS.search(str(p.path[-1]))), None)
        others = [p for p in points if p is not secret]
        user = next((p for p in others if _USER.search(str(p.path[-1]))), others[0] if others else None)
        return user, secret

    # -- the request ---------------------------------------------------------
    def build(self, changes: dict["Point", Any]) -> tuple[str, bytes | None, str]:
        """URL, body and content type with *changes* applied.

        A dict value such as ``{"$ne": 1}`` stays an object in JSON and becomes
        ``name[$ne]=1`` elsewhere.
        """
        by_where: dict[str, dict] = {"path": {}, "query": {}, "body": {}}
        for point, value in changes.items():
            by_where[point.where][point.path] = value

        parts = self.url.split(PARAM)
        url = parts[0]
        for i, part in enumerate(parts[1:]):
            url += quote(str(by_where["path"].get((i,), self._default(i))), safe="") + part
        if self.query:
            url += "?" + urlencode(_pairs(self.query, by_where["query"]))
        if not self.kind:
            return url, None, ""
        if self.kind == "json":
            body = self.body
            for path, value in by_where["body"].items():
                body = set_path(body, path, value)
            text, ctype = serialize("json", body)
        else:
            text = urlencode(_pairs(list(self.body.items()), by_where["body"]))
            ctype = "application/x-www-form-urlencoded"
        return url, text.encode("utf-8", "surrogateescape"), ctype

    async def send(self, changes: dict["Point", Any] | None = None) -> dict:
        url, body, ctype = self.build(changes or {})
        kwargs: dict[str, Any] = {"allow_redirects": self.follow}
        if body is not None:
            kwargs.update(data=body, headers={**self.headers, "Content-Type": ctype})
        return await self.engine.request(self.method, url, **kwargs)

    def curl(self, changes: dict["Point", Any]) -> str:
        url, body, ctype = self.build(changes)
        return curl(url, self.method, body.decode("utf-8", "replace") if body is not None else None, ctype,
                    self.engine)


def curl(url: str, method: str = "GET", body: str | None = None, ctype: str = "", engine: Any = None,
         headers: dict[str, str] | None = None) -> str:
    """A command that repeats a request. Session values are never written out."""
    parts = ["curl -ik"]
    if method not in ("GET", "POST") or (method == "POST" and body is None):
        parts.append(f"-X {method}")
    for name in getattr(engine, "_auth_headers", None) or {}:
        parts.append(f"-H {shlex.quote(f'{name}: <your value>')}")
    for name, value in (headers or {}).items():
        parts.append(f"-H {shlex.quote(f'{name}: {value}')}")
    if ctype:
        parts.append(f"-H 'Content-Type: {ctype}'")
    if body is not None:
        parts.append(f"--data-raw {shlex.quote(body)}")
    return " ".join([*parts, shlex.quote(url)])


def _pairs(pairs: list[tuple[str, Any]], changes: dict[tuple, Any]) -> list[tuple[str, str]]:
    out = []
    for name, value in pairs:
        value = changes.get((name,), value)
        if isinstance(value, dict):
            out += [(f"{name}[{op}]", str(v)) for op, v in value.items()]
        else:
            out.append((name, "" if value is None else str(value)))
    return out


@dataclass(frozen=True, eq=False)
class Point:
    submission: Submission
    where: str        # "query", "path" or "body"
    path: tuple
    value: Any

    @property
    def name(self) -> str:
        if self.where == "path":
            before = self.submission.url.split(PARAM)[self.path[0]].rstrip("/").rsplit("/", 1)[-1]
            return f"{before}/{PARAM}"
        return field_label(self.path)

    async def send(self, payload: Any) -> dict:
        return await self.submission.send({self: payload})

    async def append(self, payload: str) -> dict:
        return await self.send(self.appended(payload))

    def appended(self, payload: str) -> str:
        return f"{self.value if self.value not in (None, '') else 'x'}{payload}"

    def curl(self, payload: Any) -> str:
        return self.submission.curl({self: payload})


def _sample(name: str) -> str:
    return "test@example.com" if "mail" in name.lower() else "test" if _USER.search(name) or _PASS.search(name) else "1"


def from_api_call(engine: Any, call: dict) -> Submission:
    """A Submission for an endpoint read from JavaScript or an OpenAPI file."""
    parsed = urlparse(call["url"].replace(PARAM, "\0"))
    url = urlunparse(parsed._replace(query="", fragment="")).replace("\0", PARAM)
    query = [(k, "1" if "\0" in v else v) for k, v in parse_qsl(parsed.query, keep_blank_values=True)]
    samples = call.get("samples") or {}
    query += [(name, str(samples.get(name, "1"))) for name in call.get("params") or [] if name not in dict(query)]
    body = {name: samples.get(name, _sample(name)) for name in call.get("body") or []}
    kind = ("form" if call.get("form") else "json") if body and call["method"] != "GET" else ""
    return Submission(engine, call["method"], url, query, kind, body, login=bool(call.get("login")),
                      follow=call["method"] == "GET", values=call.get("values") or [])


async def find_submissions(engine: Any, config: Any, module: str, target: str) -> list[Submission]:
    """Everything on *target* that takes input and *module* has not tested yet."""
    if getattr(config, "data", None):
        kind, body = parse_body(config.data)
        parsed = urlparse(target)
        return [Submission(engine, (config.method or "POST").upper(), urlunparse(parsed._replace(query="")),
                           parse_qsl(parsed.query, keep_blank_values=True), kind, body, follow=False,
                           login=any(_PASS.search(str(p[-1])) for p in (leaf_paths(body) if kind == "json"
                                                                        else [(k,) for k in body])))]
    state = vars(engine)
    calls = state.get("api_calls", {}).get(target)
    if calls:
        return [from_api_call(engine, call) for call in calls]

    page = await engine.get(target)
    if page.get("error"):
        return []
    if page.get("status") in (404, 410) and target in state.get("discovered_urls", ()):
        return []  # an archived or linked page that is gone
    found = []
    parsed = urlparse(target)
    if parsed.query:
        found.append(Submission(engine, "GET", urlunparse(parsed._replace(query="", fragment="")),
                                parse_qsl(parsed.query, keep_blank_values=True)))
    for form in untested_forms(engine, module, target, page.get("body") or ""):
        action = urlparse(urljoin(target, form.action) if form.action else target)
        skip = {name for name, kind in form.types.items() if kind in _UNTYPED}
        query = parse_qsl(action.query, keep_blank_values=True)
        url = urlunparse(action._replace(query="", fragment=""))
        if form.method == "post":
            found.append(Submission(engine, "POST", url, query, "form", dict(form.fields), skip, form.is_login, False))
        else:
            query = [(k, v) for k, v in query if k not in form.fields] + list(form.fields.items())
            found.append(Submission(engine, "GET", url, query, skip=skip, login=form.is_login, follow=False))
    return found
