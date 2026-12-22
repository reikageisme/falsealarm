"""
Static API-endpoint extraction from JavaScript bundles.

Works on minified output of the common bundlers (Vite/Rolldown, webpack,
esbuild). Rather than only grepping for quoted paths it looks at the request
calls themselves, so it can report the HTTP method, the query parameters and
the JSON body fields, and resolve the base URL a client was created with:

    tp = ax.create({baseURL:`https://api.site.test/v1`})
    tp.post(`/auth/login`, {email:e, password:t})
      -> POST https://api.site.test/v1/auth/login   body: email, password

Everything here is pure text processing: no request is ever sent.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse

from falsealarm.core.utils import changes_state

PARAM = "{param}"  # stands for a value only known at runtime

_STR = r'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'|`(?:[^`\\]|\\.)*`'
_ID = r"[A-Za-z_$][\w$]*"
_REF = rf"{_ID}(?:\.{_ID})*"

_STRING = re.compile(_STR, re.S)
_REFERENCE = re.compile(_REF)
_ASSIGN = re.compile(rf"(?<![\w$.])({_ID})\s*=\s*({_STR})", re.S)
_PROPERTY = re.compile(rf"(?<![\w$.])[\"']?({_ID})[\"']?\s*:\s*({_STR})", re.S)
_CREATE = re.compile(rf"(?<![\w$.])({_ID})\s*=\s*[\w$.(),\s]{{1,60}}?\.create\(\s*(?=\{{)")
_DEFAULT_BASE = re.compile(r"\.defaults\.baseURL\s*=\s*")
_METHOD_CALL = re.compile(rf"((?:{_REF})|\))\.(get|post|put|patch|delete|head)\(\s*")
_FETCH = re.compile(r"(?<![\w$])fetch\(\s*")
_XHR_OPEN = re.compile(rf"\.open\(\s*({_STR})\s*,\s*", re.S)
_SOCKET = re.compile(r"new\s+(?:WebSocket|EventSource)\(\s*")
_CONFIG_CALL = re.compile(rf"((?:{_REF})|\))\(\s*(?=\{{)")
_IMPORT = re.compile(rf"import\s*\{{([^}}]*)\}}\s*from\s*({_STR})")
_EXPORT = re.compile(r"export\s*\{([^}]*)\}")
# webpack runtime: `r.u=e=>"js/"+e+"."+{12:"ab"}[e]+".js"`, `r.p="/static/"`, `r.e(12)`
_WEBPACK_NAME = re.compile(r"\.u\s*=\s*(?:function\s*\(\w+\)\s*\{\s*return\s*|\(?\w+\)?\s*=>\s*)")
_WEBPACK_PUBLIC = re.compile(r"\.p\s*=\s*[\"'`]([^\"'`]*)[\"'`]")
_WEBPACK_LOAD = re.compile(r"\.e\(\s*[\"'`]?([\w-]+)[\"'`]?\s*\)")

_PATH = re.compile(r"/[A-Za-z0-9_{][A-Za-z0-9._~/?=&%+:{}@,\-]*")
_BARE_API = re.compile(r"(?:api|rest|graphql|v\d+)/[A-Za-z0-9._~/?=&%+:{}\-]+")
_STATIC = re.compile(
    r"\.(?:m?js|css|map|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|eot|mp[34]|webm|pdf|wasm)(?:\?|$)", re.I
)
# Second-level labels that act as public suffixes under two-letter TLDs
# (example.io.vn, example.co.uk), so siblings are not mistaken for one site.
_SECOND_LEVEL = {"ac", "ai", "biz", "co", "com", "edu", "go", "gov", "health", "id", "info", "io",
                 "name", "ne", "net", "or", "org", "pro"}
_DOC_HOSTS = {"react.dev", "reactjs.org", "localhost"}  # links inside framework code
_WINDOW = 4000  # how far to look for the end of a call's arguments


@dataclass
class ApiCall:
    method: str
    url: str
    body: list[str] = field(default_factory=list)
    params: list[str] = field(default_factory=list)
    external: bool = False

    @property
    def is_login(self) -> bool:
        return self.method == "POST" and any(re.search(r"pass|pwd", f, re.I) for f in self.body) and not \
            re.search(r"regist|sign-?up|reset|change|forgot", self.url, re.I)

    def to_dict(self) -> dict:
        return {"method": self.method, "url": self.url, "body": self.body, "params": self.params,
                "external": self.external, "login": self.is_login}


# --------------------------------------------------------------------------- #
# Hosts
# --------------------------------------------------------------------------- #

def site_of(host: str) -> str:
    """Approximate registrable domain: api.example.io.vn -> example.io.vn."""
    labels = (host or "").lower().rstrip(".").split(".")
    if labels[-1].isdigit() or len(labels) < 3:
        return ".".join(labels)
    keep = 3 if len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL else 2
    return ".".join(labels[-keep:])


def same_site(url: str, target: str) -> bool:
    a, b = urlparse(url).hostname or "", urlparse(target).hostname or ""
    return bool(a) and site_of(a) == site_of(b)


# --------------------------------------------------------------------------- #
# Small JS helpers
# --------------------------------------------------------------------------- #

def _skip_string(code: str, i: int) -> int:
    m = _STRING.match(code, i)
    return m.end() if m else i + 1


def _block(code: str, start: int) -> str:
    """The balanced {...} beginning at *start* ("" when it is not closed in range)."""
    depth, i, end = 0, start, min(len(code), start + _WINDOW)
    while i < end:
        ch = code[i]
        if ch in "\"'`":
            i = _skip_string(code, i)
            continue
        if ch in "{[(":
            depth += 1
        elif ch in "}])":
            depth -= 1
            if depth == 0:
                return code[start:i + 1]
        i += 1
    return ""


def _members(block: str) -> dict[str, int]:
    """Top-level keys of an object literal -> offset of the value (-1: shorthand)."""
    out: dict[str, int] = {}
    i, end = 1, len(block) - 1
    while i < end:
        m = re.compile(rf"\s*(?:({_ID})|({_STR}))\s*(:|,|$)", re.S).match(block, i, end)
        if m:
            key = m.group(1) or m.group(2)[1:-1]
            out[key] = m.end() if m.group(3) == ":" else -1
            i = m.end()
            if m.group(3) == ",":
                continue
        depth = 0
        while i < end:
            ch = block[i]
            if ch in "\"'`":
                i = _skip_string(block, i)
                continue
            if ch in "{[(":
                depth += 1
            elif ch in "}])":
                depth -= 1
            elif ch == "," and depth == 0:
                i += 1
                break
            i += 1
    return out


def _aliases(clause: str) -> list[tuple[str, str]]:
    """``a as b,c`` -> [(a, b), (c, c)]."""
    pairs = []
    for part in clause.split(","):
        names = part.split(" as ")
        if names[0].strip():
            pairs.append((names[0].strip(), names[-1].strip()))
    return pairs


class _Module:
    """One JavaScript file plus the constants and API clients it defines."""

    def __init__(self, url: str, code: str):
        self.url, self.code = url, code
        self.constants: dict[str, list[tuple[int, str]]] = {}
        for pattern in (_ASSIGN, _PROPERTY):
            for m in pattern.finditer(code):
                value = m.group(2)[1:-1]
                if len(value) > 1 and value.startswith(("/", "http://", "https://", "ws://", "wss://")):
                    self.constants.setdefault(m.group(1), []).append((m.start(), value))
        self.clients: dict[str, str] = {}
        for m in _CREATE.finditer(code):
            block = _block(code, m.end())
            at = _members(block).get("baseURL", -1)
            if at >= 0:
                base, _ = self.expression(m.end() + at)
                self.clients[m.group(1)] = base
        self.default_base = ""
        if default := _DEFAULT_BASE.search(code):
            self.default_base = self.expression(default.end())[0]
        self.exports = {public: local for e in _EXPORT.finditer(code) for local, public in _aliases(e.group(1))}

    # -- evaluating a URL expression -------------------------------------- #
    def constant(self, reference: str, pos: int, within: int | None = None) -> str:
        """Closest URL-like value assigned to a name (names are reused when minified)."""
        known = self.constants.get(reference.rsplit(".", 1)[-1])
        if not known:
            return PARAM
        before = [value for at, value in known if at < pos and (within is None or pos - at < within)]
        if before:
            return before[-1]
        return PARAM if within is not None else known[0][1]

    def text(self, literal: str, pos: int, leading: bool = True) -> str:
        body = literal[1:-1]
        if literal[0] == "`":
            def fill(m: re.Match) -> str:
                # Only a leading value can be the base URL. Further in it is an
                # id or similar, whose (minified) name may match some constant.
                inner = m.group(1).strip()
                return self.constant(inner, pos) if leading and m.start() == 0 and _REFERENCE.fullmatch(inner) else PARAM
            body = re.sub(r"\$\{((?:[^{}]|\{[^{}]*\})*)\}", fill, body)
        return body.replace("\\/", "/")

    def expression(self, pos: int) -> tuple[str, int]:
        """Evaluate ``"a"+b+`c${d}` `` at *pos*. Returns (text, end offset)."""
        code, out = self.code, ""
        while True:
            while pos < len(code) and code[pos] in " \n\t(":
                pos += 1
            if m := _STRING.match(code, pos):
                out += self.text(m.group(0), pos, leading=not out)
                pos = m.end()
            elif m := _REFERENCE.match(code, pos):
                name, start = m.group(0), pos
                pos = m.end()
                if out:
                    out += PARAM
                    pos += len(_block(code, pos)) if code.startswith("(", pos) else 0
                elif code.startswith("(", pos):  # encodeURIComponent(x)
                    pos += len(_block(code, pos)) or 1
                    out += PARAM
                else:
                    # A one- or two-letter name on its own (`fetch(e)`) is nearly
                    # always a function argument, unless assigned right before.
                    alone = code[pos:pos + 1] in (",", ")")
                    near = 300 if alone and len(name) <= 2 else None
                    out += self.constant(name, start, near)
            else:
                return out, pos
            while code.startswith(".concat(", pos):  # Babel's template literals
                pos += len(".concat(")
                while True:
                    part, pos = self.expression(pos)
                    out += part
                    if not code.startswith(",", pos):
                        break
                    pos += 1
                pos += 1
            while pos < len(code) and code[pos] in " \n\t)":
                if code[pos] == ")":
                    return out, pos
                pos += 1
            if not code.startswith("+", pos):
                return out, pos
            pos += 1

    # -- reading call options --------------------------------------------- #
    def object_at(self, pos: int) -> tuple[str, dict[str, int]]:
        while pos < len(self.code) and self.code[pos] in ", \n\t":
            pos += 1
        if not self.code.startswith("{", pos):
            return "", {}
        block = _block(self.code, pos)
        return block, _members(block) if block else {}

    @staticmethod
    def fields(block: str, members: dict[str, int], *names: str) -> list[str]:
        """Keys of a nested literal: data:{..}, body:JSON.stringify({..})."""
        for name in names:
            at = members.get(name, -1)
            if at < 0:
                continue
            m = re.compile(r"\s*(?:JSON\.stringify\(\s*)?(?=\{)").match(block, at)
            if m:
                return list(_members(_block(block, m.end())))
        return []

    @staticmethod
    def method(block: str, members: dict[str, int], default: str = "GET") -> str:
        for name in ("method", "type"):
            m = _STRING.match(block, members[name]) if members.get(name, -1) >= 0 else None
            if m and re.fullmatch(r"[A-Za-z]{3,7}", m.group(0)[1:-1]):
                return m.group(0)[1:-1].upper()
        return default


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #

def chunk_urls(js_url: str, code: str) -> list[str]:
    """Further scripts a bundle loads lazily (dynamic imports, webpack chunks)."""
    root = urljoin(js_url, "/")
    found: list[str] = []
    for m in _STRING.finditer(code):
        value = m.group(0)[1:-1]
        if len(value) < 200 and re.fullmatch(r"(?:\.{0,2}/)?[\w./@~-]+\.m?js", value) and "/" in value:
            found.append(urljoin(js_url if value.startswith(".") else root, value))
    if runtime := _WEBPACK_NAME.search(code):
        public = _WEBPACK_PUBLIC.search(code)
        prefix = urljoin(root, public.group(1) if public else "/")
        for chunk in dict.fromkeys(_WEBPACK_LOAD.findall(code)):
            name = _webpack_chunk_name(code, runtime.end(), chunk)
            if name.endswith(".js"):
                found.append(urljoin(prefix, name))
    return list(dict.fromkeys(found))


def _webpack_chunk_name(code: str, pos: int, chunk: str) -> str:
    """Evaluate webpack's chunk-filename expression for one chunk id."""
    out = ""
    while pos < len(code):
        if m := re.compile(r"[\s+()]+").match(code, pos):
            pos = m.end()
        elif m := _STRING.match(code, pos):
            out, pos = out + m.group(0)[1:-1], m.end()
        elif code[pos] == "{":
            table = re.compile(r"\{([^{}]*)\}\[\w+\](\s*\|\|\s*\w+)?\)?").match(code, pos)
            if not table:
                return ""
            names = dict(re.findall(r"[\"'`]?([\w~-]+)[\"'`]?\s*:\s*[\"'`]([\w~.-]+)[\"'`]", table.group(1)))
            if chunk not in names and not table.group(2):
                return ""
            out, pos = out + names.get(chunk, chunk), table.end()
        elif m := re.compile(r"[\"'`]?(\w+)[\"'`]?\s*===?\s*[\"'`]?([\w-]+)[\"'`]?\s*\?\s*[\"'`]([^\"'`]*)[\"'`]\s*:\s*").match(code, pos):
            # (e===780?"judge":e) — either side of === may be the chunk id
            if chunk in (m.group(1), m.group(2)):
                out += m.group(3)
                pos = code.find(")", m.end()) + 1 or len(code)
            else:
                pos = m.end()
        elif m := re.compile(r"\w+(?=\s*[+)])").match(code, pos):
            out, pos = out + chunk, m.end()
        else:
            break
    return out


def extract(files: Iterable[tuple[str, str]], target: str) -> tuple[dict[str, list[ApiCall]], dict[str, set[str]]]:
    """Analyse JavaScript *files* ((url, code) pairs) of one site together.

    Returns (API calls per file, other path-like strings per file). The files
    are read together because a client defined in the main bundle is typically
    imported, under another name, by lazily loaded chunks.
    """
    modules = {url: _Module(url, code) for url, code in files}
    for mod in modules.values():
        for m in _IMPORT.finditer(mod.code):
            source = modules.get(urljoin(mod.url, m.group(2)[1:-1]))
            if source:
                for public, local in _aliases(m.group(1)):
                    base = source.clients.get(source.exports.get(public, ""))
                    if base is not None:
                        mod.clients.setdefault(local, base)

    default = next((m.default_base for m in modules.values() if m.default_base), "")
    bases = {b for m in modules.values() for b in m.clients.values()}
    # `n.default.post(...)`: the client is unknown but the site only has one.
    fallback = default or (next(iter(bases)) if len(bases) == 1 else "")

    calls: dict[str, list[ApiCall]] = {}
    paths: dict[str, set[str]] = {}
    for mod in modules.values():
        found: dict[tuple[str, str], ApiCall] = {}

        def add(method: str, path: str, base: str, body: list[str], params: list[str], bare: bool = False,
                sink: dict = found) -> None:
            url = _absolute(path, base, target, bare)
            if not url:
                return
            call = sink.setdefault((method, url), ApiCall(method, url, external=not same_site(url, target)))
            call.body = list(dict.fromkeys(call.body + body))
            call.params = list(dict.fromkeys(call.params + params))

        for m in _METHOD_CALL.finditer(mod.code):
            path, end = mod.expression(m.end())
            name = m.group(1).rsplit(".", 1)[-1]
            block, members = mod.object_at(end)
            has_body = m.group(2) in ("post", "put", "patch")
            add(m.group(2).upper(), path, mod.clients.get(name, fallback),
                list(members) if has_body else mod.fields(block, members, "data"),
                [] if has_body else mod.fields(block, members, "params"),
                # `client.get("users")` is a request; `headers.get("accept")` is not.
                bare=name in mod.clients)
        for m in _FETCH.finditer(mod.code):
            path, end = mod.expression(m.end())
            block, members = mod.object_at(end)
            add(mod.method(block, members), path, "", mod.fields(block, members, "body"), [])
        for m in _XHR_OPEN.finditer(mod.code):
            add(m.group(1)[1:-1].upper(), mod.expression(m.end())[0], "", [], [])
        for m in _SOCKET.finditer(mod.code):
            add("WS", mod.expression(m.end())[0], "", [], [])
        for m in _CONFIG_CALL.finditer(mod.code):
            block, members = mod.object_at(m.end())
            if members.get("url", -1) >= 0 and {"method", "type", "data", "params"} & set(members):
                path = mod.expression(m.end() + members["url"])[0]
                add(mod.method(block, members), path, mod.clients.get(m.group(1), default),
                    mod.fields(block, members, "data"), mod.fields(block, members, "params"))
        calls[mod.url] = list(found.values())

        used = {urlparse(c.url).path for c in found.values()}
        extra = set()
        for m in _STRING.finditer(mod.code):
            if m.end() - m.start() > 300:
                continue
            value = mod.text(m.group(0), m.start())
            if value.startswith(("http://", "https://")):
                candidate = value if same_site(value, target) and not re.search(r"[\s<>\"'`]", value) else ""
            elif _PATH.fullmatch(value) and "://" not in value and re.search(r"[A-Za-z]{2}", value.replace(PARAM, "")):
                candidate = urljoin(target, value)
            elif _BARE_API.fullmatch(value):
                candidate = urljoin(target, "/" + value)
            else:
                continue
            path = urlparse(candidate).path
            if candidate and not _STATIC.search(candidate) and not any(u.endswith(path) for u in used if path != "/"):
                extra.add(candidate)
        paths[mod.url] = extra
    return calls, paths


def collect_api_calls(items: Iterable[dict]) -> list[dict]:
    """Merge the ``api_calls`` of js_analysis and openapi results, own-site and login first."""
    merged: dict[tuple[str, str], dict] = {}
    for item in items:
        for call in item.get("api_calls") or []:
            merged.setdefault((call["method"], call["url"]), call)
    return sorted(merged.values(), key=lambda c: (c.get("external", False), not c.get("login"), c["url"], c["method"]))


def safe_calls(items: Iterable[dict], writes: bool = False, limit: int = 50) -> list[dict]:
    """The API calls the injection checks may send.

    GET endpoints that take input, and logins. Replaying any other POST, PUT or
    PATCH could change data, so those need *writes*; DELETE is never sent.
    """
    chosen = []
    for call in collect_api_calls(items):
        takes_input = call.get("params") or PARAM in call["url"] or urlparse(call["url"]).query
        if call.get("external"):
            continue
        if call["method"] == "GET":
            if takes_input and not changes_state(call["url"]):
                chosen.append(call)
        elif call.get("login") or (writes and call["method"] in ("POST", "PUT", "PATCH") and call.get("body")
                                   and not changes_state(call["url"])):
            chosen.append(call)
    return chosen[:limit]


def _absolute(path: str, base: str, target: str, bare: bool = False) -> str:
    """Join a request path with its client base; "" when it is not a real path.

    *bare* also accepts paths without a leading slash ("users/1").
    """
    path = path.strip()
    if path.startswith(PARAM):  # `${unknown}/users` -> /users
        path = path[len(PARAM):]
        base = ""
    if not re.match(r"(?:https?|wss?)://", path):
        if not (_PATH.fullmatch(path) or (bare and re.fullmatch(r"[A-Za-z][\w./{}?=&%~-]*", path))):
            return ""
        if base and base != PARAM:
            path = f"{base.rstrip('/')}/{path.lstrip('/')}"
        path = urljoin(target, path)
    host = urlparse(path).hostname
    if not host or host in _DOC_HOSTS or re.search(r"[\s<>\"'`]", path) or _STATIC.search(path) or "{" in host:
        return ""
    return path
