"""
API endpoints from JavaScript bundles.

:mod:`falsealarm.core.js_program` follows the code to the requests it makes; this
module turns them into URLs on the target and decides which may be tested:

    tp = ax.create({baseURL:`https://api.site.test/v1`})
    tp.post(`/auth/login`, {email:e, password:t})
      -> POST https://api.site.test/v1/auth/login   body: email, password

No request is ever sent from here.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse

from falsealarm.core.js_program import Hole, Program, Request
from falsealarm.core.utils import changes_state

PARAM = "{param}"  # stands for a value only known at runtime

_STRING = re.compile(r'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'|`(?:[^`\\]|\\.)*`', re.S)
# A quoted value that could be a path or a URL.
_LOOSE = re.compile(r"""(["'`])((?:https?:/|/|(?:api|rest|graphql|v\d+)/)[^"'`\s<>\\]{1,300})\1""")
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
# Large files bundlers name after what is in them. They hold no API calls of the site,
# and a syntax tree takes some 50 times the space of the code.
_LIBRARY = re.compile(r"worker|vendor|polyfill|monaco|codemirror|mermaid|katex|echarts|cytoscape|three\b|pdf|shiki|"
                      r"highlight|typescript|babel|prettier|emoji|locale|lang-", re.I)
_DOC_HOSTS = {"react.dev", "reactjs.org", "localhost"}  # links inside framework code
_MIME = re.compile(r"/?(?:text|application|image|audio|video|font|multipart)/[\w.+*-]+$")


@dataclass
class ApiCall:
    method: str
    url: str
    body: list[str] = field(default_factory=list)
    params: list[str] = field(default_factory=list)
    external: bool = False
    # Values the code sends for some of the fields, and the names of the path's {param}s.
    samples: dict = field(default_factory=dict)
    names: list[str] = field(default_factory=list)
    form: bool = False
    # False: the URL starts with something only known at runtime, so its beginning may be missing.
    based: bool = True

    @property
    def is_login(self) -> bool:
        return self.method == "POST" and any(re.search(r"pass|pwd", f, re.I) for f in self.body) and not \
            re.search(r"regist|sign-?up|reset|change|forgot", self.url, re.I)

    def to_dict(self) -> dict:
        call = {"method": self.method, "url": self.url, "body": self.body, "params": self.params,
                "external": self.external, "login": self.is_login}
        extra = {"samples": self.samples, "names": self.names if any(self.names) else [], "form": self.form,
                 "base_unknown": not self.based}
        return call | {key: value for key, value in extra.items() if value}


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
    a, b = _host(url), _host(target)
    return bool(a) and site_of(a) == site_of(b)


def _host(url: str) -> str:
    try:
        return urlparse(url).hostname or ""
    except ValueError:  # "http://[" and the like, common inside libraries
        return ""


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #

# "./chunk-a1.js", "/assets/x.js", "static/chunks/12.js"; quotes are escaped inside inline JSON.
_SCRIPT = re.compile(r"""["'`]((?:\.{0,2}/)?[\w@~$()\[\]-][\w./@~$()\[\]%-]{0,190}\.m?js)(?:\?[\w=.-]*)?\\?["'`]""")


def chunk_urls(js_url: str, code: str, siblings: Iterable[str] = ()) -> list[str]:
    """Further scripts a bundle loads lazily (dynamic imports, webpack chunks).

    *siblings* are other scripts of the page; they show where "static/x.js" lives.
    """
    root = urljoin(js_url, "/")
    found: list[str] = []
    for value in dict.fromkeys(_SCRIPT.findall(code)):
        if value.startswith((".", "/")):
            found.append(urljoin(js_url, value))
        elif "/" in value:
            folder = "/" + value.split("/")[0] + "/"
            base = next((u[:u.index(folder, 8) + 1] for u in (js_url, *siblings) if folder in u[8:]), root)
            found.append(base + value)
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

    Returns (API calls per file, other path-like strings per file).
    """
    files = list(files)
    calls: dict[str, list[ApiCall]] = {url: [] for url, _ in files}
    merged: dict[tuple[str, str], ApiCall] = {}
    code_files = [(url, code) for url, code in files if len(code) < 300_000 or not _LIBRARY.search(url.rsplit("/", 1)[-1])]
    for request in Program(code_files).requests():
        url, names, based = _address(request, target)
        if not url:
            continue
        call = merged.get((request.method, url))
        if call is None:
            call = merged[(request.method, url)] = ApiCall(request.method, url, external=not same_site(url, target),
                                                           names=names, form=request.form, based=based)
            calls[request.file].append(call)
        sends_body = request.method not in ("GET", "HEAD", "WS")
        call.body = list(dict.fromkeys([*call.body, *(request.body if sends_body else ())]))
        call.params = list(dict.fromkeys([*call.params, *request.query, *(() if sends_body else request.body)]))
        for name, value in {**request.query, **request.body}.items():
            if value not in (None, ""):
                call.samples.setdefault(name, value)
    # The same call seen once with and once without its base URL.
    known = [c for c in merged.values() if c.based]
    ends = {(c.method, urlparse(c.url).path[i:]) for c in known for i, ch in enumerate(urlparse(c.url).path) if ch == "/" and i}
    for source in calls:
        calls[source] = [c for c in calls[source] if c.based or (c.method, urlparse(c.url).path) not in ends]

    target_root = "{0.scheme}://{0.netloc}".format(urlparse(target))
    used = {urlparse(c.url).path for c in merged.values()}
    paths: dict[str, set[str]] = {}
    for source, code in files:
        extra = paths[source] = set()
        for value in {m.group(2) for m in _LOOSE.finditer(code)}:
            value = re.sub(r"\$\{(?:[^{}]|\{[^{}]*\})*\}", PARAM, value)
            if value.startswith("http"):
                candidate = value if same_site(value, target) else ""
            elif _PATH.fullmatch(value) and re.search(r"[A-Za-z]{2}", value.replace(PARAM, "")):
                candidate = target_root + value
            else:
                candidate = f"{target_root}/{value}" if _BARE_API.fullmatch(value) else ""
            if candidate and not _STATIC.search(candidate) and _host(candidate) and \
                    not any(u.endswith(urlparse(candidate).path) for u in used if urlparse(candidate).path != "/"):
                extra.add(candidate)
    return calls, paths


def _address(request: Request, target: str) -> tuple[str, list[str], bool]:
    """(absolute URL with {param}s, names of the {param}s in its path, base URL known)."""
    page = urlparse(target)
    known = {"location.origin": f"{page.scheme}://{page.netloc}", "location.protocol": f"{page.scheme}:",
             "location.host": page.netloc}
    parts: list = [known.get(p.name, p) if isinstance(p, Hole) else p for p in request.url.parts]
    based = True
    while parts and isinstance(parts[0], Hole):
        parts.pop(0)
        based = False
    out, names = "", []
    for i, part in enumerate(parts):
        if isinstance(part, str):
            out += part
        elif "?" not in out and (not out.endswith("/") and i == len(parts) - 1):
            pass  # "/users" + query
        else:
            out += PARAM
            if "?" not in out:
                names.append(part.name)
    out = out.split("#")[0].strip()
    if not based:
        out = "/" + out.lstrip("/")
    if request.method == "WS":
        out = re.sub(r"^http", "ws", out)
    if out.startswith("//") and "." not in out[2:].split("/")[0]:
        out = out[1:]
    if not re.match(r"(?:https?|wss?)://|//", out):
        if re.match(r"[a-z][\w+.-]*:", out) or not re.search(r"\w", out.split("?")[0].replace(PARAM, "")):
            return "", [], False
        if not out.startswith("/"):
            if not (request.client or "/" in out) or not re.match(r"[\w@.-]", out):
                return "", [], False
            out = "/" + out
        if not (_PATH.match(out) or re.match(r"/[-@.]", out)) or _MIME.match(out):
            return "", [], False
    out = re.sub(r"[?&](?:\{param\})?$", "", out)
    out = re.sub(r"(?<!:)//+", "/", out) if not out.startswith("//") else out
    try:
        url = urljoin(target, out)
    except ValueError:
        return "", [], False
    host = _host(url)
    if not host or "[" in url or host in _DOC_HOSTS or "{" in host or re.search(r"[\s<>\"'`\\^|]", url) or _STATIC.search(url):
        return "", [], False
    return url, names, based


def collect_api_calls(items: Iterable[dict]) -> list[dict]:
    """Merge the ``api_calls`` of js_analysis and openapi results, own-site and login first."""
    merged: dict[tuple[str, str], dict] = {}
    for item in items:
        for call in item.get("api_calls") or []:
            merged.setdefault((call["method"], call["url"]), call)
    return sorted(merged.values(), key=lambda c: (c.get("external", False), not c.get("login"), c["url"], c["method"]))


def who_may_call(items: Iterable[dict]) -> dict[str, str]:
    """URL -> who got data from it, from the results of the access module."""
    return {item["url"]: item["who"] for item in items if item.get("type") == "access"}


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
