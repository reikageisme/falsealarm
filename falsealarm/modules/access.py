"""
access — who may call the API?

Takes the GET endpoints js_analysis and openapi found, asks for them without a
login and as each account the user supplied, and compares the answers:

* data that needs a login in the app but not in the API,
* one account reading another account's objects (IDOR / BOLA),
* admin endpoints that answer an ordinary account.

Only GET requests are sent. A finding needs JSON data that repeats, and that an
address which cannot exist does not return as well. Values never enter a report;
it names the fields.
"""

from __future__ import annotations

import asyncio
import json
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, urlparse

from falsealarm.core.findings import access_finding
from falsealarm.core.injection.requests import curl
from falsealarm.core.js_endpoints import PARAM
from falsealarm.core.utils import changes_state
from falsealarm.modules.base import BaseModule, ModuleResult

ANONYMOUS, USER, USER2 = "anonymous", "user", "user2"

_ID = re.compile(r"^(?:_?id|uuid|guid|slug|key|code|handle|number)$", re.I)
_REFERENCE = re.compile(r"^(\w+?)(?:_id|Id|ID|_uuid|Uuid)$")
_SECRET = re.compile(r"^(?:.*[_-])?(?:pass(?:word|wd)?(?:[_-]?hash)?|passwordHash|hashed[_-]?password|secret|client[_-]?secret|"
                     r"clientSecret|api[_-]?key|private[_-]?key|privateKey|access[_-]?token|refresh[_-]?token|"
                     r"reset[_-]?token|resetToken|otp|totp[_-]?secret|mfaSecret|session[_-]?token)$", re.I)
_PERSONAL = re.compile(r"^(?:.*[_-])?(?:e-?mail(?:[_-]?address)?|phone(?:[_-]?number)?|mobile|address(?:[_-]?line\d?)?|street|"
                       r"birth(?:day|date|[_-]?date)?|dob|date[_-]?of[_-]?birth|ssn|passport|national[_-]?id|cccd|cmnd|iban|"
                       r"tax[_-]?id|salary|card[_-]?number|bank[_-]?account|full[_-]?name)$", re.I)
_ADMIN = re.compile(r"/(?:admin|administrator|backoffice|back-office|superuser|internal|management)(?:/|$)", re.I)
_SELF = re.compile(r"/(?:me|self|profile|account|whoami|current[_-]?user|user[_-]?info|session)$", re.I)
_VOLATILE = re.compile(r"time|date|_at$|At$|count|views|token|nonce|request_?id", re.I)
_LIMIT = 150  # endpoints per site


@dataclass
class Answer:
    status: int
    data: Any = None       # parsed JSON, None if there is none
    body: str = ""

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300 and self.data not in (None, [], {}, "", False) and not _is_refusal(self.data)


@dataclass
class Endpoint:
    call: dict
    urls: list[str] = field(default_factory=list)          # with real values filled in
    answers: dict[tuple[str, str], Answer] = field(default_factory=dict)  # (identity, url)

    @property
    def path(self) -> str:
        return urlparse(self.call["url"]).path


class AccessModule(BaseModule):
    name = "access"
    description = "Broken access control: API data without login, or of another account"

    async def run(self, target: str) -> ModuleResult:
        self._start_timer()
        if not target.startswith("http"):
            target = f"http://{target}"
        calls = vars(self.engine).get("api_endpoints", {}).get(target.rstrip("/"), [])
        self.endpoints = [Endpoint(c) for c in calls if self._usable(c)][:_LIMIT]
        if not self.endpoints:
            return self._make_result(target, [], {"endpoints": 0})
        self.identities = [ANONYMOUS]
        if self.engine.has_identity(USER):
            self.identities.append(USER)
        if self.engine.has_identity(USER2):
            self.identities.append(USER2)
        self.main = USER if USER in self.identities else ANONYMOUS
        self.logger.info(f"Checking who may call {len(self.endpoints)} API endpoints ({', '.join(self.identities)})...")

        await self._find_base(target)
        self.seen: dict[str, dict[str, set[str]]] = {i: {} for i in self.identities}  # identity -> kind -> ids
        await self._collect(target)
        results = await self._judge()
        return self._make_result(target, results, {
            "endpoints": len(self.endpoints), "open": sum(1 for r in results if r.get("who") == "open"),
            "vulnerable": sum(1 for r in results if r["type"] == "access_finding"),
        })

    def _usable(self, call: dict) -> bool:
        return call["method"] == "GET" and not call.get("external") and not changes_state(call["url"])

    async def _ask(self, identity: str, url: str) -> Answer:
        response = await self.engine.request("GET", url, identity=identity, allow_redirects=False,
                                             headers={"Accept": "application/json"})
        body = response.get("body") or ""
        try:
            data = json.loads(body) if body.lstrip()[:1] in ("{", "[") else None
        except ValueError:
            data = None
        return Answer(response.get("status") or 0, data, body)

    # -- where the API lives -------------------------------------------------- #
    async def _find_base(self, target: str) -> None:
        """Complete URLs whose beginning is only decided at runtime.

        The code says "/users"; the browser asks for "/api/users". Prefixes the
        site is known to use are tried on a few endpoints.
        """
        unsure = [e for e in self.endpoints if e.call.get("base_unknown")]
        plain = [e for e in unsure if PARAM not in e.call["url"]][:4]
        if not plain:
            return
        root = "{0.scheme}://{0.netloc}".format(urlparse(target))
        prefixes = [""]
        for call in vars(self.engine).get("api_endpoints", {}).get(target.rstrip("/"), []):
            m = re.match(r"((?:/[\w.-]+){0,2}?/(?:api|rest|v\d+)(?:/v\d+)?)/", urlparse(call["url"]).path)
            if m and not call.get("base_unknown"):
                prefixes.append(m.group(1))
        prefixes += ["/api", "/api/v1", "/rest", "/v1", "/api/v2"]
        best, score = "", 0
        for prefix in list(dict.fromkeys(prefixes))[:8]:
            nothing = await self._ask(self.main, f"{root}{prefix}/fa-{'0' * 8}")
            hits = 0
            for endpoint in plain:
                answer = await self._ask(self.main, root + prefix + _tail(endpoint.call["url"]))
                exists = answer.data is not None and answer.status not in (404, 405) or answer.status in (401, 403)
                hits += exists and (answer.status, answer.body) != (nothing.status, nothing.body) and \
                    not (nothing.status == answer.status in (401, 403))
            if hits > score:
                best, score = prefix, hits
            if hits == len(plain):
                break
        if best:
            self.logger.info(f"The API answers below {best}")
            for call in vars(self.engine)["api_endpoints"][target.rstrip("/")]:
                if call.get("base_unknown") and not call.get("external"):
                    call["url"] = root + best + _tail(call["url"])
                    call.pop("base_unknown")

    # -- real addresses --------------------------------------------------------- #
    async def _collect(self, target: str) -> None:
        """Ask for everything, using ids from earlier answers to fill the holes."""
        waiting = list(self.endpoints)
        for _ in range(4):
            ready = []
            for endpoint in waiting:
                endpoint.urls = self._fill(endpoint)
                if endpoint.urls:
                    ready.append(endpoint)
            if not ready:
                break
            waiting = [e for e in waiting if e not in ready]
            await asyncio.gather(*(self._visit(e) for e in ready))
        for endpoint in self.endpoints:
            if endpoint.urls and PARAM in endpoint.path:  # the injection checks start from an object that exists
                endpoint.call["values"] = endpoint.values  # type: ignore[attr-defined]

    async def _visit(self, endpoint: Endpoint) -> None:
        for url in endpoint.urls:
            for identity in self.identities:
                answer = endpoint.answers[(identity, url)] = await self._ask(identity, url)
                if answer.ok:
                    self._remember(identity, urlparse(url).path, answer.data)

    def _remember(self, identity: str, path: str, data: Any) -> None:
        """Note the ids an identity was shown, by the kind of object they belong to."""
        seen = self.seen[identity]
        segments = [s for s in path.split("/") if s]
        kind = _singular(segments[-1]) if segments else ""
        if _SELF.search(path):
            kind = "user"
        for item, top in _objects(data):
            for key, value in item.items():
                if isinstance(value, bool) or not isinstance(value, (str, int)) or not 0 < len(str(value)) < 80:
                    continue
                if _ID.match(key) and top:
                    bucket = seen.setdefault(kind, set())
                elif m := _REFERENCE.match(key):
                    bucket = seen.setdefault(_singular(m.group(1)), set())
                else:
                    continue
                if len(bucket) < 200 and re.fullmatch(r"[\w.@:-]+", str(value)):
                    bucket.add(str(value))

    def _fill(self, endpoint: Endpoint) -> list[str]:
        url = endpoint.call["url"]
        if PARAM not in url:
            return [url]
        head, _, query = url.partition("?")
        names = endpoint.call.get("names") or []
        pieces = head.split(PARAM)
        built, values = pieces[0], []
        # The last hole is the interesting one: prefer an object only the main account has.
        for i, piece in enumerate(pieces[1:]):
            before = [s for s in pieces[i].split("/") if s]
            kinds = [_singular(before[-1])] if before else []
            name = names[i] if i < len(names) else ""
            if m := _REFERENCE.match(name):
                kinds.insert(0, _singular(m.group(1)))
            kinds += [{"account": "user", "profile": "user", "member": "user", "customer": "user"}.get(k, "") for k in kinds]
            mine: list[str] = []
            for kind in filter(None, kinds):
                own = self.seen[self.main].get(kind, set())
                others = self.seen.get(USER2, {}).get(kind, set())
                mine = sorted(own - others, key=str) + sorted(own & others, key=str)
                if mine:
                    break
            if not mine:
                return []
            values.append(mine[0])
            built += quote(mine[0], safe="") + piece
        endpoint.values = values  # type: ignore[attr-defined]
        return [built + ("?" + query if query and PARAM not in query else "")]

    # -- judging ------------------------------------------------------------------ #
    async def _judge(self) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for endpoint in self.endpoints:
            for url in endpoint.urls:
                answers = {i: endpoint.answers[(i, url)] for i in self.identities if (i, url) in endpoint.answers}
                if not answers:
                    continue
                results.append({"type": "access", "method": "GET", "url": endpoint.call["url"], "asked": url,
                                **{i: a.status for i, a in answers.items()},
                                "who": self._who(answers)})
                finding = await self._without_login(endpoint, url, answers) or await self._other_account(endpoint, url, answers)
                if finding:
                    item = {"type": "access_finding", "url": endpoint.call["url"], "asked": url, **finding}
                    self.logger.record(self.name, item)
                    self.logger.finding(access_finding(item))
                    results.append(item)
        return results

    @staticmethod
    def _who(answers: dict[str, Answer]) -> str:
        """Who got data, in a few words."""
        if answers[ANONYMOUS].ok:
            return "open"
        main, second = answers.get(USER), answers.get(USER2)
        if main and main.ok:
            return "login" if second is None else "both accounts" if second.ok else "first account only"
        if second and second.ok:
            return "second account only"
        status = (main or answers[ANONYMOUS]).status
        return "login" if status in (401, 403) else f"HTTP {status}"

    async def _repeats(self, identity: str, url: str, first: Answer) -> bool:
        """The same data again, and not for an address that cannot exist."""
        again = await self._ask(identity, url)
        if not again.ok or not _same(first.data, again.data):
            return False
        parsed = urlparse(url)
        parent = parsed.path.rstrip("/").rsplit("/", 1)[0]
        nothing = await self._ask(identity, parsed._replace(path=f"{parent}/fa-00000000", query="").geturl())
        return not (nothing.ok and _same(first.data, nothing.data))

    async def _without_login(self, endpoint: Endpoint, url: str, answers: dict[str, Answer]) -> dict | None:
        answer = answers[ANONYMOUS]
        if not answer.ok:
            return None
        secrets, personal, people = _sensitive(answer.data)
        if not secrets and not (personal and people >= 2):
            return None
        if not await self._repeats(ANONYMOUS, url, answer):
            return None
        what = "secrets" if secrets else "personal data"
        fields = sorted(secrets or personal)
        return {
            "issue": "no-login", "severity": "high" if secrets or len(personal) > 1 else "medium",
            "title": f"API returns {what} without login",
            "evidence": [f"fields: {', '.join(fields[:8])}", f"{people} record{'s' if people != 1 else ''}"],
            "curl": curl(url),
        }

    async def _other_account(self, endpoint: Endpoint, url: str, answers: dict[str, Answer]) -> dict | None:
        mine, theirs, nobody = answers.get(USER), answers.get(USER2), answers[ANONYMOUS]
        if not mine or not theirs or not mine.ok or not theirs.ok or nobody.ok or not _same(mine.data, theirs.data):
            return None
        example = curl(url, headers={"Cookie or Authorization": "<second account>"})
        if PARAM in endpoint.path and (values := getattr(endpoint, "values", None)):
            before = [s for s in endpoint.path.split(PARAM)[-2].split("/") if s]
            kind = _singular(before[-1]) if before else ""
            # Shared objects appear in both accounts' lists. So do public profiles, unless they show private fields.
            listed = self._listed(USER2, kind)
            secrets, personal, _ = _sensitive(theirs.data)
            if values[-1] in listed or values[-1] not in self._listed(USER, kind) or \
                    (kind in _PEOPLE and not secrets and not personal):
                return None
            if not await self._repeats(USER2, url, theirs):
                return None
            return {
                "issue": "other-account", "severity": "high" if secrets or personal else "medium", "title": "One account can read another account's data",
                "evidence": [f"{kind or 'object'} {values[-1]} belongs to the first account and is not in the second one's list",
                             "both get the same answer, without login it is refused"],
                "curl": example,
            }
        if _ADMIN.search(endpoint.path) and await self._repeats(USER2, url, theirs):
            return {
                "issue": "admin", "severity": "medium", "title": "Admin endpoint answers the second account",
                "evidence": [f"HTTP {theirs.status}, same data as the first account"], "curl": example,
            }
        return None

    def _listed(self, identity: str, kind: str) -> set[str]:
        """Ids of *kind* that appear in answers to addresses without an id in them."""
        found: dict[str, set[str]] = {}
        keep, self.seen = self.seen, {identity: found}
        for endpoint in self.endpoints:
            if PARAM in endpoint.path:
                continue
            for (who, url), answer in endpoint.answers.items():
                if who == identity and answer.ok:
                    self._remember(identity, urlparse(url).path, answer.data)
        self.seen = keep
        return found.get(kind, set()) | (found.get("user", set()) if kind in _PEOPLE else set())


_PEOPLE = {"user", "account", "profile", "member", "customer"}


def _tail(url: str) -> str:
    parsed = urlparse(url)
    return parsed.path + (f"?{parsed.query}" if parsed.query else "")


def _singular(word: str) -> str:
    word = re.sub(r"[^a-z0-9]", "", word.lower())
    if word.endswith("ies") and len(word) > 4:
        return word[:-3] + "y"
    if word.endswith(("sses", "xes", "ches", "shes")):
        return word[:-2]
    return word[:-1] if word.endswith("s") and not word.endswith(("ss", "us")) and len(word) > 2 else word


def _objects(data: Any, depth: int = 0) -> list[tuple[dict, bool]]:
    """Dicts in an answer; True for the ones the answer is about, not nested in them."""
    if isinstance(data, list):
        return [pair for item in data[:100] for pair in _objects(item, depth)]
    if not isinstance(data, dict) or depth > 3:
        return []
    # {"data": [...], "total": 3} is an envelope, not an object.
    envelope = not any(_ID.match(k) for k in data) and any(isinstance(v, (list, dict)) for v in data.values())
    out = [] if envelope else [(data, depth == 0)]
    for value in data.values():
        if isinstance(value, (dict, list)):
            nested = _objects(value, 0 if envelope and depth == 0 else depth + 1)
            out += nested if envelope else [(item, False) for item, _ in nested]
    return out


def _is_refusal(data: Any) -> bool:
    """{"error": "unauthorized"} with status 200."""
    if not isinstance(data, dict):
        return False
    if data.get("success") is False or data.get("ok") is False or data.get("authenticated") is False:
        return True
    return bool(data.get("error") or data.get("errors")) and not data.get("data")


def _sensitive(data: Any) -> tuple[set[str], set[str], int]:
    """(names of secret fields, names of personal fields, records that have them)."""
    secrets, personal, records = set(), set(), 0
    for item, _ in _objects(data):
        found = False
        for key, value in item.items():
            if not isinstance(value, str) or not value.strip() or set(value) <= set("*•xX.- "):
                continue  # empty, a number or a flag, or masked
            if _SECRET.match(key) and len(value) >= 8 and " " not in value and not value.startswith("http"):
                secrets.add(key)
                found = True
            elif _PERSONAL.match(key) and not ("mail" in key.lower() and "@" not in value):
                personal.add(key)
                found = True
        records += found
    return secrets, personal, records


def _flat(data: Any, path: str = "") -> dict[str, Any]:
    if isinstance(data, dict):
        return {k: v for key, value in data.items() if not _VOLATILE.search(str(key))
                for k, v in _flat(value, f"{path}.{key}").items()}
    if isinstance(data, list):
        return {k: v for i, value in enumerate(data[:50]) for k, v in _flat(value, f"{path}[{i}]").items()}
    return {path: data}


def _same(a: Any, b: Any) -> bool:
    """Equal except for timestamps and the like."""
    one, two = _flat(a), _flat(b)
    keys = set(one) | set(two)
    return bool(keys) and sum(one.get(k) == two.get(k) and k in one and k in two for k in keys) / len(keys) >= 0.9



