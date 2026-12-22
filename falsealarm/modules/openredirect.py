import asyncio
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

from falsealarm.modules.base import BaseModule, ModuleResult

# Canary the target should never legitimately redirect to.
CANARY_HOST = "falsealarm-oob.example.net"
# The later forms get past checks that only look for "http" or a leading slash.
PAYLOADS = (f"https://{CANARY_HOST}/", f"//{CANARY_HOST}/", f"/\\{CANARY_HOST}/")

# Common parameter names abused for open redirects.
REDIRECT_PARAMS = [
    "next", "url", "redirect", "redirect_uri", "redirect_url", "return",
    "returnUrl", "return_url", "dest", "destination", "continue", "r", "u",
    "target", "rurl", "goto", "out", "view", "to", "callback",
]
KNOWN = {name.lower() for name in REDIRECT_PARAMS}


class OpenRedirectModule(BaseModule):
    name = "openredirect"
    description = "Open-redirect probing on common redirect parameters"

    async def run(self, target: str) -> ModuleResult:
        self._start_timer()
        results: list[dict[str, Any]] = []
        stats = {"params_tested": 0, "vulnerable": 0}

        if not target.startswith("http"):
            target = f"http://{target}"

        parsed = urlparse(target)
        existing = dict(parse_qsl(parsed.query, keep_blank_values=True))

        # With parameters in the URL, test the ones that carry a destination;
        # on a bare page, try the usual names.
        likely = [k for k, v in existing.items()
                  if k.lower() in KNOWN or re.match(r"https?:|/|[\w-]+\.\w{2,}/", v)]
        candidates = likely if existing else REDIRECT_PARAMS

        async def test_param(param: str) -> None:
            stats["params_tested"] += 1
            for payload in PAYLOADS:
                query = urlencode({**existing, param: payload})
                test_url = urlunparse(parsed._replace(query=query))
                resp = await self.engine.get(test_url, allow_redirects=False)
                status = resp.get("status", 0)
                if resp.get("error") or status not in (301, 302, 303, 307, 308):
                    return  # this parameter does not drive a redirect
                location = next((v for k, v in resp.get("headers", {}).items() if k.lower() == "location"), "")
                # Browsers read a backslash as a slash: /\\host is //host.
                if urlparse(urljoin(target, location.strip().replace("\\", "/"))).hostname != CANARY_HOST:
                    continue
                results.append({"type": "open_redirect", "url": test_url, "parameter": param, "status": status,
                                "location": location})
                stats["vulnerable"] += 1
                self.logger.success(f"Open redirect via '{param}' at {test_url} -> {location}")
                return

        await asyncio.gather(*(test_param(p) for p in candidates))
        return self._make_result(target, results, stats)
