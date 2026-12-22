"""xss — reflected cross-site scripting detection on URL parameters and GET forms."""

from __future__ import annotations

from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from falsealarm.core.injection.forms import form_url, untested_forms
from falsealarm.core.injection.xss import detect_reflected_xss
from falsealarm.modules.base import BaseModule, ModuleResult


class XSSModule(BaseModule):
    name = "xss"
    description = "Reflected XSS detection, proven on the parsed page"

    async def run(self, target: str) -> ModuleResult:
        self._start_timer()
        results: list[dict[str, Any]] = []
        stats = {"params_tested": 0, "vulnerable": 0}
        if not target.startswith("http"):
            target = f"http://{target}"

        urls = [target]
        page = await self.engine.get(target)
        for form in untested_forms(self.engine, self.name, target, page.get("body") or ""):
            if form.method == "get":
                urls.append(form_url(target, form))

        for url in dict.fromkeys(urls):
            parsed = urlparse(url)
            params = parse_qsl(parsed.query, keep_blank_values=True)
            for name in dict.fromkeys(k for k, _ in params):
                stats["params_tested"] += 1

                async def send(payload: str, _name=name, _params=params, _url=parsed) -> dict:
                    query = urlencode([(k, payload if k == _name else v) for k, v in _params])
                    return await self.engine.get(urlunparse(_url._replace(query=query)))

                found = await detect_reflected_xss(send)
                if found:
                    found.parameter = name
                    found.extra["url"] = urlunparse(parsed._replace(query="", fragment=""))
                    stats["vulnerable"] += 1
                    self.logger.finding_hook(found)
                    results.append(found.to_dict())
        return self._make_result(target, results, stats)
