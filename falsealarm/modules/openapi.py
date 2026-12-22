"""
openapi — find the API description a site publishes and list its endpoints.

Endpoints go to the injection checks the same way as those js_analysis finds.
``--openapi FILE_OR_URL`` reads a given document instead of looking for one.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from urllib.parse import urljoin

from falsealarm.core.openapi import api_calls, load_spec
from falsealarm.modules.base import BaseModule, ModuleResult

PATHS = [
    "/openapi.json", "/openapi.yaml", "/swagger.json", "/swagger.yaml", "/swagger/v1/swagger.json",
    "/v3/api-docs", "/v2/api-docs", "/api-docs", "/api-json", "/api/docs-json", "/docs-json",
    "/api/openapi.json", "/api/swagger.json", "/api/v1/openapi.json", "/api-docs/swagger.json", "/api/schema/?format=json",
]


class OpenAPIModule(BaseModule):
    name = "openapi"
    description = "Find OpenAPI/Swagger documents and list the endpoints in them"

    async def run(self, target: str) -> ModuleResult:
        self._start_timer()
        if not target.startswith("http"):
            target = f"http://{target}"
        given = getattr(self.config, "openapi", None)
        found: list[tuple[str, str]] = []
        if given and not given.startswith(("http://", "https://")):
            try:
                found.append((target, Path(given).expanduser().read_text(encoding="utf-8")))
            except OSError as e:
                self.logger.error(f"Could not read {given}: {e}")
        else:
            urls = [given] if given else [urljoin(target, path) for path in PATHS]
            for url, page in zip(urls, await asyncio.gather(*(self.engine.get(u) for u in urls))):
                if page.get("status") == 200:
                    found.append((url, page.get("body") or ""))

        for source, text in found:
            doc = load_spec(text)
            if doc:
                calls = api_calls(doc, source, target)
                info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
                self.logger.success(f"API description with {len(calls)} operations: {given or source}")
                return self._make_result(target, [{
                    "type": "openapi", "url": given or source, "title": str(info.get("title") or ""),
                    "public": not given, "api_calls": calls,
                }], {"operations": len(calls)})
        if given:
            self.logger.warning(f"{given} is not an OpenAPI or Swagger document")
        return self._make_result(target, [], {"operations": 0})
