import json
import re
from typing import Any

from falsealarm.core.utils import get_data_path
from falsealarm.modules.base import BaseModule, ModuleResult


class TechDetectModule(BaseModule):
    name = "tech"
    description = "Technology Detection (CMS, WAF, Frameworks) via signatures"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.signatures = self._load_signatures()

    def _load_signatures(self) -> dict:
        try:
            path = get_data_path("tech_signatures.json")
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
                return data.get("technologies", {})
        except Exception as e:
            self.logger.error(f"Failed to load tech signatures: {e}")
            return {}

    def detect(self, response: dict) -> list[str]:
        """Names of the technologies one response gives away."""
        headers = {k.lower(): v.lower() for k, v in (response.get("headers") or {}).items()}
        cookies = [c.lower() for c in response.get("cookies") or []]
        body = (response.get("body") or "").lower()

        def matches(tech: dict) -> bool:
            if any(n.lower() in headers and v.lower() in headers[n.lower()]
                   for n, v in tech.get("headers", {}).items()):
                return True
            # Whole names (or a prefix up to "_"): "session" must not match PHPSESSID.
            if any(c == k.lower() or c.startswith(k.lower() + "_") for k in tech.get("cookies", []) for c in cookies):
                return True
            if any(sig.lower() in body for sig in tech.get("html", [])):
                return True
            return any(
                re.search(rf"""<meta[^>]*name=["']{name}["'][^>]*content=["'][^"']*{value}""", body, re.I)
                for name, value in tech.get("meta", {}).items()
            )

        return [name for name, tech in self.signatures.items() if matches(tech)]

    def template_tags(self, response: dict) -> set[str]:
        """Nuclei tags for the technologies found in *response*."""
        return {tag for name in self.detect(response) for tag in self.signatures[name].get("tags", [])}

    async def run(self, target: str) -> ModuleResult:
        self._start_timer()
        results: list[dict[str, Any]] = []
        stats = {"technologies_found": 0}

        if not target.startswith("http"):
            target = f"http://{target}"

        try:
            response = await self.engine.get(target)
            if response.get("error"):
                return self._make_result(target, results, stats)

            detected = [
                {"name": name, "category": self.signatures[name].get("category", "Unknown")}
                for name in self.detect(response)
            ]
            stats["technologies_found"] = len(detected)

            if detected:
                results.append({
                    "type": "technology_stack",
                    "target": target,
                    "technologies": detected
                })

        except Exception as e:
            self.logger.debug(f"Tech detection failed: {e}")

        return self._make_result(target, results, stats)
