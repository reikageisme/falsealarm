import asyncio
import re
from typing import Any
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

from falsealarm.core import js_endpoints
from falsealarm.core.utils import canonical_url
from falsealarm.modules.base import BaseModule, ModuleResult

_PLACEHOLDER = re.compile(r"your|example|sample|dummy|placeholder|changeme|test|fake|x{4,}|0123456|123456789|abcdef", re.I)


def _looks_random(value: str) -> bool:
    """A generated key, not words: mixed character classes that change often."""
    digits = sum(c.isdigit() for c in value)
    if digits < 2 or len(set(value)) < 9:
        return False
    if re.fullmatch(r"[0-9a-f]{24,}|[0-9A-F]{24,}", value):
        return True
    if not (re.search(r"[a-z]", value) and re.search(r"[A-Z]", value)):
        return False
    kinds = ["d" if c.isdigit() else "u" if c.isupper() else "l" if c.islower() else "-" for c in value]
    return sum(a != b for a, b in zip(kinds, kinds[1:])) >= len(value) * 0.35


class JSAnalysisModule(BaseModule):
    name = "js_analysis"
    description = "JavaScript endpoint & secret extraction (same-origin by default)"

    # Regex patterns for common secrets/tokens
    SECRET_PATTERNS = {
        "Google API Key": r'AIza[0-9A-Za-z\-_]{35}',
        "AWS Access Key": r'AKIA[0-9A-Z]{16}',
        "AWS Secret Key": r'(?i)aws_secret_access_key["\'\s:=]+[0-9a-zA-Z/+]{40}',
        "Stripe Live Secret Key": r'sk_live_[0-9a-zA-Z]{24}',
        "Stripe Restricted Key": r'rk_live_[0-9a-zA-Z]{24}',
        "RSA Private Key": r'-----BEGIN RSA PRIVATE KEY-----',
        "EC Private Key": r'-----BEGIN EC PRIVATE KEY-----',
        "OpenSSH Private Key": r'-----BEGIN OPENSSH PRIVATE KEY-----',
        "PGP Private Key": r'-----BEGIN PGP PRIVATE KEY BLOCK-----',
        "Generic Bearer Token": r'[Bb]earer\s+[a-zA-Z0-9\-\._~\+\/]{20,}',
        "GitHub Token": r'gh[pousr]_[0-9a-zA-Z]{36}',
        "GitLab PAT": r'glpat-[0-9a-zA-Z\-_]{20}',
        "Slack Token": r'xox[baprs]-[0-9a-zA-Z-]{10,48}',
        "Slack Webhook": r'https://hooks\.slack\.com/services/[A-Za-z0-9/]+',
        "Google OAuth Token": r'ya29\.[0-9A-Za-z\-_]+',
        "Twilio Account SID": r'AC[a-z0-9]{32}',
        "SendGrid API Key": r'SG\.[a-zA-Z0-9_\-]{22}\.[a-zA-Z0-9_\-]{43}',
        "Mailgun API Key": r'key-[0-9a-zA-Z]{32}',
        "Heroku API Key": r'(?i)heroku[a-z0-9_ .\-,]{0,25}[\'"][0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}[\'"]',
        "npm Token": r'npm_[0-9a-zA-Z]{36}',
        "JWT Token": r'eyJ[a-zA-Z0-9]{10,}\.eyJ[a-zA-Z0-9]{10,}\.[a-zA-Z0-9_\-]+',
        "Generic API Key Assignment": r'(?i)(?:api[_-]?key|secret|token|passwd|password)["\'`\s:=]{1,4}[0-9a-zA-Z\-_]{16,45}["\'`]',
    }

    GENERIC = "Generic API Key Assignment"

    # Lazily loaded chunks are followed, within reason.
    MAX_JS_FILES = 800
    MAX_JS_BYTES = 12_000_000  # main bundles of 5 MB are common

    async def run(self, target: str) -> ModuleResult:
        self._start_timer()
        results: list[dict[str, Any]] = []
        stats = {"js_files_analyzed": 0, "secrets_found": 0, "endpoints_extracted": 0}

        if not target.startswith("http"):
            target = f"http://{target}"

        try:
            # 1. Fetch main page to extract JS links
            response = await self.engine.get(target)
            if response.get("error"):
                return self._make_result(target, results, stats)

            html_body = response.get("body", "")
            files: dict[str, str] = {}
            inline = self._extract_inline_scripts(html_body)
            if inline:
                files[target] = inline
            queue = self._extract_js_urls(html_body, target)

            if not queue and not files:
                self.logger.debug("No JavaScript found on the target.")
                return self._make_result(target, results, stats)

            # 2. Download the scripts, then the chunks they load lazily. In a
            # single-page app most of the API client code lives in those chunks.
            first = list(queue)
            queue += [c for c in js_endpoints.chunk_urls(target, html_body, first)
                      if c not in queue and self._same_origin(c, target)]
            seen = set(queue)
            while queue:
                bodies = await asyncio.gather(*(self._fetch_js(url) for url in queue))
                batch = {url: code for url, code in zip(queue, bodies) if code}
                files.update(batch)
                queue = []
                for js_url, code in batch.items():
                    for chunk in js_endpoints.chunk_urls(js_url, code, first):
                        if chunk not in seen and len(seen) < self.MAX_JS_FILES and self._same_origin(chunk, target):
                            seen.add(chunk)
                            queue.append(chunk)
            stats["js_files_analyzed"] = len(files)

            self.logger.info(f"Reading {len(files)} JavaScript file{'s' if len(files) != 1 else ''} "
                             f"({sum(map(len, files.values())) / 1e6:.1f} MB)...")
            # 3. Analyse all files together; CPU-bound, so off the event loop.
            calls, paths = await asyncio.to_thread(js_endpoints.extract, list(files.items()), target)
            for source, code in files.items():
                secrets = self._secrets(code)
                stats["secrets_found"] += len(secrets)
                endpoints = {canonical_url(c.url) for c in calls[source] if not c.external}
                endpoints |= {canonical_url(u) for u in paths[source]}
                if secrets or endpoints or calls[source]:
                    results.append({
                        "type": "js_analysis",
                        "source": source,
                        "secrets": secrets,
                        "endpoints": sorted(endpoints),
                        "api_calls": [c.to_dict() for c in calls[source]],
                    })
            stats["api_calls"] = len({(c.method, c.url) for found in calls.values() for c in found})

            stats["endpoints_extracted"] = len({
                endpoint
                for item in results
                for endpoint in item.get("endpoints", [])
            })

        except Exception as e:
            self.logger.error(f"JS Analysis failed: {e}")

        return self._make_result(target, results, stats)

    @classmethod
    def _secrets(cls, code: str) -> list[dict[str, str]]:
        found = []
        for name, pattern in cls.SECRET_PATTERNS.items():
            for value in dict.fromkeys(re.findall(pattern, code)):
                if _PLACEHOLDER.search(value):
                    continue
                if name == cls.GENERIC and not _looks_random(re.split(r"[\"'`]", value.rstrip("\"'`"))[-1]):
                    continue  # secret:"Two-factor authentication"
                found.append({"type": name, "value": value})
        return found

    async def _fetch_js(self, url: str) -> str:
        try:
            res = await self.engine.get(url, max_body=self.MAX_JS_BYTES)
        except Exception as e:
            self.logger.debug(f"Failed to fetch {url}: {e}")
            return ""
        body = res.get("body") or ""
        # A single-page app answers unknown paths with its HTML shell.
        if res.get("error") or res.get("status") != 200 or body.lstrip()[:1] == "<":
            return ""
        return body

    @staticmethod
    def _extract_inline_scripts(html: str) -> str:
        soup = BeautifulSoup(html, "html.parser")
        return "\n;".join(tag.get_text() for tag in soup.find_all("script", src=False) if tag.get_text().strip())

    def _extract_js_urls(self, html: str, base_url: str) -> list[str]:
        """Extract all external JavaScript URLs from HTML."""
        try:
            soup = BeautifulSoup(html, 'html.parser')
            script_tags = soup.find_all('script', src=True)
            urls = []
            preloads = soup.find_all('link', rel='modulepreload', href=True)
            for src in [str(t['src']) for t in script_tags] + [str(t['href']) for t in preloads]:
                full_url = urljoin(base_url, src)
                if self.config.include_third_party_js or self._same_origin(full_url, base_url):
                    urls.append(canonical_url(full_url))
            # Remove duplicates
            return list(dict.fromkeys(urls))
        except Exception:
            return []

    @staticmethod
    def _same_origin(candidate: str, target: str) -> bool:
        candidate_host = (urlparse(candidate).hostname or "").lower()
        target_host = (urlparse(target).hostname or "").lower()
        return bool(candidate_host and candidate_host == target_host)
