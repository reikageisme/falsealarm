"""
crawl — follow the site's own links to find pages, parameters and forms.

Every other module tests what it is pointed at; this one finds what to point
them at. It only sends GET requests to the target host, stays inside --scope,
and never follows links that look like they change state (log out, delete, ...).
"""

from __future__ import annotations

import asyncio
import html
import re
from collections import Counter
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlparse

from bs4 import BeautifulSoup

from falsealarm.core.injection.forms import form_url, parse_forms
from falsealarm.core.scope import ScopeGuard
from falsealarm.core.utils import canonical_url, changes_state
from falsealarm.modules.base import BaseModule, ModuleResult

STATIC = re.compile(r"\.(?:png|jpe?g|gif|svg|webp|avif|ico|css|js|mjs|map|woff2?|ttf|eot|mp[34]|webm|avi|mov|zip|rar|7z|"
                    r"gz|tar|exe|dmg|apk|iso|pdf|docx?|xlsx?|pptx?)$", re.I)


def shape(url: str) -> str:
    """/item/12?id=3&p=1 -> /item/N?id&p: pages that differ only in data."""
    parsed = urlparse(url)
    path = re.sub(r"(?<=/)(?:\d+|[0-9a-f]{12,}|[0-9a-f-]{36})(?=/|$)", "N", parsed.path, flags=re.I)
    return f"{path}?{'&'.join(sorted({k for k, _ in parse_qsl(parsed.query, keep_blank_values=True)}))}"


class CrawlModule(BaseModule):
    name = "crawl"
    description = "Crawl the site for pages, parameters and forms (GET only)"

    MAX_DEPTH = 4
    PER_SHAPE = 3  # /item/1, /item/2, /item/3 are enough of the same page

    async def run(self, target: str) -> ModuleResult:
        self._start_timer()
        if not target.startswith("http"):
            target = f"http://{target}"
        limit = max(1, int(getattr(self.config, "crawl_pages", 100) or 100))
        scope = ScopeGuard(getattr(self.config, "scope", None), getattr(self.config, "exclude_scope", None))
        origin = urlparse(canonical_url(target)).netloc

        results: list[dict[str, Any]] = []
        stats = {"pages": 0, "with_parameters": 0, "forms": 0, "skipped_state_changing": 0}
        seen: set[str] = set()
        skipped: set[str] = set()
        shapes: Counter = Counter()
        forms: set[tuple] = set()

        def admit(url: str) -> str:
            url = canonical_url(url)
            parsed = urlparse(url)
            if parsed.scheme not in ("http", "https") or parsed.netloc != origin or url in seen or not scope.allows(url):
                return ""
            if STATIC.search(parsed.path):
                return ""
            if changes_state(url):
                skipped.add(url)
                return ""
            if shapes[shape(url)] >= self.PER_SHAPE:
                return ""
            seen.add(url)
            shapes[shape(url)] += 1
            return url

        level = [canonical_url(target)]
        seen.add(level[0])
        shapes[shape(level[0])] += 1
        level += [url for url in map(admit, await self._published(target)) if url]
        self.logger.info(f"Crawling {target} (up to {limit} pages)...")
        self.logger.task("pages", limit)

        for depth in range(self.MAX_DEPTH + 1):
            level = level[: limit - stats["pages"]]
            if not level:
                break
            pages = await asyncio.gather(*(self.engine.get(url) for url in level))
            stats["pages"] += len(level)
            self.logger.advance(len(level))
            following: list[str] = []
            for url, page in zip(level, pages):
                if page.get("error"):
                    continue
                final = page.get("redirect_url") or url
                if urlparse(canonical_url(final)).netloc != origin:
                    continue
                status = page.get("status")
                if status != 404:
                    names = list(dict.fromkeys(k for k, _ in parse_qsl(urlparse(url).query, keep_blank_values=True)))
                    results.append({"type": "page", "url": url, "status": status, "title": page.get("title") or "",
                                    "params": names})
                body = page.get("body") or ""
                if "<" not in body:
                    continue
                for form in parse_forms(body):
                    action = urljoin(final, form.action) if form.action else final
                    key = (form.method, action, tuple(sorted(form.fields)))
                    if key in forms or urlparse(canonical_url(action)).netloc != origin or not scope.allows(action):
                        continue
                    forms.add(key)
                    results.append({"type": "form", "url": action, "page": final, "method": form.method.upper(),
                                    "params": list(form.fields), "login": form.is_login})
                    if form.method == "get" and form.fields:
                        following.append(admit(form_url(final, form)))
                following.extend(admit(link) for link in self._links(body, final))
            level = [url for url in dict.fromkeys(following) if url]

        stats["with_parameters"] = len({shape(r["url"]) for r in results if r["type"] == "page" and r["params"]})
        stats["forms"] = len(forms)
        stats["skipped_state_changing"] = len(skipped)
        return self._make_result(target, results, stats)

    async def _published(self, target: str) -> list[str]:
        """Pages named in robots.txt and the sitemap; often not linked anywhere."""
        robots = await self.engine.get(urljoin(target, "/robots.txt"))
        text = robots.get("body") or "" if robots.get("status") == 200 else ""
        if "<html" in text[:500].lower():  # a catch-all page, not robots.txt
            text = ""
        paths = [m.strip() for m in re.findall(r"^\s*(?:dis)?allow\s*:\s*(/[^\s#*$]*)\s*(?:#.*)?$", text, re.I | re.M)]
        maps = re.findall(r"^\s*sitemap\s*:\s*(\S+)", text, re.I | re.M)[:3] or ["/sitemap.xml"]
        pages = [urljoin(target, path) for path in paths if len(path) > 1]
        for url in maps:
            url = urljoin(target, url)
            if urlparse(url).netloc == urlparse(target).netloc:
                sitemap = await self.engine.get(url)
                pages += [html.unescape(u) for u in re.findall(r"<loc>\s*([^<\s]+)", sitemap.get("body") or "")[:200]]
        return pages

    @staticmethod
    def _links(body: str, base: str) -> list[str]:
        soup = BeautifulSoup(body, "html.parser")
        base_tag = soup.find("base", href=True)
        if base_tag:
            base = urljoin(base, str(base_tag["href"]))
        links = []
        for tag, attribute in (("a", "href"), ("area", "href"), ("iframe", "src"), ("frame", "src")):
            for element in soup.find_all(tag, attrs={attribute: True}):
                try:
                    links.append(urljoin(base, str(element[attribute]).strip()))
                except ValueError:  # e.g. "http://[broken"
                    continue
        return links


def injection_targets(items: list[dict]) -> list[str]:
    """Crawled URLs worth testing: one per set of parameters, plus login pages."""
    chosen: dict[str, str] = {}
    for item in items:
        if item.get("type") == "page" and item.get("params") and item.get("status") != 404:
            chosen.setdefault(shape(item["url"]), item["url"])
        elif item.get("type") == "form" and item.get("login"):
            chosen.setdefault(f"login {item['url']}", item["page"])
    return list(dict.fromkeys(chosen.values()))
