"""Safe sites that behave oddly. Nothing on them may be reported."""

import asyncio
import html
import random

import pytest
from aiohttp import web

from falsealarm.core.config import ScanConfig
from falsealarm.core.engine import AsyncEngine
from falsealarm.core.findings import collect_findings
from falsealarm.core.logger import FalseAlarmLogger
from falsealarm.modules.cmdi import CommandInjectionModule
from falsealarm.modules.lfi import LFIModule
from falsealarm.modules.nosqli import NoSQLiModule
from falsealarm.modules.openredirect import OpenRedirectModule
from falsealarm.modules.sqli import SQLiModule
from falsealarm.modules.ssti import SSTIModule
from falsealarm.modules.xss import XSSModule
from tests.test_lab import _serve

MODULES = [SQLiModule, NoSQLiModule, SSTIModule, XSSModule, LFIModule, CommandInjectionModule, OpenRedirectModule]
PAGES = ["<h1>Shop</h1><p>Welcome back, see our twelve new offers for this week</p>",
         "<h1>Store</h1><ul><li>Red shoes</li><li>Blue hat</li><li>Green coat, on sale</li></ul>"]
LOGIN = '<form method="post"><input name="username"><input type="password" name="password"></form>'


def _site(kind):
    rng, state = random.Random(7), {"n": 0}

    async def handler(r):
        state["n"] += 1
        value = " ".join([*r.query.values(), *(str(v) for v in (await r.post()).values())])
        status, body = 200, PAGES[0]
        if kind == "two backends in turn":
            body = PAGES[state["n"] % 2]
        elif kind == "random page":
            body = PAGES[rng.random() < 0.5]
        elif kind == "echo escaped":
            body += f"<p>No results for {html.escape(value)}</p>"
        elif kind == "short echo":
            body = html.escape(value)
        elif kind == "plain text echo":
            return web.Response(text=value)
        elif kind == "json echo":
            return web.json_response({"q": value, "login": "failed"})
        elif kind == "firewall":
            status, body = (403, "Blocked") if any(c in value for c in "'\"<>{}$|;`") else (200, PAGES[0])
        elif kind == "polite firewall":
            body = "Blocked: suspicious input" if any(c in value for c in "'\"<>{}$|;`=") else PAGES[0]
        elif kind == "rate limit":
            status, body = (429, "Slow down") if state["n"] % 3 == 0 else (200, PAGES[0])
        elif kind == "errors at random":
            status, body = (500, "Internal error") if rng.random() < 0.3 else (200, PAGES[0])
        elif kind == "validates numbers":
            status, body = (200, PAGES[0]) if value.isdigit() else (400, "id must be a number")
        elif kind == "not found page":
            body = PAGES[0] if value == "1" else "<h1>404</h1> no such product"
        elif kind == "login is refused":
            body = LOGIN + ("<p>Invalid password</p>" if r.method == "POST" else "")
        elif kind == "login always redirects":
            if r.method == "POST":
                raise web.HTTPFound("/login?failed=1")
            body = LOGIN
        elif kind == "login lockout":
            attempts = state["n"]
            body = LOGIN + ("" if r.method == "GET" else "Invalid password" if attempts < 6 else "Too many attempts, wait")
        elif kind == "redirects to login":
            raise web.HTTPFound(f"/login?next={html.escape(r.path)}")
        return web.Response(text=body, status=status, content_type="text/html")

    app = web.Application()
    app.add_routes([web.route("*", "/{x:.*}", handler)])
    return app


KINDS = ["two backends in turn", "random page", "echo escaped", "short echo", "plain text echo", "json echo", "firewall",
         "polite firewall", "rate limit", "errors at random", "validates numbers", "not found page", "login is refused",
         "login always redirects", "login lockout", "redirects to login"]


@pytest.mark.parametrize("kind", KINDS)
def test_odd_but_safe_site(kind):
    async def scan():
        runner, port = await _serve(_site(kind))
        config = ScanConfig(target=f"http://127.0.0.1:{port}", threads=1, rate=5000)
        engine = AsyncEngine(config)
        try:
            results = {}
            for cls in MODULES:  # one at a time: "in turn" has to stay in turn
                module = cls(engine, None, config, FalseAlarmLogger(silent=True))
                data = []
                for path in ("/item?id=1", "/search?q=shoes&page=2", "/login?next=/home"):
                    data += (await module.run(config.target + path)).data
                results[cls.name] = {"data": data}
            return collect_findings(results)
        finally:
            await engine.close()
            await runner.cleanup()

    assert [(f.finding_id, f.location, f.evidence) for f in asyncio.run(scan())] == []
