"""End to end: scan the vulnerable lab from its home page."""

import asyncio
from collections import Counter

import pytest
from aiohttp import web

from falsealarm.core.config import ScanConfig
from falsealarm.core.db import Database
from falsealarm.core.engine import AsyncEngine
from falsealarm.core.findings import collect_findings
from falsealarm.core.logger import FalseAlarmLogger
from falsealarm.core.scheduler import ScanScheduler
from tests.lab.app import create_app


async def _serve(app: web.Application) -> tuple[web.AppRunner, int]:
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    return runner, site._server.sockets[0].getsockname()[1]


async def _scan(tmp_path, modules: list[str]):
    app = create_app()
    runner, port = await _serve(app)
    base = f"http://127.0.0.1:{port}"
    config = ScanConfig(target=base, modules=modules, rate=2000, silent=True)
    db = Database(str(tmp_path / "scan.db"))
    await db.init()
    engine = AsyncEngine(config)
    try:
        results = await ScanScheduler(config, engine, db, FalseAlarmLogger(silent=True)).run()
    finally:
        await engine.close()
        await db.close()
        await runner.cleanup()
    return base, results, app["hits"]


@pytest.fixture(scope="module")
def scan(tmp_path_factory):
    modules = ["httpprobe", "crawl", "js_analysis", "openredirect", "sqli", "nosqli", "ssti", "xss", "lfi", "cmdi",
               "openapi", "cors", "websocket", "ssl"]
    return asyncio.run(_scan(tmp_path_factory.mktemp("lab"), modules))


def test_every_planted_vulnerability_is_found_and_nothing_else(scan):
    base, results, _ = scan
    found = {(f.finding_id, f.location.replace("POST ", "").removeprefix(base).split("?")[0])
             for f in collect_findings(results)}
    assert found == {
        ("sqli-error", "/item"),
        ("sqli-error", "/buried"),  # three clicks away from the home page
        ("sqli-auth-bypass", "/signin"),
        ("ssti-Jinja2/Twig", "/hello"),
        ("open-redirect", "/go"),
        ("xss-html", "/search"),
        ("xss-attribute", "/attr"),
        ("xss-script", "/script"),
        ("sqli-boolean", "/member"),  # quoted value, errors hidden
        ("sqli-boolean", "/api/books/{param}"),  # REST path, from the API description
        ("sqli-auth-bypass", "/api/login"),  # JSON login
        ("xss-html", "/note"),  # reachable only through robots.txt
        ("lfi-path-traversal", "/file"),
        ("cmdi-output", "/ping"),
        ("cors-misconfig", "/api/books"),
        ("cookie-flags", ""),
        ("api-docs-exposed", "/openapi.json"),
    }


def test_scan_does_not_change_state(scan):
    _, _, hits = scan
    paths = {(method, path.split("?")[0]) for method, path in hits}
    assert ("GET", "/logout") not in paths and ("GET", "/account/delete") not in paths
    assert ("POST", "/contact/send") not in paths  # unknown POST form: listed, not submitted
    assert ("GET", "/files/logo.png") not in paths
    assert ("POST", "/api/orders") not in paths
    assert not any(method == "DELETE" for method, _ in paths)


def test_crawler_is_bounded(scan):
    _, results, _ = scan
    crawl = results["crawl"]
    assert crawl["stats"]["skipped_state_changing"] == 2
    assert sum(1 for p in crawl["data"] if "/deep/" in p["url"]) == 3  # an endless chain of pages
    form = next(i for i in crawl["data"] if i["url"].endswith("/contact/send"))
    assert form["method"] == "POST" and form["params"] == ["email", "msg"]


def test_same_form_is_tested_once(scan):
    _, _, hits = scan
    baseline = Counter(path for method, path in hits if method == "POST" and path == "/signin")
    # Six modules use the form; it would be twice as many if each page it is on counted.
    assert 0 < baseline["/signin"] < 200
