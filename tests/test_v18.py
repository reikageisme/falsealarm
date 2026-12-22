"""Scope, proxy and reporting behaviour added or fixed in 1.8.0."""

import asyncio
import json

import pytest
from aiohttp import web

from falsealarm.core import findings as f
from falsealarm.core.config import ScanConfig
from falsealarm.core.engine import AsyncEngine
from falsealarm.core.html_report import HTMLReport
from falsealarm.core.logger import FalseAlarmLogger
from falsealarm.core.openapi import api_calls, load_spec
from falsealarm.core.output import OutputManager
from falsealarm.core.report import PentestReport
from falsealarm.core.scheduler import ScanScheduler
from falsealarm.core.scope import ScopeGuard
from falsealarm.modules.crawl import CrawlModule
from falsealarm.modules.headers_ssl import HeadersSSLModule
from falsealarm.modules.portscan import PortScanModule
from falsealarm.modules.subdomain import SubdomainModule
from falsealarm.modules.websocket import WebSocketModule
from tests.test_lab import _serve

LOG = FalseAlarmLogger(silent=True)


# -- scope -------------------------------------------------------------------

@pytest.mark.parametrize("url,allowed", [
    ("https://example.com", True), ("https://example.com/", True), ("https://example.com/api?x=1", True),
    ("https://example.com?x=1", True), ("https://example.com.evil.test/", False), ("https://example.community/", False),
])
def test_url_scope_rule_ends_at_the_host(url, allowed):
    assert ScopeGuard(["https://example.com"]).allows(url) is allowed


def test_url_scope_rule_ends_at_the_path_segment():
    guard = ScopeGuard(["https://example.com/api"])
    assert guard.allows("https://example.com/api/v1") and not guard.allows("https://example.com/apikeys")


def test_url_exclusion_stays_broad():
    guard = ScopeGuard(["example.com"], ["https://example.com/logout"])
    assert not guard.allows("https://example.com/logout.php") and guard.allows("https://example.com/login")


def test_certificate_names_of_other_owners_are_not_subdomains():
    names = "notexample.com\nadmin@example.com\n*.dev.example.com\nexample.com\nAPI.example.com\nexample.com.evil.test"

    class Engine:
        async def get(self, url, **_):
            return {"status": 200, "error": None, "body": json.dumps([{"name_value": names}])}

    found = {}
    module = SubdomainModule(Engine(), None, ScanConfig(target="example.com"), LOG)
    asyncio.run(module._enumerate_crtsh("example.com", found, {"from_crtsh": 0}))
    assert set(found) == {"dev.example.com", "example.com", "api.example.com"}


# -- websocket, cookies, ports ------------------------------------------------

async def _with_site(routes, run, **options):
    app = web.Application()
    app.add_routes(routes)
    runner, port = await _serve(app)
    config = ScanConfig(target=f"http://127.0.0.1:{port}", **options)
    engine = AsyncEngine(config)
    try:
        return await run(engine, config)
    finally:
        await engine.close()
        await runner.cleanup()


def _ws_routes(seen, any_status=404):
    async def chat(r):
        seen.append(("chat", r.headers.get("Cookie"), r.headers.get("Origin")))
        ws = web.WebSocketResponse()
        await ws.prepare(r)
        await ws.send_str("hi")
        return ws

    async def private(r):
        return web.Response(status=401)

    async def other(r):
        return web.Response(status=any_status)
    return [web.get("/chat", chat), web.get("/ws", private), web.get("/{x:.*}", other)]


def _ws(seen, any_status=404, **options):
    async def run(engine, config):
        return (await WebSocketModule(engine, None, config, LOG).run(config.target)).data
    return asyncio.run(_with_site(_ws_routes(seen, any_status), run, **options))


def test_websocket_sends_the_session_and_checks_the_origin():
    seen = []
    data = {d["url"].rsplit("/", 1)[1]: d for d in _ws(seen, cookie="session=S")}
    assert set(data) == {"chat", "ws"}
    assert data["ws"]["status"] == "auth required (401)" and data["chat"]["welcome_message"] == "hi"
    assert all(cookie == "session=S" for _, cookie, _ in seen)
    finding, = f.collect_findings({"websocket": {"data": list(data.values())}})
    assert finding.finding_id == "websocket-origin"


def test_server_that_refuses_every_handshake_has_no_websocket():
    assert [d["url"].rsplit("/", 1)[1] for d in _ws([], any_status=401)] == ["chat"]


def test_websocket_uses_the_proxy():
    seen = []
    assert _ws(seen, proxy="http://127.0.0.1:9") == [] and seen == []  # nothing goes around it


def test_weak_session_cookies():
    weak = HeadersSSLModule._weak_cookies("https://a.test", "https", [
        "sessionid=1; Path=/", "JSESSIONID=1; HttpOnly; Secure; SameSite=Lax", "theme=dark", "XSRF-TOKEN=1",
        "access_token=1; httponly; secure"])
    assert [(w["cookie"], w["missing"]) for w in weak] == [
        ("sessionid", ["HttpOnly", "SameSite", "Secure"]), ("access_token", ["SameSite"])]


def test_certificate_expiry():
    def finding(end):
        return [(x.finding_id, x.severity) for x in f.collect_findings({"ssl": {"data": [
            {"type": "ssl_certificate", "target": "a.test", "valid": True, "valid_to": end}]}})]
    from datetime import datetime, timedelta, timezone
    soon = (datetime.now(timezone.utc) + timedelta(days=3)).strftime("%b %d %H:%M:%S %Y GMT")
    assert finding(soon) == [("tls-expiring", "medium")]
    assert finding("Jan  1 00:00:00 2099 GMT") == [] and finding("") == []


def test_port_lists_and_ranges_can_be_mixed():
    module = PortScanModule(None, None, ScanConfig(target="127.0.0.1", ports="1,3-5"), LOG)
    assert asyncio.run(module.run("127.0.0.1")).stats["ports_scanned"] == 4


# -- crawl hints, archive ------------------------------------------------------

def test_robots_catch_all_page_is_ignored():
    class Engine:
        async def get(self, url, **_):
            return {"status": 200, "body": "<!doctype html><html>Disallow: /x</html>"}
    module = CrawlModule(Engine(), None, ScanConfig(target="https://a.test"), LOG)
    assert asyncio.run(module._published("https://a.test/")) == []


def test_only_useful_archived_urls_are_tested():
    scheduler = ScanScheduler.__new__(ScanScheduler)
    scheduler.config = ScanConfig(target="https://a.test:8443")
    urls = ["http://a.test/old?id=1", "http://a.test:80/old?id=2", "http://a.test/plain", "http://b.a.test/x?id=1",
            "http://a.test/logout?next=/", "http://a.test/i.png?v=1"]
    assert scheduler._archived_targets([{"url": u} for u in urls]) == ["https://a.test:8443/old?id=1"]


# -- openapi -------------------------------------------------------------------

def test_swagger_2():
    spec = load_spec("""
swagger: "2.0"
host: a.test
basePath: /v1
schemes: [https]
paths:
  /pets/{petId}:
    parameters: [{name: petId, in: path}]
    get: {parameters: [{name: q, in: query}]}
    post: {parameters: [{name: photo, in: formData}, {name: note, in: formData}]}
""")
    calls = api_calls(spec, "https://a.test/swagger.yaml", "https://a.test")
    assert [(c["method"], c["url"], c["params"], c["body"], c.get("form")) for c in calls] == [
        ("GET", "https://a.test/v1/pets/{param}", ["q"], [], None),
        ("POST", "https://a.test/v1/pets/{param}", [], ["photo", "note"], True)]


def test_openapi_3_with_references_and_loops():
    spec = load_spec(json.dumps({
        "openapi": "3.1.0", "servers": [{"url": "https://{env}.b.test/v2", "variables": {"env": {"default": "api"}}}],
        "components": {"schemas": {
            "User": {"allOf": [{"$ref": "#/components/schemas/Base"}, {"properties": {"password": {}}}]},
            "Base": {"properties": {"email": {}}, "allOf": [{"$ref": "#/components/schemas/User"}]},
            "Loop": {"$ref": "#/components/schemas/Loop"}}},
        "paths": {"/login": {"post": {"requestBody": {"content": {"application/json": {
            "schema": {"$ref": "#/components/schemas/User"}}}}}},
            "/loop": {"post": {"requestBody": {"content": {"application/json": {
                "schema": {"$ref": "#/components/schemas/Loop"}}}}}}, "/bad": None}}))
    login, loop = api_calls(spec, "https://a.test/openapi.json", "https://a.test")
    assert login["url"] == "https://api.b.test/v2/login" and login["external"] and login["login"]
    assert set(login["body"]) == {"email", "password"} and loop["body"] == []


@pytest.mark.parametrize("text", ["<html>openapi: 3</html>", "{}", "[1]", '{"openapi": "3.0"}', "openapi: [", ""])
def test_other_documents_are_not_api_descriptions(text):
    assert load_spec(text) is None


# -- reports -------------------------------------------------------------------

RESULTS = {"sqli": {"data": [{"type": "sqli", "technique": "error", "parameter": "id", "payload": "'", "evidence": "e",
                              "url": "https://a.test/item", "curl": "curl -ik 'https://a.test/item?id=<b>'"}]}}


def test_reports_say_how_to_reproduce_and_fix(tmp_path):
    finding, = f.collect_findings(RESULTS)
    assert finding.cwe == "CWE-89" and "prepared statement" in finding.fix
    page = HTMLReport.render("https://a.test", RESULTS)
    assert "id=&lt;b&gt;" in page and "id=<b>" not in page and "prepared statement" in page
    text = PentestReport.render("https://a.test", RESULTS)
    assert finding.curl in text and "CWE-89" in text
    out = tmp_path / "o.sarif"
    asyncio.run(OutputManager.export(RESULTS, str(out), "sarif"))
    rule, = json.loads(out.read_text())["runs"][0]["tool"]["driver"]["rules"]
    assert "external/cwe/cwe-89" in rule["properties"]["tags"] and "prepared" in rule["help"]["text"]


def test_every_finding_type_has_advice():
    from falsealarm.core.advice import advice_for
    for finding_id in ("sqli-error", "nosqli-operator", "ssti-Jinja2/Twig", "xss-html", "lfi-path-traversal", "cmdi-time",
                       "open-redirect", "cors-misconfig", "graphql-introspection", "js-secret", "missing-security-headers",
                       "tls-invalid", "tls-expiring", "no-https", "cookie-flags", "websocket-origin", "api-docs-exposed"):
        assert all(advice_for(finding_id, "")), finding_id


def test_accepted_findings_are_left_out(tmp_path):
    rules = tmp_path / "ignore.txt"
    try:
        rules.write_text("# reviewed 2026-12\nsqli-* https://a.test/other*\n")
        assert f.load_ignored(str(rules)) == 1 and len(f.collect_findings(RESULTS)) == 1
        rules.write_text("sqli-error https://a.test/item  # false positive\n")
        assert f.load_ignored(str(rules)) == 1 and f.collect_findings(RESULTS) == []
        assert len(f.collect_findings(RESULTS, include_ignored=True)) == 1
    finally:
        f.load_ignored(None)


# -- terminal ------------------------------------------------------------------

def test_a_site_cannot_break_or_control_the_terminal():
    import io

    from rich.console import Console

    from falsealarm.core import ui
    from falsealarm.core.logger import protect

    bad = "a[/x] [red]b[/red] root:x:0 \x1b]0;PWNED\x07\x1b[2J\x9b31m"
    results = {
        "httpprobe": {"data": [{"url": "http://a", "status": 200, "title": bad, "server": bad, "length": 1}]},
        "dns": {"data": [{"type": "TXT", "name": "a", "value": bad}]},
        "sqli": {"data": [{"type": "sqli", "technique": "error", "parameter": bad, "payload": bad, "evidence": bad,
                           "url": f"http://a/{bad}"}]}}
    out = io.StringIO()
    logger = FalseAlarmLogger()
    logger.console = protect(Console(file=out, force_terminal=True, width=300))
    ui.print_module_views(logger.console, results)
    ui.print_summary(logger.console, bad, results)
    logger.warning(bad)
    logger.finding(f.collect_findings(results)[0])
    text = out.getvalue()
    assert "[/x] [red]b[/red] root:x:0" in text
    assert not any(code in text for code in ("\x1b]", "\x1b[2J", "\x9b", "\x07"))


def test_redirect_loop_is_not_retried():
    seen = []

    async def loop(r):
        seen.append(1)
        raise web.HTTPFound("/again")

    async def run(engine, config):
        return await engine.get(config.target)
    assert asyncio.run(_with_site([web.get("/{x:.*}", loop)], run))["error"] == "too_many_redirects"
    assert len(seen) < 15
