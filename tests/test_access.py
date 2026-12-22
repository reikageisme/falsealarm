"""Who may call the API: the lab app scanned end to end, and answers that must not be misread."""

import asyncio
from urllib.parse import urlparse

import pytest
from aiohttp import web

from falsealarm.core.config import ScanConfig
from falsealarm.core.db import Database
from falsealarm.core.engine import AsyncEngine
from falsealarm.core.findings import collect_findings
from falsealarm.core.html_report import HTMLReport
from falsealarm.core.injection.requests import from_api_call
from falsealarm.core.js_endpoints import who_may_call
from falsealarm.core.logger import FalseAlarmLogger
from falsealarm.core.scheduler import ScanScheduler
from falsealarm.modules import access
from tests.lab.spa import create_app
from tests.test_lab import _serve


async def _scan(tmp_path, app, modules=("js_analysis", "access"), **options):
    runner, port = await _serve(app)
    config = ScanConfig(target=f"http://127.0.0.1:{port}", modules=list(modules), rate=5000, silent=True, **options)
    db = Database(str(tmp_path / "scan.db"))
    await db.init()
    engine = AsyncEngine(config)
    try:
        return await ScanScheduler(config, engine, db, FalseAlarmLogger(silent=True)).run(), engine
    finally:
        await engine.close()
        await db.close()
        await runner.cleanup()


def _found(results):
    return {(f.finding_id, urlparse(f.location).path) for f in collect_findings(results)}


NO_LOGIN = ("access-no-login", "/api/v1/customers")
TWO = {"cookie": "sid=alice", "user2": ["Cookie: sid=bob"]}


def test_two_accounts(tmp_path):
    app = create_app()
    results, _ = asyncio.run(_scan(tmp_path, app, **TWO))
    assert _found(results) == {
        NO_LOGIN, ("access-other-account", "/api/v1/orders/{param}"), ("access-admin", "/api/v1/admin/stats")}
    who = {urlparse(u).path: w for u, w in who_may_call(results["access"]["data"]).items()}
    assert who["/api/v1/products"] == "open" and who["/api/v1/invoices/{param}"] == "first account only"
    # Reports are passed around: they may name fields, not repeat what is in them.
    page = HTMLReport.render("http://a.test", results)
    assert "first account only" in page and "alice@shop.test" not in page and "sid=" not in page
    # Nothing was changed, and nobody was logged out.
    assert {m for m, _ in app["hits"]} == {"GET"} and ("GET", "/api/v1/logout") not in app["hits"]


def test_without_an_account_only_open_data_is_judged(tmp_path):
    results, _ = asyncio.run(_scan(tmp_path, create_app()))
    assert _found(results) == {NO_LOGIN}


def test_same_account_twice_is_not_a_finding(tmp_path):
    results, _ = asyncio.run(_scan(tmp_path, create_app(), cookie="sid=bob", user2=["Cookie: sid=bob"]))
    assert ("access-other-account", "/api/v1/orders/{param}") not in _found(results)


def test_injection_checks_get_an_object_that_exists(tmp_path):
    app = create_app()
    _, engine = asyncio.run(_scan(tmp_path, app, ("js_analysis", "access", "sqli"), cookie="sid=alice"))
    call = next(c for c in vars(engine)["api_endpoints"].popitem()[1] if c["url"].endswith("/orders/{param}")
                and c["method"] == "GET")
    assert call["values"] == ["1001"]
    submission = from_api_call(engine, call)
    assert submission.build({})[0].endswith("/orders/1001") and submission.points()[0].value == "1001"
    assert any(path.startswith("/api/v1/orders/1001'") for _, path in app["hits"])


def test_identities_do_not_share_cookies():
    seen = []

    async def handler(r):
        seen.append(r.headers.get("Cookie"))
        response = web.Response(text="x")
        response.set_cookie("sid", "from-server")
        return response

    async def run():
        app = web.Application()
        app.add_routes([web.get("/", handler)])
        runner, port = await _serve(app)
        engine = AsyncEngine(ScanConfig(target=f"http://127.0.0.1:{port}", **TWO))
        try:
            for identity in ("user", "anonymous", "user2", "anonymous", "user"):
                await engine.request("GET", f"http://127.0.0.1:{port}/", identity=identity)
        finally:
            await engine.close()
            await runner.cleanup()
    asyncio.run(run())
    assert seen == ["sid=alice", None, "sid=bob", None, "sid=alice"]


def test_second_account_is_not_sent_to_other_sites():
    engine = AsyncEngine(ScanConfig(target="https://app.test", user2=["Authorization: Bearer x"]))
    assert engine.has_identity("user2") and not engine.has_identity("user")
    assert engine._may_authenticate("https://api.app.test/") and not engine._may_authenticate("https://other.test/")


@pytest.mark.parametrize("prefix", ["", "/api", "/rest"])
def test_base_url_that_only_the_browser_knows(tmp_path, prefix):
    code = "const b=window.cfg.base;const g=e=>fetch(b+e);g('/users');g(`/users/${x}`);g('/teams');"

    async def page(r):
        if r.path.endswith(".js"):
            return web.Response(text=code, content_type="text/javascript")
        return web.Response(text='<script src="/m.js"></script>', content_type="text/html")

    async def users(r):
        return web.json_response([{"id": 5, "email": "a@b.test", "phone": "1"}, {"id": 6, "email": "c@b.test", "phone": "2"}])

    async def user(r):
        return web.json_response({"id": 5, "name": "x"}) if r.match_info["i"] == "5" else web.json_response({}, status=404)

    async def teams(r):
        return web.json_response({"message": "no"}, status=401)
    app = web.Application()
    app.add_routes([web.get(f"{prefix}/users", users), web.get(prefix + "/users/{i}", user),
                    web.get(f"{prefix}/teams", teams), web.get("/{x:.*}", page)])
    results, _ = asyncio.run(_scan(tmp_path, app))
    assert _found(results) == {("access-no-login", f"{prefix}/users")}
    assert {urlparse(u).path: w for u, w in who_may_call(results["access"]["data"]).items()} == {
        f"{prefix}/users": "open", f"{prefix}/users/{{param}}": "open", f"{prefix}/teams": "login"}


# -- reading answers -------------------------------------------------------------

@pytest.mark.parametrize("data,secrets,personal", [
    ({"passwordHash": "$2b$10$abcdefghijk"}, {"passwordHash"}, set()),
    ({"user": {"api_key": "k-1234567890"}}, {"api_key"}, set()),
    ({"password": "********", "token": "", "secret": None}, set(), set()),
    ({"passwordMinLength": 8, "passwordLogin": True, "csrfToken": "a8f5f167f44f4964", "secretQuestion": "Your first pet?"}, set(), set()),
    ({"tokenType": "bearer", "publicKey": "MIIBIjANBg", "passwordResetUrl": "https://a.test/reset"}, set(), set()),
    ({"email": "a@b.test", "phone": "090"}, set(), {"email", "phone"}),
    ({"email": "required", "phone": None}, set(), set()),  # validation messages
])
def test_sensitive_fields(data, secrets, personal):
    assert access._sensitive(data)[:2] == (secrets, personal)


@pytest.mark.parametrize("data,refused", [
    ({"error": "unauthorized"}, True), ({"success": False, "message": "x"}, True), ({"errors": ["x"]}, True),
    ({"data": [1], "errors": []}, False), ({"error": None, "id": 1}, False), ([{"id": 1}], False),
])
def test_refusals_with_status_200(data, refused):
    assert access._is_refusal(data) is refused


def test_same_data_ignores_clocks():
    a = {"id": 1, "total": 5, "server_time": 1, "items": [{"id": 1, "updatedAt": "x"}]}
    assert access._same(a, {**a, "server_time": 2, "items": [{"id": 1, "updatedAt": "y"}]})
    assert not access._same(a, {"id": 2, "total": 9, "items": []}) and not access._same({}, {})


def test_kinds_of_objects():
    assert [access._singular(w) for w in ("orders", "categories", "addresses", "status", "boxes", "user-groups")] == [
        "order", "category", "address", "status", "box", "usergroup"]


@pytest.mark.parametrize("kind", ["same answer everywhere", "changes every time", "only sometimes"])
def test_odd_apis_are_not_reported(tmp_path, kind):
    state = {"n": 0}

    async def handler(r):
        if r.path.endswith(".js"):
            return web.Response(text="fetch('/api/people');fetch(`/api/people/${x}`)", content_type="text/javascript")
        if r.path == "/":
            return web.Response(text='<script src="/m.js"></script>', content_type="text/html")
        state["n"] += 1
        people = [{"id": i, "email": f"p{i}@b.test", "phone": str(i)} for i in (1, 2)]
        if kind == "changes every time":  # sample data made up per request
            people = [{"id": state["n"] * 7 + i, "email": f"x{state['n']}{i}@b.test", "phone": f"{state['n']}{i}"} for i in (1, 2)]
        if kind == "only sometimes" and state["n"] > 1:
            return web.json_response({"error": "try later"}, status=503)
        return web.json_response(people)
    app = web.Application()
    app.add_routes([web.get("/{x:.*}", handler)])
    results, _ = asyncio.run(_scan(tmp_path, app))
    assert _found(results) == set()
