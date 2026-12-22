"""Detectors against real SQLite and a real shell; requests and the curl that repeats them."""

import asyncio
import json
import shlex
import shutil
import sqlite3
import subprocess
import sys
from types import SimpleNamespace

import pytest

from falsealarm.core.injection.files import detect_command_injection, detect_traversal
from falsealarm.core.injection.requests import Submission, find_submissions, from_api_call
from falsealarm.core.sqli.detector import SQLiDetector


def page(body, **extra):
    return {"status": 200, "error": None, "elapsed": 0.01, "headers": {}, "body": body, **extra}


# --------------------------------------------------------------------------- #
# SQL injection
# --------------------------------------------------------------------------- #

def sqlite_app(sql, value):
    db = sqlite3.connect(":memory:")
    db.executescript("create table t(id integer, name text); insert into t values (1,'bob'),(2,'eve')")

    async def send(payload):
        try:
            rows = db.execute(sql.replace("{}", value + payload)).fetchall()
        except (sqlite3.Error, sqlite3.Warning):
            rows = []
        return page("<h1>Shop</h1>" + ("<p>Profile, joined 2020, 12 orders, verified</p>" if rows else "<p>None</p>"))
    return send


async def blind(send):
    return await SQLiDetector(await send("")).probe_parameter(send, ("error", "boolean"))


@pytest.mark.parametrize("sql,value", [
    ("select * from t where id = {}", "1"),
    ("select * from t where (id = {})", "1"),
    ("select * from t where name = '{}'", "bob"),
    ("select * from t where name = '{}' order by id", "bob"),
    ("select * from t where (name = '{}') and id > 0", "bob"),
    ('select * from t where name = "{}"', "bob"),
    ("select * from t where name like '%{}%'", "bob"),
])
def test_blind_sql_injection_in_every_context(sql, value):
    result = asyncio.run(blind(sqlite_app(sql, value)))
    assert result is not None and result.technique == "boolean"


def test_blind_sql_injection_needs_an_injectable_query():
    db = sqlite3.connect(":memory:")
    db.executescript("create table t(name text); insert into t values ('bob')")

    async def send(payload):
        rows = db.execute("select * from t where name = ?", ("bob" + payload,)).fetchall()
        return page("<p>Profile, joined 2020, 12 orders, verified</p>" if rows else "<p>None</p>")
    assert asyncio.run(blind(send)) is None


def test_a_database_error_that_does_not_depend_on_the_input_is_not_reported():
    count = 0

    async def send(payload):
        nonlocal count
        count += 1
        return page("You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"
                    if count == 2 else "fine")
    assert asyncio.run(blind(send)) is None


# --------------------------------------------------------------------------- #
# Command injection and path traversal
# --------------------------------------------------------------------------- #

@pytest.mark.skipif(sys.platform == "win32" or not shutil.which("sh"), reason="needs sh")
@pytest.mark.parametrize("command", ["echo ping {}", 'echo "ping {}"', "echo 'ping {}'", "echo {} -c 1"])
def test_command_injection_on_a_real_shell(command):
    async def send(payload):
        run = subprocess.run(["sh", "-c", command.replace("{}", payload)], capture_output=True, text=True, timeout=5)
        return page(run.stdout)
    result = asyncio.run(detect_command_injection(send, "localhost"))
    assert result is not None and result.technique == "output"


@pytest.mark.skipif(sys.platform == "win32", reason="needs echo")
def test_quoted_arguments_are_not_command_injection():
    async def send(payload):
        run = subprocess.run(["echo", "ping", payload], capture_output=True, text=True, timeout=5)
        return page(run.stdout)
    assert asyncio.run(detect_command_injection(send, "localhost")) is None


def test_blind_command_injection_needs_a_proportional_delay():
    def app(vulnerable):
        async def send(payload):
            seconds = int(payload.split("sleep ")[1].split(";")[0]) if ";sleep " in payload else 0
            return page("", elapsed=seconds if vulnerable else 9)
        return send
    assert asyncio.run(detect_command_injection(app(True), "a", delay=4)).technique == "time"
    assert asyncio.run(detect_command_injection(app(False), "a", delay=4)) is None  # simply slow


def test_path_traversal_needs_the_file():
    passwd = "root:x:0:0:root:/root:/bin/bash"

    async def reads(payload):
        return page(passwd if payload.startswith("docs/../") else "no")

    async def echoes(payload):
        return page(f"File {payload} not found")

    async def tutorial(payload):
        return page(f"Example: {passwd}")
    assert asyncio.run(detect_traversal(reads, "docs/a.txt")).payload.startswith("docs/../")
    assert asyncio.run(detect_traversal(echoes, "a")) is None
    assert asyncio.run(detect_traversal(tutorial, "a", f"Example: {passwd}")) is None


# --------------------------------------------------------------------------- #
# Requests
# --------------------------------------------------------------------------- #

class Engine:
    def __init__(self, body="", **config):
        self.config = SimpleNamespace(data=None, method=None, **config)
        self.sent, self.body = [], body
        self._auth_headers = {"Cookie": "session=SECRET"}

    async def request(self, method, url, **kwargs):
        self.sent.append((method, url, kwargs.get("data")))
        return page(self.body)

    async def get(self, url, **kwargs):
        return await self.request("GET", url, **kwargs)


NASTY = "a'b\"c $(id) `id` \\ é\n&x=1"


@pytest.mark.parametrize("call", [
    {"method": "GET", "url": "https://a.test/api/books/{param}/pages/{param}", "params": ["q"]},
    {"method": "POST", "url": "https://a.test/api/login", "body": ["email", "password"], "login": True},
    {"method": "PUT", "url": "https://a.test/api/x?v=2", "body": ["a"], "form": True},
])
def test_curl_repeats_the_request_exactly(call):
    engine = Engine()
    submission = from_api_call(engine, call)
    for point in submission.points():
        asyncio.run(point.send(NASTY))
        method, url, body = engine.sent[-1]
        args = shlex.split(point.curl(NASTY))
        assert args[-1] == url
        assert (args[args.index("-X") + 1] if "-X" in args else "POST" if body else "GET") == method
        if body is not None:
            assert args[args.index("--data-raw") + 1].encode() == body
        assert "SECRET" not in point.curl(NASTY)  # reports are shared


def test_values_keep_their_place():
    engine = Engine()
    submission = from_api_call(engine, {"method": "GET", "url": "https://a.test/u/{param}/p/{param}", "params": []})
    first, second = submission.points()
    asyncio.run(second.send("../x"))
    assert engine.sent[-1][1] == "https://a.test/u/1/p/..%2Fx"
    assert (first.name, second.name) == ("u/{param}", "p/{param}")


def test_operators_stay_objects_in_json_and_become_brackets_in_forms():
    for kind, expected in (("json", b'{"a": {"$ne": "1"}}'), ("form", b"a%5B%24ne%5D=1")):
        submission = Submission(Engine(), "POST", "https://a.test/", kind=kind, body={"a": "1"})
        assert submission.build({submission.points()[0]: {"$ne": "1"}})[1] == expected


def _submissions(html, url="https://a.test/p", **config):
    engine = Engine(html, **config)
    engine.discovered_urls = {url}
    return asyncio.run(find_submissions(engine, engine.config, "sqli", url))


def test_forms_of_other_sites_are_never_submitted():
    html = ('<form action="https://other.test/s"><input name="q"></form>'
            '<form method="post" action="//other.test/login"><input type="password" name="p"></form>')
    assert _submissions(html) == []


def test_unknown_post_forms_need_test_writes():
    html = ('<form method="post" action="/comment"><input name="text"><input type="hidden" name="csrf_token"></form>'
            '<form method="post" action="/account/delete"><input name="why"></form>')
    assert _submissions(html) == []
    only, = _submissions(html, test_writes=True)
    assert only.url.endswith("/comment") and [p.name for p in only.points()] == ["text"]


def test_given_body_is_used_with_its_url_parameters():
    engine = Engine()
    engine.config.data = json.dumps({"user": {"email": "a"}, "password": "b"})
    only, = asyncio.run(find_submissions(engine, engine.config, "sqli", "https://a.test/login?lang=vi"))
    assert only.login and {p.name for p in only.points()} == {"user.email", "password", "lang"}
