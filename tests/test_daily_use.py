"""Things a daily user runs into: Ctrl+C, resuming, SARIF noise, -T auto."""

import asyncio
import json
import os
import signal
import socket
import subprocess
import sys
import time

import pytest
from aiohttp import web

from falsealarm.core.config import ScanConfig
from falsealarm.core.db import Database
from falsealarm.core.engine import AsyncEngine
from falsealarm.core.logger import FalseAlarmLogger
from falsealarm.core.output import OutputManager
from falsealarm.core.scheduler import ScanScheduler
from falsealarm.modules import vulnscan
from falsealarm.modules.favicon import FaviconModule
from falsealarm.modules.techdetect import TechDetectModule
from tests.lab.app import create_app
from tests.test_lab import _serve


async def _stopped_then_resumed(tmp_path):
    app = create_app()
    runner, port = await _serve(app)
    config = ScanConfig(target=f"http://127.0.0.1:{port}", modules=["httpprobe", "crawl", "sqli", "xss"],
                        rate=300, silent=True)
    db = Database(str(tmp_path / "scan.db"))
    await db.init()
    try:
        engine = AsyncEngine(config)
        first = ScanScheduler(config, engine, db, FalseAlarmLogger(silent=True))
        scan = asyncio.ensure_future(first.run())
        for _ in range(400):
            await asyncio.sleep(0.02)
            if any("/item?id=" in p and ("%27" in p or "'" in p) for _, p in app["hits"]):
                break
        first.stop()
        partial = await asyncio.wait_for(scan, 5)
        await engine.close()
        status = (await db.get_scan(first.scan_id))["status"]
        app["hits"].clear()

        engine = AsyncEngine(config)
        second = ScanScheduler(config, engine, db, FalseAlarmLogger(silent=True))
        full = await second.resume(first.scan_id)
        await engine.close()
        final = (await db.get_scan(first.scan_id))["status"]
    finally:
        await db.close()
        await runner.cleanup()
    return partial, status, full, final, [p for _, p in app["hits"]]


def test_stopped_scan_keeps_results_and_resumes_where_it_was(tmp_path):
    partial, status, full, final, hits = asyncio.run(_stopped_then_resumed(tmp_path))
    assert status == "interrupted" and final == "completed"
    assert len(partial["crawl"]["data"]) > 10
    assert not any(p.startswith("/deep/") for p in hits)  # the crawl is not repeated
    assert {i["url"].rsplit("/", 1)[1] for i in full["sqli"]["data"]} == {"item", "buried", "signin", "member"}
    assert {i["technique"] for i in full["xss"]["data"]} == {"html", "attribute", "script"}


@pytest.mark.skipif(sys.platform == "win32", reason="sends SIGINT")
def test_ctrl_c_writes_the_output_file(tmp_path):
    out = tmp_path / "out.json"
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    lab = subprocess.Popen([sys.executable, "-m", "tests.lab.app", str(port)], stdout=subprocess.DEVNULL)
    try:
        for _ in range(100):
            with socket.socket() as probe:
                if probe.connect_ex(("127.0.0.1", port)) == 0:
                    break
            time.sleep(0.1)
        scan = subprocess.Popen(
            [sys.executable, "-m", "falsealarm.cli", "scan", "-u", f"http://127.0.0.1:{port}", "-m",
             "httpprobe,crawl,sqli,xss", "-r", "40", "--no-config", "--no-banner", "-o", str(out), "-f", "json"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            env={**os.environ, "FALSEALARM_HOME": str(tmp_path), "PYTHONUNBUFFERED": "1"},
            preexec_fn=lambda: signal.signal(signal.SIGINT, signal.default_int_handler),
        )
        while "[critical]" not in scan.stdout.readline():
            assert scan.poll() is None, "the scan ended before finding anything"
        scan.send_signal(signal.SIGINT)
        text, _ = scan.communicate(timeout=15)
    finally:
        lab.kill()
        lab.wait()
    assert scan.returncode == 130, text
    assert "--resume fa_" in text
    assert any(item["_module"] == "crawl" for item in json.loads(out.read_text()))


def test_failed_module_keeps_what_it_had_confirmed():
    scheduler = ScanScheduler.__new__(ScanScheduler)
    scheduler.logger = FalseAlarmLogger(silent=True)
    scheduler.logger.record("sqli", {"parameter": "id"})
    results: dict = {}
    scheduler._keep_partial("sqli", results)
    scheduler._keep_partial("sqli", results)
    assert results["sqli"]["data"] == [{"parameter": "id"}]


def test_sarif_lists_problems_only(tmp_path):
    out = tmp_path / "o.sarif"
    results = {
        "crawl": {"data": [{"type": "page", "url": "http://a.test/", "params": []}]},
        "xss": {"data": [{"type": "xss", "technique": "html", "parameter": "q", "payload": "<x>",
                          "evidence": "e", "url": "http://a.test/s"}]},
    }
    asyncio.run(OutputManager.export(results, str(out), "sarif"))
    found = json.loads(out.read_text())["runs"][0]["results"]
    assert [(r["ruleId"], r["level"]) for r in found] == [("xss-html", "warning")]
    assert "q" in found[0]["message"]["text"]


def _tech():
    return TechDetectModule(None, None, ScanConfig(target="x"), FalseAlarmLogger(silent=True))


@pytest.mark.parametrize("response,expected", [
    ({"headers": {"Server": "nginx/1.25"}, "body": '<link href="/wp-content/x.css">'}, {"Nginx", "WordPress"}),
    ({"cookies": ["PHPSESSID"], "body": ""}, {"PHP"}),  # not Flask, whose cookie is "session"
    ({"cookies": ["my_session"], "body": "we use jenkins and wp-content is blocked"}, set()),
    ({"cookies": ["a", "laravel_session"], "body": ""}, {"Laravel"}),
])
def test_technology_detection(response, expected):
    assert set(_tech().detect(response)) == expected


def test_auto_templates_fit_the_target(monkeypatch, tmp_path):
    folder = tmp_path / "http"
    folder.mkdir()
    for name, tags in (("wp-x", "cve,wordpress"), ("joomla-x", "cve,joomla"), ("env-x", "exposure")):
        (folder / f"{name}.yaml").write_text(
            f"id: {name}\ninfo:\n  name: {name}\n  author: t\n  severity: high\n  tags: {tags}\n"
            "http:\n  - method: GET\n    path: ['{{BaseURL}}/x']\n    matchers:\n      - type: status\n        status: [200]\n")
    monkeypatch.setattr(vulnscan, "community_templates", lambda: folder)
    tags = vulnscan.GENERIC_TAGS | _tech().template_tags({"body": "/wp-content/"})
    loaded = {t.id for t in vulnscan.load_for_config(ScanConfig(target="x", templates=["auto"]), tags).templates}
    assert {"wp-x", "env-x"} <= loaded and "joomla-x" not in loaded


def test_favicon_hash_uses_the_bytes_as_sent():
    icon = bytes(range(256))

    async def scan():
        app = web.Application()
        app.router.add_get("/favicon.ico", lambda r: web.Response(body=icon, content_type="image/x-icon"))
        runner, port = await _serve(app)
        config = ScanConfig(target=f"http://127.0.0.1:{port}")
        engine = AsyncEngine(config)
        try:
            return await FaviconModule(engine, None, config, FalseAlarmLogger(silent=True)).run(config.target)
        finally:
            await engine.close()
            await runner.cleanup()

    import hashlib
    assert asyncio.run(scan()).data[0]["sha256"] == hashlib.sha256(icon).hexdigest()
