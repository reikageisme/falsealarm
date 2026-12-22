"""Session tokens stay with the target; redirects stay in scope."""

import asyncio

import pytest
from aiohttp import web

from falsealarm.core.config import ScanConfig
from falsealarm.core.engine import AsyncEngine


async def _run(path: str, **options):
    seen: list[tuple[str, str | None, str | None]] = []
    ports: dict[str, int] = {}

    def site(name):
        async def handler(request):
            seen.append((name + request.path, request.headers.get("Authorization"), request.headers.get("Cookie")))
            if request.path == "/out":
                raise web.HTTPFound(f"http://localhost:{ports['other']}/landing")
            if request.path == "/in":
                raise web.HTTPFound("/landing")
            return web.Response(text=name)
        return handler

    runners = []
    for name in ("target", "other"):
        app = web.Application()
        app.router.add_route("*", "/{tail:.*}", site(name))
        runner = web.AppRunner(app)
        await runner.setup()
        tcp = web.TCPSite(runner, "127.0.0.1", 0)
        await tcp.start()
        ports[name] = tcp._server.sockets[0].getsockname()[1]
        runners.append(runner)
    config = ScanConfig(target=f"http://127.0.0.1:{ports['target']}", **options)
    engine = AsyncEngine(config)
    try:
        host = "localhost" if path.startswith("other") else "127.0.0.1"
        name, _, rest = path.partition("/")
        result = await engine.get(f"http://{host}:{ports[name]}/{rest}")
    finally:
        await engine.close()
        for runner in runners:
            await runner.cleanup()
    return seen, result


AUTH = {"headers": ["Authorization: Bearer T"], "cookie": "s=1"}


def test_credentials_reach_the_target():
    seen, _ = asyncio.run(_run("target/", **AUTH))
    assert seen == [("target/", "Bearer T", "s=1")]


def test_credentials_are_not_sent_to_third_parties():
    # e.g. crt.sh and web.archive.org, which modules query about the target
    seen, _ = asyncio.run(_run("other/cdx", **AUTH))
    assert seen == [("other/cdx", None, None)]


def test_redirect_to_another_host_drops_credentials():
    seen, result = asyncio.run(_run("target/out", **AUTH))
    assert seen == [("target/out", "Bearer T", "s=1"), ("other/landing", None, None)]
    assert result["body"] == "other"


@pytest.mark.parametrize("path,hits,body", [("target/out", ["target/out"], ""), ("target/in", ["target/in", "target/landing"], "target")])
def test_redirects_do_not_leave_the_scope(path, hits, body):
    seen, result = asyncio.run(_run(path, scope=["127.0.0.1"]))
    assert [s[0] for s in seen] == hits
    assert body in result["body"]
