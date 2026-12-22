"""The engine must return complete bodies, whatever way they arrive."""

import asyncio

import pytest
from aiohttp import web

from falsealarm.core.config import ScanConfig
from falsealarm.core.engine import AsyncEngine


async def _fetch(size: int, max_body: int) -> tuple[int, int]:
    async def slow(request):
        response = web.StreamResponse()
        await response.prepare(request)
        for start in range(0, size, 10_000):
            await response.write(b"x" * min(10_000, size - start))
            await asyncio.sleep(0.001)
        return response

    app = web.Application()
    app.router.add_get("/", slow)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    engine = AsyncEngine(ScanConfig(target="x", max_body=max_body))
    try:
        result = await engine.get(f"http://127.0.0.1:{port}/")
        return len(result["body"]), engine.stats.truncated
    finally:
        await engine.close()
        await runner.cleanup()


@pytest.mark.parametrize("size,cap,expected", [
    (300_000, 2_000_000, (300_000, 0)),  # used to stop at the first network chunk
    (300_000, 100_000, (100_000, 1)),
    (100_000, 100_000, (100_000, 0)),
])
def test_body_is_read_until_eof_or_cap(size, cap, expected):
    assert asyncio.run(_fetch(size, cap)) == expected
