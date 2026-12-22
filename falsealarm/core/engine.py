"""
FalseAlarm — Async HTTP Engine

The core HTTP engine built on aiohttp. Manages connection pooling,
integrates rate limiting, proxy rotation, and request fingerprinting.
Provides both single-request and batch-request interfaces.
"""

import asyncio
import ssl
import time
from urllib.parse import urljoin, urlparse

import aiohttp
import certifi
import yarl

from falsealarm.core.config import ScanConfig
from falsealarm.core.fingerprint import RequestFingerprint
from falsealarm.core.js_endpoints import same_site
from falsealarm.core.proxy import ProxyManager
from falsealarm.core.rate_limiter import TokenBucketRateLimiter
from falsealarm.core.scope import ScopeGuard


class EngineStats:
    """Live counters for the terminal dashboard and the final summary."""

    __slots__ = ("requests", "errors", "statuses", "bytes", "truncated", "started")

    def __init__(self) -> None:
        from collections import Counter

        self.requests = 0
        self.errors = 0
        self.statuses: Counter = Counter()
        self.bytes = 0
        self.truncated = 0
        self.started = time.monotonic()

    @property
    def elapsed(self) -> float:
        return max(time.monotonic() - self.started, 1e-6)

    @property
    def rps(self) -> float:
        return self.requests / self.elapsed


class AsyncEngine:
    """Asynchronous HTTP engine with connection pooling and rate limiting.

    This is the heart of FalseAlarm. All HTTP-based modules use this
    engine to send requests. It integrates:
    - Connection pooling via aiohttp.TCPConnector
    - Token bucket rate limiting
    - Request header randomization
    - Proxy rotation (HTTP/SOCKS5)
    - Automatic retry with exponential backoff
    - Graceful error handling

    Args:
        config: ScanConfig instance with scan parameters.
    """

    def __init__(self, config: ScanConfig):
        self.config = config
        self._session: aiohttp.ClientSession | None = None
        self._rate_limiter: TokenBucketRateLimiter | None = None
        self._fingerprint: RequestFingerprint | None = None
        self._proxy_manager: ProxyManager | None = None
        self._started = False
        self.stats = EngineStats()
        self._auth_headers = config.header_dict()
        self._user2_headers = config.header_dict(getattr(config, "user2", None) or [])
        self._isolated: aiohttp.ClientSession | None = None
        self._scope = ScopeGuard(config.scope, config.exclude_scope)
        self._max_body = max(1024, int(getattr(config, "max_body", 2_000_000)))

    async def start(self) -> None:
        """Initialize the HTTP session and all sub-components.

        Creates the aiohttp session with a connection pool, initializes
        rate limiting, fingerprinting, and proxy management.
        """
        if self._started:
            return

        # Initialize rate limiter
        self._rate_limiter = TokenBucketRateLimiter(
            rate=float(self.config.rate),
            burst=min(self.config.rate, 50),
            per_host_rate=float(self.config.rate) / 2,
            adaptive=self.config.adaptive_rate,
        )

        # Initialize fingerprint randomizer
        self._fingerprint = RequestFingerprint(
            random_agent=self.config.random_agent,
        )

        # Initialize proxy manager
        self._proxy_manager = ProxyManager(
            proxy=self.config.proxy,
            proxy_file=self.config.proxy_file,
        )
        await self._proxy_manager.load_proxies()

        # Health-check a proxy pool up front so dead nodes are pruned before
        # the scan starts (only worthwhile when a pool/file was supplied).
        # Kept silent to avoid polluting stdout for JSON/NDJSON pipelines.
        if self._proxy_manager.total > 1:
            await self._proxy_manager.health_check_all(timeout=min(self.config.timeout, 5))

        # Create connector
        connector = self._proxy_manager.get_connector(
            limit=self.config.threads,
            limit_per_host=10,
        )

        # Create SSL context
        ssl_ctx = ssl.create_default_context(cafile=certifi.where())
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE

        # Create timeout
        timeout = aiohttp.ClientTimeout(
            total=self.config.timeout * 2,
            connect=self.config.timeout,
            sock_read=self.config.timeout,
        )

        # Create session
        self._session = aiohttp.ClientSession(
            connector=connector,
            timeout=timeout,
            trust_env=True,
        )

        self._started = True

    def has_identity(self, name: str) -> bool:
        return name == "anonymous" or bool(self._user2_headers if name == "user2" else self._auth_headers)

    def _without_cookies(self) -> aiohttp.ClientSession:
        """A session that forgets cookies, so that one identity never borrows another's."""
        if self._isolated is None or self._isolated.closed:
            assert self._session is not None
            self._isolated = aiohttp.ClientSession(
                connector=self._session.connector, connector_owner=False, timeout=self._session.timeout,
                trust_env=True, cookie_jar=aiohttp.DummyCookieJar())
        return self._isolated

    def _may_authenticate(self, url: str) -> bool:
        """Credentials go to the target's own site and to hosts put in scope."""
        target = self.config.target or ""
        if "://" not in target:
            target = f"//{target}"
        return same_site(url, target) or (bool(self._scope.include) and self._scope.allows(url))

    async def request(self, method: str, url: str, **kwargs) -> dict:
        """Send one request; see :meth:`_request`.

        With a scope or credentials set, redirects are followed here one hop at
        a time instead of by aiohttp, so none leaves the scope and each hop is
        authenticated only if its host may see the credentials.
        """
        follow = kwargs.get("allow_redirects", True)
        if not follow or not (self._scope.active or self._auth_headers):
            return await self._request(method, url, **kwargs)
        hops = kwargs.pop("max_redirects", 10)
        kwargs["allow_redirects"] = False
        current = url
        result = await self._request(method, current, **kwargs)
        for _ in range(hops):
            location = next((v for k, v in result["headers"].items() if k.lower() == "location"), "")
            if result["status"] not in (301, 302, 303, 307, 308) or not location:
                break
            current = urljoin(current, location)
            if not current.startswith(("http://", "https://")) or not self._scope.allows(current):
                break
            if result["status"] == 303 or (result["status"] in (301, 302) and method == "POST"):
                method = "GET"
                kwargs.pop("data", None)
                kwargs.pop("json", None)
            kwargs.pop("raw_url", None)
            result = await self._request(method, current, **kwargs)
            result["redirect_url"] = current
        result["url"] = url
        return result

    async def _request(
        self,
        method: str,
        url: str,
        **kwargs,
    ) -> dict:
        """Send a single HTTP request with rate limiting and fingerprinting.

        Goes through the full pipeline:
        1. Rate limiter acquire (wait for token)
        2. Apply fingerprint headers
        3. Optional delay
        4. Send request via aiohttp
        5. Return structured response dict

        Args:
            method: HTTP method (GET, POST, HEAD, etc.)
            url: Target URL.
            **kwargs: Additional arguments passed to aiohttp request.

        Returns:
            Dict with keys: url, status, headers, body, content_length,
            title, elapsed, error, redirect_url.
        """
        if not self._started:
            await self.start()

        result = {
            "url": url,
            "status": 0,
            "headers": {},
            "body": "",
            "content_length": 0,
            "title": "",
            "elapsed": 0.0,
            "error": None,
            "redirect_url": None,
        }

        keep_bytes = kwargs.pop("keep_bytes", False)
        max_body = kwargs.pop("max_body", self._max_body)
        # Whom to ask as: None (the scan's session), "anonymous", "user" or "user2".
        identity = kwargs.pop("identity", None)
        session = self._session if identity is None else self._without_cookies()
        max_retries = 2
        backoff_times = [0.5, 1.5]

        for attempt in range(max_retries + 1):
            try:
                # Extract host for per-host rate limiting
                host = urlparse(url).hostname or ""

                # Wait for rate limiter
                await self._rate_limiter.acquire(host=host)

                # Apply delay if configured
                if self.config.delay > 0:
                    await asyncio.sleep(self.config.delay / 1000.0)

                # Build headers
                # We need to copy kwargs['headers'] if we're retrying so we don't pop it permanently
                req_kwargs = kwargs.copy()
                headers = req_kwargs.pop("headers", {}).copy()
                if self._fingerprint:
                    fp_headers = self._fingerprint.get_headers()
                    fp_headers.update(headers)
                    headers = fp_headers
                # User-supplied auth headers / cookies win over fingerprint and
                # per-request headers, so every request stays authenticated.
                # Never hand them to other sites (crt.sh, web.archive.org, ...).
                credentials = {"anonymous": {}, "user2": self._user2_headers}.get(identity or "", self._auth_headers)
                if credentials and self._may_authenticate(url):
                    headers.update(credentials)

                # Get proxy for aiohttp
                proxy = None
                if self._proxy_manager and self._proxy_manager.has_proxies:
                    proxy = self._proxy_manager.get_proxy_for_aiohttp()

                # Templates (path traversal, encoded payloads) need the URL sent
                # byte-for-byte: stop yarl from decoding %2e / collapsing "..".
                target_url = yarl.URL(url, encoded=True) if req_kwargs.pop("raw_url", False) else url

                # Send request
                self.stats.requests += 1
                start_time = time.monotonic()
                async with session.request(
                    method,
                    target_url,
                    headers=headers,
                    proxy=proxy,
                    ssl=False,
                    allow_redirects=req_kwargs.pop("allow_redirects", True),
                    **req_kwargs,
                ) as response:
                    elapsed = time.monotonic() - start_time

                    # Cap body reads so a huge/streamed response can't exhaust
                    # memory; most detection only needs the first couple of MB.
                    body = ""
                    raw = b""
                    try:
                        # read(n) returns whatever has arrived so far, not n
                        # bytes, so keep reading until EOF or the cap.
                        buf = bytearray()
                        while len(buf) <= max_body:
                            chunk = await response.content.read(max_body + 1 - len(buf))
                            if not chunk:
                                break
                            buf += chunk
                        raw = bytes(buf)
                        if len(raw) > max_body:
                            self.stats.truncated += 1
                            raw = raw[:max_body]
                        body = raw.decode(response.charset or "utf-8", errors="replace")
                    except Exception:
                        body = ""

                    # Extract title from HTML
                    title = ""
                    if "<title>" in body.lower():
                        start = body.lower().find("<title>") + 7
                        end = body.lower().find("</title>", start)
                        if end > start:
                            title = body[start:end].strip()[:200]

                    # Get redirect URL
                    redirect_url = None
                    if response.history:
                        redirect_url = str(response.url)

                    result.update(
                        {
                            "status": response.status,
                            "headers": dict(response.headers),
                            # dict() above keeps only one Set-Cookie header.
                            "cookies": list(response.cookies),
                            "set_cookies": response.headers.getall("Set-Cookie", []),
                            "body": body,
                            "content_length": len(body),
                            "title": title,
                            "elapsed": round(elapsed, 3),
                            "redirect_url": redirect_url,
                        }
                    )

                    if keep_bytes:
                        result["raw"] = raw
                    self.stats.statuses[response.status] += 1
                    self.stats.bytes += len(body)

                    # Report success to rate limiter
                    if self._rate_limiter:
                        await self._rate_limiter.report_status(success=True, status_code=response.status)

                    # If we got a valid response (even 4xx/5xx), don't retry network loop
                    break

            except aiohttp.TooManyRedirects:
                # A redirect loop is an answer: asking again gives the same one.
                self.stats.errors += 1
                result["error"] = "too_many_redirects"
                break
            except (asyncio.TimeoutError, aiohttp.ClientConnectorError, aiohttp.ClientError) as e:
                # Report failure to rate limiter
                if self._rate_limiter:
                    await self._rate_limiter.report_status(success=False)

                if attempt < max_retries:
                    await asyncio.sleep(backoff_times[attempt])
                    continue
                else:
                    self.stats.errors += 1
                    if isinstance(e, asyncio.TimeoutError):
                        result["error"] = "timeout"
                    elif isinstance(e, aiohttp.ClientConnectorError):
                        result["error"] = f"connection_error: {e}"
                    else:
                        result["error"] = f"client_error: {e}"
                    break
            except Exception as e:
                self.stats.errors += 1
                if self._rate_limiter:
                    await self._rate_limiter.report_status(success=False)
                result["error"] = f"unknown_error: {type(e).__name__}: {e}"
                break

        return result

    async def websocket(self, url: str, origin: str | None = None) -> dict:
        """Try a WebSocket handshake: ``{"open", "status", "message"}``."""
        result = {"open": False, "status": 0, "message": ""}
        if not self._scope.allows(url):
            return result
        if not self._started:
            await self.start()
        await self._rate_limiter.acquire(host=urlparse(url).hostname or "")
        self.stats.requests += 1
        headers = dict(self._auth_headers) if self._may_authenticate(url) else {}
        proxy = self._proxy_manager.get_proxy_for_aiohttp() if self._proxy_manager else None
        try:
            # The session's own timeout covers the handshake.
            async with self._session.ws_connect(url, headers=headers, proxy=proxy, ssl=False, origin=origin) as ws:
                result.update(open=True, status=101)
                try:
                    first = await ws.receive(timeout=2)
                    if first.type in (aiohttp.WSMsgType.TEXT, aiohttp.WSMsgType.BINARY):
                        text = first.data if isinstance(first.data, str) else first.data.decode("utf-8", "replace")
                        result["message"] = text[:200]
                except asyncio.TimeoutError:
                    pass
        except aiohttp.WSServerHandshakeError as e:
            result["status"] = e.status
        except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
            pass
        return result

    async def batch_request(
        self,
        urls: list[str],
        method: str = "GET",
        concurrency: int | None = None,
        callback=None,
        **kwargs,
    ) -> list[dict]:
        """Send multiple requests concurrently with a concurrency limit.

        Uses asyncio.Semaphore to control the number of concurrent
        requests. An optional callback function is called for each
        completed request.

        Args:
            urls: List of URLs to request.
            method: HTTP method for all requests.
            concurrency: Max concurrent requests. Defaults to config.threads.
            callback: Optional async or sync function called with each result.
            **kwargs: Additional arguments passed to each request.

        Returns:
            List of response dicts from request().
        """
        if not self._started:
            await self.start()

        sem = asyncio.Semaphore(concurrency or self.config.threads)
        results = []

        async def _make_request(url: str) -> dict:
            async with sem:
                result = await self.request(method, url, **kwargs)
                if callback:
                    if asyncio.iscoroutinefunction(callback):
                        await callback(result)
                    else:
                        callback(result)
                return result

        tasks = [_make_request(url) for url in urls]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        # Convert exceptions to error dicts
        final_results = []
        for i, result in enumerate(results):
            if isinstance(result, Exception):
                final_results.append(
                    {
                        "url": urls[i] if i < len(urls) else "unknown",
                        "status": 0,
                        "headers": {},
                        "body": "",
                        "content_length": 0,
                        "title": "",
                        "elapsed": 0.0,
                        "error": f"{type(result).__name__}: {result}",
                        "redirect_url": None,
                    }
                )
            else:
                final_results.append(result)

        return final_results

    async def head(self, url: str, **kwargs) -> dict:
        """Send a HEAD request."""
        return await self.request("HEAD", url, **kwargs)

    async def get(self, url: str, **kwargs) -> dict:
        """Send a GET request."""
        return await self.request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs) -> dict:
        """Send a POST request."""
        return await self.request("POST", url, **kwargs)

    async def close(self) -> None:
        """Close the HTTP session and release resources."""
        if self._isolated is not None:
            await self._isolated.close()
        if self._session and not self._session.closed:
            await self._session.close()
            # Allow time for connections to close cleanly
            await asyncio.sleep(0.1)
        self._started = False

    async def __aenter__(self) -> "AsyncEngine":
        """Async context manager entry."""
        await self.start()
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
        """Async context manager exit."""
        await self.close()
