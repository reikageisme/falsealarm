"""websocket — find WebSocket endpoints and check who may connect to them."""

from __future__ import annotations

import asyncio
import secrets
from urllib.parse import urljoin, urlparse

from falsealarm.modules.base import BaseModule, ModuleResult

PATHS = ["/", "/ws", "/websocket", "/socket.io/?EIO=4&transport=websocket", "/chat", "/api/ws", "/cable", "/hub"]


class WebSocketModule(BaseModule):
    name = "websocket"
    description = "WebSocket endpoints, and whether other sites may connect to them"

    async def run(self, target: str) -> ModuleResult:
        self._start_timer()
        if not target.startswith("http"):
            target = f"http://{target}"
        # A server that answers 403 to every handshake has no endpoint to report.
        missing = await self.engine.websocket(urljoin(target, f"/{secrets.token_hex(8)}"))
        answers = await asyncio.gather(*(self.engine.websocket(urljoin(target, path)) for path in PATHS))

        results = []
        for path, answer in zip(PATHS, answers):
            url = urljoin(target, path)
            item = {"type": "websocket", "url": url.replace("http", "ws", 1)}
            if answer["open"]:
                item.update(status="open", welcome_message=answer["message"])
                # With a session cookie, a foreign page could use the victim's session.
                if self.config.cookie or any(h.lower().startswith("cookie:") for h in self.config.headers):
                    origin = f"https://{urlparse(target).hostname}.falsealarm-oob.example.net"
                    if (await self.engine.websocket(url, origin=origin))["open"]:
                        item["any_origin"] = origin
                results.append(item)
            elif answer["status"] in (401, 403) and answer["status"] != missing["status"]:
                results.append({**item, "status": f"auth required ({answer['status']})"})
        return self._make_result(target, results, {"ws_endpoints_found": len(results)})
