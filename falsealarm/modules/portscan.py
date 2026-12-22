import asyncio
from typing import Any
from urllib.parse import urlparse

from falsealarm.core.utils import parse_ports
from falsealarm.modules.base import BaseModule, ModuleResult


class PortScanModule(BaseModule):
    name = "portscan"
    description = "Async TCP Port Scanner"

    # Common ports for fast scanning
    TOP_PORTS = [
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
        993, 995, 1723, 3306, 3389, 5900, 8080, 8443, 27017, 6379,
        11211, 9200, 5432, 1433, 1521, 8000, 8008, 8888,
        3000, 5000, 5601, 8081, 9000, 9090, 9443, 10443
    ]

    async def run(self, target: str) -> ModuleResult:
        self._start_timer()
        results: list[dict[str, Any]] = []
        edge_provider = self.config.waf_name if self.config.waf_detected else None
        stats = {
            "ports_scanned": 0,
            "open_ports": 0,
            "closed_ports": 0,
            "network_context": "cdn_edge" if edge_provider else "target_host",
            "edge_provider": edge_provider,
        }

        # Parse target to get hostname/IP
        if target.startswith("http"):
            target = urlparse(target).hostname or target

        # Determine ports to scan
        ports_to_scan = self.TOP_PORTS
        if self.config.ports:
            ports_to_scan = list(range(1, 65536)) if self.config.ports == "all" else [
                p for p in parse_ports(self.config.ports) if 0 < p < 65536]
            if not ports_to_scan:
                self.logger.warning(f"No valid port in '{self.config.ports}'. Using the common ports.")
                ports_to_scan = self.TOP_PORTS
        if self.config.proxy or self.config.proxy_file:
            self.logger.warning("portscan connects directly: it does not use the proxy.")

        self.logger.info(f"Scanning {len(ports_to_scan)} TCP ports on {target}...")
        if edge_provider:
            self.logger.warning(
                f"{target} resolves through {edge_provider}; open ports describe the edge network, "
                "not confirmed origin exposure."
            )

        # Connection timeout
        conn_timeout = max(1, self.config.timeout // 2)
        sem = asyncio.Semaphore(self.config.threads * 2) # Port scanning can handle higher concurrency

        async def scan_port(port: int):
            async with sem:
                stats["ports_scanned"] += 1
                try:
                    # Async socket connection
                    coro = asyncio.open_connection(target, port)
                    reader, writer = await asyncio.wait_for(coro, timeout=conn_timeout)
                    writer.close()
                    await writer.wait_closed()

                    stats["open_ports"] += 1
                    return {
                        "type": "port",
                        "target": target,
                        "port": port,
                        "state": "open",
                        "protocol": "tcp",
                        "network_context": "cdn_edge" if edge_provider else "target_host",
                        "edge_provider": edge_provider,
                    }
                except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
                    stats["closed_ports"] += 1
                    return None
                except Exception as e:
                    self.logger.debug(f"Error scanning port {port}: {e}")
                    return None

        # Gather tasks
        tasks = [scan_port(port) for port in ports_to_scan]
        scan_results = await asyncio.gather(*tasks)

        for r in scan_results:
            if r:
                results.append(r)

        return self._make_result(target, results, stats)
