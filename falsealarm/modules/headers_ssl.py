import asyncio
import re
import socket
import ssl
from typing import Any
from urllib.parse import urlparse

from falsealarm.modules.base import BaseModule, ModuleResult


class HeadersSSLModule(BaseModule):
    name = "ssl"
    description = "Analyze Security Headers and SSL/TLS Certificates"

    async def run(self, target: str) -> ModuleResult:
        self._start_timer()
        results: list[dict[str, Any]] = []
        stats = {"ssl_valid": False, "security_headers_count": 0}

        # Handle formatting
        if not target.startswith("http"):
            target = f"https://{target}"
        parsed = urlparse(target)
        hostname = parsed.hostname or target
        port = parsed.port or (443 if parsed.scheme == "https" else 80)

        # 1. Analyze HTTP Headers via aiohttp engine
        try:
            response = await self.engine.get(target, allow_redirects=False)
            if not response.get("error"):
                headers = response.get("headers", {})
                results.extend(self._weak_cookies(target, parsed.scheme, response.get("set_cookies") or []))
                if parsed.scheme == "http":
                    location = next(
                        (v for k, v in headers.items() if k.lower() == "location"),
                        "",
                    )
                    results.append({
                        "type": "https_redirect",
                        "target": target,
                        "status": response.get("status"),
                        "location": location,
                        "secure": location.lower().startswith("https://"),
                    })
                    return self._make_result(target, results, stats)

                # Check standard security headers
                security_headers = {
                    "Strict-Transport-Security": "HSTS",
                    "Content-Security-Policy": "CSP",
                    "X-Frame-Options": "X-Frame-Options",
                    "X-Content-Type-Options": "X-Content-Type-Options",
                    "Referrer-Policy": "Referrer-Policy",
                    "Permissions-Policy": "Permissions-Policy"
                }

                found_headers = {}
                for header_name, common_name in security_headers.items():
                    # Case insensitive header lookup
                    value = next((v for k, v in headers.items() if k.lower() == header_name.lower()), None)
                    if value:
                        found_headers[common_name] = value
                        stats["security_headers_count"] += 1

                results.append({
                    "type": "security_headers",
                    "target": target,
                    "headers_found": found_headers,
                    "missing_headers": [h for h, c in security_headers.items() if c not in found_headers]
                })
        except Exception as e:
            self.logger.debug(f"Headers analysis failed: {e}")

        # 2. Analyze SSL Certificate (if HTTPS)
        if self.config.proxy or self.config.proxy_file:
            self.logger.warning("The TLS certificate check connects directly, so it is skipped when a proxy is set.")
        elif port == 443 or parsed.scheme == "https":
            ssl_info = await self._get_ssl_cert(hostname, port)
            if ssl_info:
                stats["ssl_valid"] = bool(ssl_info.get("valid"))
                results.append({
                    "type": "ssl_certificate",
                    "target": hostname,
                    **ssl_info
                })

        return self._make_result(target, results, stats)

    @staticmethod
    def _weak_cookies(target: str, scheme: str, set_cookies: list[str]) -> list[dict[str, Any]]:
        """Session cookies that miss a flag. Other cookies are often meant to be readable."""
        weak = []
        for raw in set_cookies:
            name = raw.split("=", 1)[0].strip()
            flags = {part.split("=")[0].strip().lower() for part in raw.split(";")[1:]}
            if not re.search(r"sess|sid$|auth|jwt|(?:access|refresh|id)_?token|remember", name, re.I) \
                    or re.search(r"csrf|xsrf", name, re.I):
                continue
            expected = ["HttpOnly", "SameSite"] + (["Secure"] if scheme == "https" else [])
            missing = [flag for flag in expected if flag.lower() not in flags]
            if missing:
                weak.append({"type": "cookie_flags", "target": target, "cookie": name, "missing": missing})
        return weak

    async def _get_ssl_cert(self, hostname: str, port: int) -> dict[str, Any]:
        """Fetch SSL certificate information asynchronously using thread execution."""
        def fetch_cert():
            context = ssl.create_default_context()
            try:
                with socket.create_connection((hostname, port), timeout=5) as sock:
                    with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                        cert = ssock.getpeercert(binary_form=False)
                        if not cert:
                            return None

                        # Parse Issuer
                        issuer = {}
                        for rdn in cert.get("issuer", []):
                            for key, val in rdn:
                                issuer[key] = val

                        # Parse Subject
                        subject = {}
                        for rdn in cert.get("subject", []):
                            for key, val in rdn:
                                subject[key] = val

                        # Parse SANs
                        sans = []
                        for method, val in cert.get("subjectAltName", []):
                            sans.append(val)

                        return {
                            "valid": True,
                            "issuer": issuer.get("organizationName", issuer.get("commonName", "Unknown")),
                            "subject": subject.get("commonName", hostname),
                            "valid_from": cert.get("notBefore", ""),
                            "valid_to": cert.get("notAfter", ""),
                            "sans": sans,
                            "version": cert.get("version", ""),
                            "serialNumber": cert.get("serialNumber", "")
                        }
            except Exception as e:
                self.logger.debug(f"SSL fetch failed for {hostname}: {e}")
                return {"valid": False, "error": f"{type(e).__name__}: {e}"}

        return await asyncio.to_thread(fetch_cert)
