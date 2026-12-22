"""xss — reflected cross-site scripting detection on URLs and GET forms."""

from __future__ import annotations

from falsealarm.core.injection.xss import detect_reflected_xss
from falsealarm.modules.injection import InjectionModule


class XSSModule(InjectionModule):
    name = "xss"
    description = "Reflected XSS detection, proven on the parsed page"
    places = ("query", "path")

    async def check(self, point):
        if point.submission.method != "GET":
            return None
        result = await detect_reflected_xss(point.send)
        if result:
            result.extra["curl"] = point.curl(result.payload)
        return result
