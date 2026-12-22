"""lfi — path traversal / local file inclusion, proven by a system file's content."""

from __future__ import annotations

from falsealarm.core.injection.files import detect_traversal
from falsealarm.modules.injection import InjectionModule


class LFIModule(InjectionModule):
    name = "lfi"
    description = "Path traversal and local file inclusion detection"

    async def check(self, point):
        baseline = await point.submission.send()
        result = await detect_traversal(point.send, str(point.value or ""), baseline.get("body") or "")
        if result:
            result.extra["curl"] = point.curl(result.payload)
        return result
