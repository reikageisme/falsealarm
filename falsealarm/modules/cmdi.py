"""cmdi — OS command injection, proven by arithmetic a shell evaluated."""

from __future__ import annotations

from falsealarm.core.injection.files import detect_command_injection
from falsealarm.modules.injection import InjectionModule


class CommandInjectionModule(InjectionModule):
    name = "cmdi"
    description = "OS command injection detection (blind, time-based checks with --depth deep)"

    async def check(self, point):
        deep = self.config.depth in ("deep", "insane")
        result = await detect_command_injection(point.send, str(point.value or ""), delay=4 if deep else 0)
        if result:
            result.extra["curl"] = point.curl(result.payload)
        return result
