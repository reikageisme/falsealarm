"""
ssti — server-side template injection detection.

Injects arithmetic in each major template engine's syntax and reports only when
the server evaluates two different products. It is a detector; explore a
confirmed hit with tplmap.
"""

from __future__ import annotations

from falsealarm.core.injection.ssti import SSTIDetector
from falsealarm.modules.injection import InjectionModule


class SSTIModule(InjectionModule):
    name = "ssti"
    description = "Server-side template injection detection (params, REST paths, forms, JSON)"

    async def check(self, point):
        result = await SSTIDetector(await point.submission.send()).probe(point.send)
        if result:
            result.extra["curl"] = point.curl(result.payload)
        return result
