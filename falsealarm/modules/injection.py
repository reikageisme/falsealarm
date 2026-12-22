"""Shared run loop of the modules that test inputs (sqli, nosqli, ssti, xss, lfi, cmdi)."""

from __future__ import annotations

from typing import Any

from falsealarm.core.injection.requests import Point, Submission, find_submissions
from falsealarm.modules.base import BaseModule, ModuleResult


class InjectionModule(BaseModule):
    name = ""  # not a module by itself
    places = ("query", "path", "body")

    async def check(self, point: Point) -> Any:
        """Test one input; return a result with ``payload``, or None.

        The result's ``extra["curl"]`` must be set with the value really sent.
        """
        raise NotImplementedError

    async def check_login(self, submission: Submission) -> Any:
        return None

    async def run(self, target: str) -> ModuleResult:
        self._start_timer()
        results: list[dict[str, Any]] = []
        stats = {"params_tested": 0, "login_forms": 0, "vulnerable": 0}
        if not target.startswith("http"):
            target = f"http://{target}"

        def report(result: Any, submission: Submission) -> None:
            result.extra["url"] = submission.url
            if submission.method != "GET":
                result.extra["method"] = submission.method
            stats["vulnerable"] += 1
            self.logger.finding_hook(result)
            results.append(result.to_dict())

        for submission in await find_submissions(self.engine, self.config, self.name, target):
            if submission.login:
                stats["login_forms"] += 1
                bypass = await self.check_login(submission)
                if bypass:
                    report(bypass, submission)
            for point in submission.points():
                if point.where not in self.places:
                    continue
                stats["params_tested"] += 1
                result = await self.check(point)
                if result:
                    result.parameter, result.where = point.name, point.where
                    report(result, submission)
        return self._make_result(target, results, stats)
