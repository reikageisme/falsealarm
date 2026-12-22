"""
sqli — SQL injection detection (URL parameters, REST paths, forms, JSON bodies).

Runs error-, boolean- and time-based checks on every input, re-verifying each
hit so single-response flukes never become findings, and tries the classic
``' OR '1'='1`` bypass on logins. It is a detector: hand confirmed findings to
sqlmap to demonstrate impact.
"""

from __future__ import annotations

from falsealarm.core.sqli.detector import LoginProbe, SQLiDetector, detect_auth_bypass
from falsealarm.modules.injection import InjectionModule


class SQLiModule(InjectionModule):
    name = "sqli"
    description = "SQL injection detection (params, REST paths, forms, JSON, login auth-bypass)"

    async def check(self, point):
        detector = SQLiDetector(await point.submission.send(), time_delay=int(self.config.sqli_delay or 5))
        result = await detector.probe_parameter(point.append, self._techniques())
        if result:
            result.extra["curl"] = point.curl(point.appended(result.payload))
        return result

    async def check_login(self, submission):
        user, secret = submission.credentials()
        if not user or not secret:
            return None

        async def submit(username: str, password: str) -> dict:
            return await submission.send({user: username, secret: password})

        result = await detect_auth_bypass(LoginProbe(submit=submit))
        if result:
            result.parameter = user.name
            result.extra["curl"] = submission.curl({user: result.payload, secret: result.payload})
        return result

    def _techniques(self) -> tuple[str, ...]:
        picked = tuple(t.strip().lower() for t in self.config.sqli_techniques or ()
                       if t.strip().lower() in ("error", "boolean", "time"))
        # Time-based is slow and noisy; include it only on deeper profiles.
        deep = self.config.depth in ("deep", "insane")
        return picked or (("error", "boolean", "time") if deep else ("error", "boolean"))
