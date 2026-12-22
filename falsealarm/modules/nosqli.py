"""
nosqli — NoSQL injection detection (operator injection, JS boolean, auth-bypass).

Rewrites ``id=1`` into MongoDB operator form (``id[$ne]=1``, or ``{"$ne": 1}`` in
JSON) and compares responses, appends ``$where`` JS boolean payloads, watches
for NoSQL driver errors, and tries operator-based login bypass. Detection only.
"""

from __future__ import annotations

import re

from falsealarm.core.injection.nosqli import (
    NoSQLiDetector,
    NoSQLLoginProbe,
    detect_json_login_bypass,
    detect_nosql_auth_bypass,
)
from falsealarm.modules.injection import InjectionModule


class NoSQLiModule(InjectionModule):
    name = "nosqli"
    description = "NoSQL injection detection (operator injection, login bypass)"

    async def check(self, point):
        detector = NoSQLiDetector(await point.submission.send())
        result = await detector.error_based(point.append)
        if not result and point.where != "path":
            result = await detector.operator_injection(
                lambda _: point.send({"$ne": point.value}), lambda _: point.send({"$eq": point.value}))
            if result:
                result.extra["curl"] = point.curl({"$ne": point.value})
        result = result or await detector.js_boolean(point.append)
        if result:
            result.extra.setdefault("curl", point.curl(point.appended(result.payload)))
        return result

    async def check_login(self, submission):
        user, secret = submission.credentials()
        if not user or not secret:
            return None
        sent: list[str] = []

        async def submit(changes) -> dict:
            sent.append(submission.curl(changes))
            return await submission.send(changes)

        if submission.kind == "json":
            result = await detect_json_login_bypass(
                lambda name, password: submit({user: name, secret: password}), user.path, secret.path)
        else:
            names = {str(user.path[-1]): user, str(secret.path[-1]): secret}

            async def submit_form(fields: dict) -> dict:
                changes = {}
                for field, value in fields.items():
                    name, operator = re.fullmatch(r"(.*?)(?:\[(\$\w+)\])?", field).groups()
                    changes[names[name]] = {operator: value} if operator else value
                return await submit(changes)

            result = await detect_nosql_auth_bypass(
                NoSQLLoginProbe(submit=submit_form, user_field=str(user.path[-1]), pass_field=str(secret.path[-1])))
        if result:
            result.extra["curl"] = sent[-2]  # follows_input ends with the bypass, then its control
        return result
