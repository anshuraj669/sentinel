"""SQL injection detection: error-based, boolean-based and (light) time-based.

All payloads are read-only probes — they never modify or delete data. Time-based
probes use a single short sleep and are capped to stay polite (no DoS).
"""
from __future__ import annotations

import re

from ...context import ScanContext
from ...injection import InjectionPoint
from ...models import Finding, Severity, make_finding
from ..base import Check
from .util import baseline, dedup_points, similarity, _elapsed

# Database error signatures (presence => the input reached a SQL engine raw).
_SQL_ERRORS = re.compile(
    r"|".join(
        [
            r"you have an error in your sql syntax",
            r"warning: mysqli?",
            r"unclosed quotation mark after the character string",
            r"quoted string not properly terminated",
            r"pg_query\(\)|pg_exec\(\)|postgresql.*error",
            r"sqlite3?::|sqlite_error|unrecognized token",
            r"ora-\d{5}",
            r"microsoft ole db provider for sql server",
            r"odbc sql server driver",
            r"sqlstate\[",
            r"syntax error at or near",
            r"mysql_fetch_|supplied argument is not a valid mysql",
        ]
    ),
    re.I,
)

_ERROR_PAYLOADS = ["'", '"', "')", "';", "\\"]
# (true, false) pairs covering string and numeric contexts.
_BOOLEAN_PAIRS = [
    ("' AND '1'='1", "' AND '1'='2"),
    ('" AND "1"="1', '" AND "1"="2'),
    (" AND 1=1", " AND 1=2"),
    ("' OR '1'='1' -- ", "' AND '1'='2' -- "),
]
_TIME_PAYLOADS = [
    "' AND SLEEP(3)-- -",
    "'; WAITFOR DELAY '0:0:3'-- -",
    "' OR pg_sleep(3)-- -",
]
_SLEEP = 3.0


class SQLInjectionCheck(Check):
    id = "sqli"
    name = "SQL injection"
    category = "Injection"
    needs_home = False

    async def run(self, ctx: ScanContext) -> list[Finding]:
        if not ctx.injection_points:
            return []
        findings: list[Finding] = []
        for point in dedup_points(ctx.injection_points, ctx.config.max_injection_points):
            finding = await self._test(ctx, point)
            if finding:
                findings.append(finding)
        return findings

    async def _test(self, ctx: ScanContext, point: InjectionPoint) -> Finding | None:
        base_body, base_time = await baseline(ctx, point)

        # 1) Error-based: a stray quote that surfaces a DB error.
        for payload in _ERROR_PAYLOADS:
            resp = await ctx.send(point, point.baseline_value + payload)
            if resp is None:
                continue
            body = resp.text or ""
            if _SQL_ERRORS.search(body) and not _SQL_ERRORS.search(base_body):
                m = _SQL_ERRORS.search(body)
                return self._finding(
                    point,
                    "error-based",
                    f"Injecting `{payload}` produced a database error: "
                    f"…{body[max(0, m.start() - 20):m.end() + 20].strip()}…",
                )

        # 2) Boolean-based: a TRUE condition matches the page, a FALSE one differs.
        for true_p, false_p in _BOOLEAN_PAIRS:
            rt = await ctx.send(point, point.baseline_value + true_p)
            rf = await ctx.send(point, point.baseline_value + false_p)
            if rt is None or rf is None:
                continue
            true_sim = similarity(base_body, rt.text or "")
            false_sim = similarity(base_body, rf.text or "")
            if true_sim > 0.95 and false_sim < 0.75 and (true_sim - false_sim) > 0.2:
                return self._finding(
                    point,
                    "boolean-based (blind)",
                    f"`…{true_p}` returned the normal page while `…{false_p}` "
                    f"returned a different one (similarity {true_sim:.2f} vs "
                    f"{false_sim:.2f}), indicating the condition is run as SQL.",
                )

        # 3) Time-based (blind): a single short sleep noticeably delays the response.
        if base_time < 1.5:
            for payload in _TIME_PAYLOADS:
                resp = await ctx.send(point, point.baseline_value + payload)
                if resp is None:
                    continue
                if _elapsed(resp) >= _SLEEP - 0.7:
                    # Confirm it wasn't a fluke: a no-sleep variant should be fast.
                    confirm = await ctx.send(point, point.baseline_value + "' AND SLEEP(0)-- -")
                    if confirm is not None and _elapsed(confirm) < _SLEEP - 1.0:
                        return self._finding(
                            point,
                            "time-based (blind)",
                            f"A `SLEEP(3)` payload delayed the response by "
                            f"~{_elapsed(resp):.1f}s while the baseline was "
                            f"{base_time:.1f}s.",
                        )
                    break
        return None

    def _finding(self, point: InjectionPoint, technique: str, evidence: str) -> Finding:
        where = "form field" if point.where == "form" else "URL parameter"
        return make_finding(
            check=self.id,
            title=f"SQL injection in {where} '{point.param}' ({technique})",
            severity=Severity.CRITICAL,
            category=self.category,
            what_it_means=(
                "Input from this field is being mixed directly into database "
                "queries. An attacker can read, change, or delete your entire "
                "database — customer records, orders, passwords — and sometimes take "
                "over the server. This is one of the most serious flaws a site can "
                "have."
            ),
            recommendation=(
                "Stop building SQL by gluing strings together. Use parameterised "
                "queries / prepared statements (or your ORM's safe query builder) so "
                "user input is always treated as data, never as code. Then give the "
                "database account only the permissions it actually needs."
            ),
            location=f"{point.method} {point.url} (param: {point.param})",
            evidence=evidence,
            references=["https://owasp.org/www-community/attacks/SQL_Injection"],
        )
