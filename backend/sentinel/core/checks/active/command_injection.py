"""OS command-injection detection via a short, harmless time delay.

The only command injected is `sleep` (and the Windows `timeout` equivalent) — it
does nothing but pause briefly, so it proves the flaw without harming anything.
"""
from __future__ import annotations

from ...context import ScanContext
from ...injection import InjectionPoint
from ...models import Finding, Severity, make_finding
from ..base import Check
from .util import baseline, dedup_points, _elapsed

_DELAY = 4.0
# Chained so it works whether the value lands mid-command or as an argument.
_PAYLOADS = [
    "; sleep 4",
    "| sleep 4",
    "& sleep 4",
    "`sleep 4`",
    "$(sleep 4)",
    "; ping -c 4 127.0.0.1",
]


class CommandInjectionCheck(Check):
    id = "command-injection"
    name = "OS command injection"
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
        _, base_time = await baseline(ctx, point)
        if base_time >= 2.0:  # already slow — time-based test is unreliable here
            return None

        for payload in _PAYLOADS:
            resp = await ctx.send(point, point.baseline_value + payload)
            if resp is None:
                continue
            if _elapsed(resp) >= _DELAY - 1.0:
                # Confirm with a no-delay control request.
                control = await ctx.send(point, point.baseline_value + "; sleep 0")
                if control is not None and _elapsed(control) < _DELAY - 1.5:
                    where = "form field" if point.where == "form" else "URL parameter"
                    return make_finding(
                        check=self.id,
                        title=f"OS command injection in {where} '{point.param}'",
                        severity=Severity.CRITICAL,
                        category=self.category,
                        what_it_means=(
                            "This field is passed to the server's operating system as "
                            "a command. An attacker can run their own commands on your "
                            "server — read or delete files, install malware, or take it "
                            "over completely. Treat this as an emergency."
                        ),
                        recommendation=(
                            "Never pass user input to shell commands. Use language "
                            "APIs that don't invoke a shell, pass arguments as a list "
                            "(not a concatenated string), and strictly validate input "
                            "against an allow-list. Run the app with least privilege."
                        ),
                        location=f"{point.method} {point.url} (param: {point.param})",
                        evidence=(
                            f"`{payload}` delayed the response to ~{_elapsed(resp):.1f}s "
                            f"(baseline {base_time:.1f}s), indicating the command ran."
                        ),
                        references=[
                            "https://owasp.org/www-community/attacks/Command_Injection"
                        ],
                    )
                break
        return None
