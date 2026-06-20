"""Command-line interface: `sentinel https://example.com`."""
from __future__ import annotations

import asyncio
import json as _json
import sys

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .core.codescan import CodeScanResult, scan_code
from .core.models import Finding, ScanResult, Severity
from .core.ownership import OwnershipUnverified
from .core.scanner import scan

app = typer.Typer(add_completion=False, help="One-click website security auditor.")
console = Console()

_SEV_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}
_GRADE_STYLE = {"A": "bold green", "B": "green", "C": "yellow", "D": "orange3", "F": "bold red"}


def _render(result: ScanResult) -> None:
    grade_style = _GRADE_STYLE.get(result.grade, "white")
    header = Text()
    header.append(f"  {result.grade}  ", style=f"reverse {grade_style}")
    header.append(f"  Score {result.score}/100\n", style=grade_style)
    header.append(result.headline, style="bold")
    if result.profile == "deep":
        header.append(
            f"\n[deep scan] {result.pages_scanned} pages · "
            f"{result.params_tested} params tested · {result.requests_made} requests",
            style="dim",
        )
    console.print(Panel(header, title=f"Sentinel report — {result.target}", expand=False))

    if not result.reachable:
        console.print("[red]Site was not reachable.[/red]")
        return

    counts = result.summary
    summary_line = "  ".join(
        f"[{_SEV_STYLE[s]}]{counts.get(s.value, 0)} {s.value}[/]"
        for s in Severity
        if counts.get(s.value, 0)
    )
    console.print(summary_line or "[green]No issues found.[/green]")
    console.print()

    if not result.findings:
        console.print("[green]✓ No issues detected by the current checks.[/green]")
        return

    _print_findings(result.findings)


def _print_findings(findings: list[Finding]) -> None:
    for f in findings:
        table = Table(show_header=False, box=None, padding=(0, 1))
        table.add_column(justify="left", no_wrap=True)
        table.add_column()
        sev = Severity(f.severity)
        table.add_row(
            Text(sev.value.upper(), style=_SEV_STYLE[sev]),
            Text(f.title, style="bold"),
        )
        table.add_row("", Text(f.what_it_means, style="default"))
        table.add_row("", Text(f"Fix: {f.recommendation}", style="green"))
        if f.location:
            table.add_row("", Text(f"Where: {f.location}", style="cyan"))
        if f.evidence:
            table.add_row("", Text(f"Evidence: {f.evidence}", style="dim"))
        console.print(table)
        console.print()


def _render_code(result: CodeScanResult) -> None:
    grade_style = _GRADE_STYLE.get(result.grade, "white")
    header = Text()
    header.append(f"  {result.grade}  ", style=f"reverse {grade_style}")
    header.append(f"  Score {result.score}/100\n", style=grade_style)
    header.append(result.headline, style="bold")
    header.append(
        f"\n[code scan] {result.files_scanned} files · "
        f"{result.lines_scanned} lines scanned",
        style="dim",
    )
    console.print(Panel(header, title=f"Sentinel code scan — {result.root}", expand=False))

    counts = result.summary
    summary_line = "  ".join(
        f"[{_SEV_STYLE[s]}]{counts.get(s.value, 0)} {s.value}[/]"
        for s in Severity
        if counts.get(s.value, 0)
    )
    console.print(summary_line or "[green]No issues found.[/green]")
    console.print()

    if not result.findings:
        console.print("[green]✓ No issues detected in your code by the current rules.[/green]")
        return

    _print_findings(result.findings)
    if result.truncated:
        console.print("[yellow]Output truncated — too many findings; fix the above and re-run.[/yellow]")


def _apply_fail_on(findings: list[Finding], fail_on: str) -> None:
    if fail_on == "none":
        return
    try:
        threshold = Severity(fail_on).rank
    except ValueError:
        console.print(f"[red]Invalid --fail-on value: {fail_on}[/red]")
        raise typer.Exit(2)
    worst = max((Severity(f.severity).rank for f in findings), default=-1)
    if worst >= threshold:
        raise typer.Exit(1)


@app.command()
def main(
    url: str = typer.Argument(..., help="Website URL to scan — or a local path when --code is set."),
    code: bool = typer.Option(
        False,
        "--code",
        help="Scan a local codebase (static analysis) for vulnerabilities and fixes, "
        "instead of a live website. The argument is a directory or file path.",
    ),
    deep: bool = typer.Option(
        False,
        "--deep",
        help="Deep mode: crawl the site and run active injection tests "
        "(SQLi, XSS, command injection, …). Only for sites you own/are allowed "
        "to test.",
    ),
    yes: bool = typer.Option(
        False, "--yes", "-y", help="Skip the deep-mode authorization prompt."
    ),
    verify_token: str = typer.Option(
        None,
        "--verify-token",
        help="Deep mode only: the ownership token your site serves at "
        "/.well-known/sentinel-verify-<token>.txt. Required to prove you control "
        "the domain.",
    ),
    json_out: bool = typer.Option(False, "--json", help="Output raw JSON instead."),
    fail_on: str = typer.Option(
        "none",
        "--fail-on",
        help="Exit non-zero if a finding at/above this severity exists "
        "(critical|high|medium|low|none). Useful in CI.",
    ),
) -> None:
    # Local codebase (static analysis) scan — read-only, offline, no auth needed.
    if code:
        try:
            result = scan_code(url)
        except ValueError as exc:
            console.print(f"[red]{exc}[/red]")
            raise typer.Exit(2)
        if json_out:
            console.print_json(result.model_dump_json())
        else:
            _render_code(result)
        _apply_fail_on(result.findings, fail_on)
        return

    if deep and not yes and not json_out:
        console.print(
            "[yellow]Deep mode actively attacks the target with "
            "(non-destructive) payloads.[/yellow]"
        )
        if not typer.confirm(f"Do you own or have permission to test {url}?"):
            console.print("Aborted.")
            raise typer.Exit(1)

    try:
        result = asyncio.run(
            scan(
                url,
                profile="deep" if deep else "standard",
                verification_token=verify_token,
            )
        )
    except OwnershipUnverified as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1)

    if json_out:
        console.print_json(result.model_dump_json())
    else:
        _render(result)

    _apply_fail_on(result.findings, fail_on)


if __name__ == "__main__":
    app()
