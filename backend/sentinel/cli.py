"""Command-line interface.

  sentinel .            # deep-scan the current project (code + deps + git history)
  sentinel ./path       # deep-scan a specific project directory
  sentinel login        # connect this terminal to your account
  sentinel whoami / logout

The terminal does one thing: it **deep-scans a project you have access to** —
static analysis of a whole codebase plus its dependencies and git history,
offline and read-only. It cannot be pointed at a live website (passive website
scanning lives in the web app and REST API, not the terminal).

`scan` is the default command, so `sentinel <path>` is shorthand for
`sentinel scan <path>`. When you're logged in, every scan you run is saved to
your account's history automatically.
"""
from __future__ import annotations

import sys

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import auth
from .core.codescan import CodeScanResult, scan_code
from .core.models import Finding, Severity

_app = typer.Typer(add_completion=False, help="One-click website security auditor.")
console = Console()

_SEV_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}
_GRADE_STYLE = {"A": "bold green", "B": "green", "C": "yellow", "D": "orange3", "F": "bold red"}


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
        if f.compliance:
            table.add_row("", Text(f"Compliance: {' · '.join(f.compliance)}", style="magenta"))
        console.print(table)
        console.print()


def _render_code(result: CodeScanResult) -> None:
    grade_style = _GRADE_STYLE.get(result.grade, "white")
    header = Text()
    header.append(f"  {result.grade}  ", style=f"reverse {grade_style}")
    header.append(f"  Score {result.score}/100\n", style=grade_style)
    header.append(result.headline, style="bold")
    header.append(
        f"\n[{'deep ' if result.deep else ''}code scan] {result.files_scanned} files · "
        f"{result.lines_scanned} lines · {result.rules_run} rules · "
        f"{result.duration_seconds}s",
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
    if result.suppressed:
        total = sum(result.suppressed.values())
        worst = sorted(result.suppressed.items(), key=lambda kv: -kv[1])[:3]
        detail = ", ".join(f"{rid} ×{n}" for rid, n in worst)
        console.print(
            f"[yellow]{total} further occurrence(s) not listed individually "
            f"(most repeated: {detail}). The whole project was still scanned.[/yellow]"
        )
    elif result.truncated:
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


def _sync(result, *, profile: str, target: str, no_sync: bool, json_out: bool) -> None:
    """Save the scan to the user's account if they're logged in."""
    if no_sync:
        return
    if auth.get_credentials() is None:
        if not json_out:
            console.print(
                "[dim]Tip: run [bold]sentinel login[/bold] to save scans to your "
                "account's dashboard.[/dim]"
            )
        return
    try:
        scan_id = auth.sync_result(result.model_dump(mode="json"), profile=profile, target=target)
    except auth.AuthError as exc:
        if not json_out:
            console.print(f"[yellow]Could not sync to your account: {exc}[/yellow]")
        return
    if scan_id is not None and not json_out:
        console.print(f"[green]✓ Saved to your Sentinel account (scan #{scan_id}).[/green]")


@_app.command()
def scan(
    path: str = typer.Argument(
        ".", help="Project directory or file to deep-scan (default: current directory)."),
    code: bool = typer.Option(
        True, "--code/--no-code", hidden=True,
        help="Deep project scan (the only mode); accepted for compatibility."),
    fast: bool = typer.Option(
        False, "--fast",
        help="Stop early once a rule has matched many times. The default is a full "
             "deep scan of the whole project."),
    json_out: bool = typer.Option(False, "--json", help="Output raw JSON instead."),
    no_sync: bool = typer.Option(
        False, "--no-sync", help="Don't save this scan to your Sentinel account."),
    fail_on: str = typer.Option(
        "none", "--fail-on",
        help="Exit non-zero if a finding at/above this severity exists "
        "(critical|high|medium|low|none). Useful in CI.",
    ),
) -> None:
    """Deep-scan a project you have access to — its code, dependencies and git history.

    This is the terminal's only scan: read-only, offline static analysis. Pointing
    it at a live website isn't supported (use the web app for passive website
    checks).
    """
    try:
        result = scan_code(path, deep=not fast)
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        if _looks_like_url(path):
            console.print(
                "[yellow]The terminal only deep-scans local projects, not websites. "
                "Pass a path (e.g. `sentinel .`); scan websites from the web app.[/yellow]"
            )
        raise typer.Exit(2)

    if json_out:
        console.print_json(result.model_dump_json())
    else:
        _render_code(result)

    _sync(result, profile="code", target=result.root, no_sync=no_sync, json_out=json_out)
    _apply_fail_on(result.findings, fail_on)


def _looks_like_url(value: str) -> bool:
    """A best-effort guess that the user passed a website instead of a path."""
    v = value.strip().lower()
    return "://" in v or (("." in v) and "/" not in v and " " not in v)


# --------------------------------------------------------------------------- #
# Account commands — log in on the website, use the CLI in your terminal.
# --------------------------------------------------------------------------- #

@_app.command()
def login(
    url: str = typer.Option(
        None, "--url",
        help=f"Your Sentinel website URL (default: $SENTINEL_WEB_URL or {auth.DEFAULT_WEB_URL})."),
    no_browser: bool = typer.Option(
        False, "--no-browser", help="Print the login URL instead of opening a browser."),
) -> None:
    """Connect this terminal to your Sentinel account via the website (browser login)."""
    console.print("Opening your browser to sign in…")
    try:
        creds = auth.login(url, open_browser=not no_browser)
    except auth.AuthError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1)
    who = creds.email or "your account"
    console.print(f"[green]✓ Logged in as {who}.[/green] Scans you run will now sync to your dashboard.")


@_app.command()
def logout() -> None:
    """Disconnect this terminal from your Sentinel account."""
    auth.logout()
    console.print("[green]✓ Logged out.[/green]")


@_app.command()
def whoami() -> None:
    """Show the account this terminal is logged in as."""
    try:
        info = auth.whoami()
    except auth.AuthError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1)
    if not info:
        console.print("Not logged in. Run [bold]sentinel login[/bold].")
        raise typer.Exit(1)
    creds = auth.get_credentials()
    console.print(f"[green]{info.get('email', 'logged in')}[/green] @ {creds.base_url if creds else ''}")


# `scan` is the default command: route a bare `sentinel <url>` to it, while still
# exposing the named account commands.
_KNOWN_COMMANDS = {"scan", "login", "logout", "whoami"}


def _route_argv(argv: list[str]) -> list[str]:
    if not argv or argv[0] in _KNOWN_COMMANDS or argv[0] in ("--help", "-h"):
        return argv
    return ["scan", *argv]


def app() -> None:
    """Console-script entry point (see pyproject `project.scripts`)."""
    sys.argv = [sys.argv[0], *_route_argv(sys.argv[1:])]
    _app()


if __name__ == "__main__":
    app()
