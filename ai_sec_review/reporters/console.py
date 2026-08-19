"""Rich console reporter."""
from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

console = Console()

CATEGORY_LABELS = {
    "hallucinations": "Hallucination",
    "security": "Security",
    "memory_safety": "Memory Safety",
    "ai_deep_scan": "AI Deep Scan",
    "syntax": "Syntax",
}

SEVERITY_COLOR = {
    "critical": "red",
    "high": "orange1",
    "medium": "yellow",
    "low": "dim",
    "info": "blue",
}

_MAX_ISSUES = 50


def render_console(result, config=None, verbose: bool = False) -> None:
    """Print a validation result to the console."""
    min_score = config.min_score if config else 70

    console.print(f"\n[bold]Analyzing:[/bold] {result.file_path}")
    console.print("=" * 60)

    score = result.trust_score
    if score >= 80:
        icon, color = "[PASS]", "green"
    elif score >= 60:
        icon, color = "[WARN]", "yellow"
    else:
        icon, color = "[FAIL]", "red"

    console.print(f"\nTrust Score: [{color}]{score}/100[/{color}] {icon}\n")

    if result.categories:
        table = Table(show_header=True, header_style="bold")
        table.add_column("Category", style="cyan")
        table.add_column("Score", justify="right")
        table.add_column("Issues", justify="left")

        for name, cat in result.categories.items():
            critical = sum(1 for i in cat.issues if i.severity == "critical")
            issue_str = f"{len(cat.issues)} issues"
            if critical:
                issue_str += f" ({critical} critical)"
            table.add_row(CATEGORY_LABELS.get(name, name), str(cat.score), issue_str)

        console.print(table)
        console.print()

    if verbose:
        issues = result.all_issues
        label = "All Issues"
    else:
        issues = result.critical_issues + result.high_issues
        label = "Critical/High Issues"

    if issues:
        console.print(f"[bold]{label}:[/bold]\n")
        for issue in issues[:_MAX_ISSUES]:
            line_info = f"Line {issue.line}: " if issue.line else ""
            color = SEVERITY_COLOR.get(issue.severity, "white")
            console.print(
                f"  [{color}]{issue.severity.upper():8}[/{color}] "
                f"[cyan]{issue.category}[/cyan] {line_info}{issue.message}"
            )
            if issue.suggestion:
                console.print(f"    -> {issue.suggestion}")
        if len(issues) > _MAX_ISSUES:
            console.print(f"  ... and {len(issues) - _MAX_ISSUES} more")
        console.print()

    passed = score >= min_score and not result.critical_issues
    if passed:
        console.print(Panel("[green]PASSED[/green]", expand=False))
    else:
        console.print(Panel(
            f"[red]FAILED[/red]\nScore below {min_score} or critical issues found",
            expand=False,
        ))
