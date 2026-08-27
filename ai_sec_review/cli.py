"""AI-SecReview CLI - AI generated code security scanner."""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Optional

import click

from ai_sec_review import __version__
from ai_sec_review.config import Config
from ai_sec_review.reporters import (
    BINARY_REPORTERS,
    FORMATS,
    render_console,
    render_html,
    render_json,
    render_sarif,
)
from ai_sec_review.validator import Validator

_STRING_REPORTERS = {
    "json": render_json,
    "sarif": render_sarif,
    "html": render_html,
}


@click.command()
@click.argument("path", type=click.Path(exists=True), required=True)
@click.option(
    "--format", "-f", "fmt",
    type=click.Choice(FORMATS), default="console",
    help="Output format",
)
@click.option(
    "--output", "-o", "output",
    type=click.Path(), default=None,
    help="Write report to a file (json/sarif/html)",
)
@click.option(
    "--json", "json_flag", is_flag=True,
    help="Alias for --format json",
)
@click.option(
    "--verbose", "-v", is_flag=True,
    help="Show all severity levels (not just critical/high)",
)
@click.option(
    "--min-score", "min_score",
    type=click.IntRange(0, 100), default=None,
    help="Override minimum trust score to pass (0-100)",
)
@click.option(
    "--config", "config_path",
    type=click.Path(exists=True), default=None,
    help="Path to config YAML file",
)
@click.option(
    "--quiet", "-q", is_flag=True,
    help="Suppress output, use exit code only (CI-friendly)",
)
@click.version_option(version=__version__, prog_name="ai-sec-review")
def main(
    path: str,
    fmt: str,
    output: Optional[str],
    json_flag: bool,
    verbose: bool,
    min_score: Optional[int],
    config_path: Optional[str],
    quiet: bool,
) -> None:
    """AI-SecReview - Detect security issues and hallucinations in AI-generated code.

    \b
    Examples:
      ai-sec-review ./my-project
      ai-sec-review app.py --json
      ai-sec-review src/ --format sarif -o report.sarif
      ai-sec-review demo/ --format html -o report.html --verbose
    """
    if json_flag:
        fmt = "json"

    cfg = Config.load(config_path)
    if min_score is not None:
        cfg.min_score = min_score

    validator = Validator(cfg)
    result = validator.validate(path)

    if fmt == "console":
        if not quiet:
            render_console(result, cfg, verbose=verbose)
    elif fmt in BINARY_REPORTERS:
        # Binary formats (word/png) can only be written to a file.
        if not output:
            raise click.ClickException(
                f"--format {fmt} requires --output/-o (binary report)"
            )
        Path(output).write_bytes(BINARY_REPORTERS[fmt](result, cfg))
        if not quiet:
            click.echo(f"Report written to {output}")
    else:
        report = _STRING_REPORTERS[fmt](result, cfg)
        if output:
            Path(output).write_text(report, encoding="utf-8")
            if not quiet:
                click.echo(f"Report written to {output}")
        elif not quiet:
            click.echo(report)

    if result.trust_score < cfg.min_score or result.critical_issues:
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
