"""CLI interface for semgraph."""

from __future__ import annotations

import logging
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

import click

from semgraph.config import AnalysisConfig, LLMConfig, LLMProvider


@click.group()
@click.option("--verbose", "-v", is_flag=True, help="Enable verbose logging")
@click.option("--data-dir", type=click.Path(), default="data", help="Data directory")
@click.pass_context
def main(ctx, verbose, data_dir):
    """semgraph: Commit-level semantic reasoning for security analysis."""
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )
    ctx.ensure_object(dict)
    ctx.obj["data_dir"] = Path(data_dir)
    ctx.obj["verbose"] = verbose


@main.command()
@click.argument("repo")
@click.option("--since", "-s", type=int, default=30, help="Analyze commits from last N days")
@click.option("--branch", "-b", type=str, default=None, help="Branch to analyze")
@click.option("--skip-llm", is_flag=True, help="Skip LLM analysis (free mode)")
@click.option("--provider", type=click.Choice(["anthropic", "openai", "local"]), default="anthropic")
@click.option("--triage-model", type=str, default=None, help="Override triage model")
@click.option("--reasoning-model", type=str, default=None, help="Override reasoning model")
@click.option("--format", "output_format", type=click.Choice(["cli", "markdown", "json"]), default="cli")
@click.option("--output", "-o", type=click.Path(), default=None, help="Output file path")
@click.pass_context
def analyze(ctx, repo, since, branch, skip_llm, provider, triage_model, reasoning_model, output_format, output):
    """Analyze a repository for security-relevant commit changes."""
    from semgraph.pipeline import Pipeline
    from semgraph.reporter import generate_json_report, generate_markdown_report, print_cli_report

    data_dir = ctx.obj["data_dir"]

    analysis_config = AnalysisConfig(
        since_days=since,
        skip_llm=skip_llm,
        data_dir=data_dir,
    )

    llm_config = None
    if not skip_llm:
        llm_config = _build_llm_config(provider, triage_model, reasoning_model)

    pipeline = Pipeline(config=analysis_config, llm_config=llm_config)

    try:
        since_dt = datetime.now(timezone.utc) - timedelta(days=since)
        results, stats = pipeline.analyze_repo(repo, since=since_dt, branch=branch)

        repo_name = Path(repo).name if Path(repo).exists() else repo.split("/")[-1]

        if output_format == "cli":
            print_cli_report(results, stats, repo_name)
        elif output_format == "markdown":
            out_path = Path(output) if output else data_dir / "reports" / f"{repo_name}.md"
            report = generate_markdown_report(results, stats, repo_name, out_path)
            if not output:
                click.echo(report)
        elif output_format == "json":
            out_path = Path(output) if output else None
            report = generate_json_report(results, stats, repo_name, out_path)
            if not output:
                import json
                click.echo(json.dumps(report, indent=2))
    finally:
        pipeline.close()


@main.command()
@click.option("--repo", "-r", type=str, default=None, help="Filter by repo URL")
@click.option("--min-severity", type=click.Choice(["low", "medium", "high", "critical"]), default=None)
@click.option("--limit", type=int, default=50)
@click.pass_context
def report(ctx, repo, min_severity, limit):
    """Show stored findings from previous analyses."""
    from semgraph.store import Store

    data_dir = ctx.obj["data_dir"]
    store = Store(data_dir / "semgraph.db")

    try:
        findings = store.get_findings(repo_url=repo, min_severity=min_severity, limit=limit)

        if not findings:
            click.echo("No findings found.")
            return

        try:
            from rich.console import Console
            from rich.table import Table
            from rich import box

            console = Console()
            table = Table(title="Stored Findings", box=box.ROUNDED)
            table.add_column("Commit", style="cyan", width=10)
            table.add_column("Repo", width=30)
            table.add_column("Severity", width=10)
            table.add_column("Title", width=40)
            table.add_column("Confidence", width=10)
            table.add_column("Date", width=12)

            sev_colors = {"critical": "red", "high": "yellow", "medium": "blue", "low": "green"}
            for f in findings:
                sev = f["severity"]
                color = sev_colors.get(sev, "white")
                table.add_row(
                    f["commit_sha"][:8],
                    f["repo_url"][:30],
                    f"[{color}]{sev}[/{color}]",
                    (f["title"] or "")[:40],
                    f"{f['confidence']:.0%}" if f["confidence"] else "—",
                    (f["created_at"] or "")[:10],
                )
            console.print(table)
        except ImportError:
            for f in findings:
                click.echo(f"[{f['severity']}] {f['commit_sha'][:8]}: {f['title']}")
    finally:
        store.close()


@main.command()
@click.pass_context
def stats(ctx):
    """Show database statistics."""
    from semgraph.store import Store

    data_dir = ctx.obj["data_dir"]
    db_path = data_dir / "semgraph.db"

    if not db_path.exists():
        click.echo("No database found. Run 'semgraph analyze' first.")
        return

    store = Store(db_path)
    try:
        s = store.get_stats()
        click.echo(f"Repos analyzed:     {s['repos']}")
        click.echo(f"Commits stored:     {s['commits']}")
        click.echo(f"Semantic changes:   {s['semantic_changes']}")
        click.echo(f"Total findings:     {s['findings']}")
        if s.get("findings_by_severity"):
            click.echo("Findings by severity:")
            for sev, count in sorted(s["findings_by_severity"].items()):
                click.echo(f"  {sev}: {count}")
    finally:
        store.close()


def _build_llm_config(
    provider: str,
    triage_model: Optional[str],
    reasoning_model: Optional[str],
) -> LLMConfig:
    """Build LLM config from CLI args and environment."""
    provider_enum = {
        "anthropic": LLMProvider.ANTHROPIC,
        "openai": LLMProvider.OPENAI,
        "local": LLMProvider.LOCAL,
    }[provider]

    config = LLMConfig(provider=provider_enum)

    if provider == "anthropic":
        config.api_key = os.environ.get("ANTHROPIC_API_KEY", "")
        if not config.api_key:
            click.echo("Warning: ANTHROPIC_API_KEY not set. LLM calls will fail.", err=True)
    elif provider == "openai":
        config.api_key = os.environ.get("OPENAI_API_KEY", "")
        config.triage_model = "gpt-4o-mini"
        config.reasoning_model = "gpt-4o"
    elif provider == "local":
        config.base_url = os.environ.get("LOCAL_LLM_URL", "http://localhost:11434/v1")
        config.triage_model = os.environ.get("LOCAL_TRIAGE_MODEL", "llama3.2")
        config.reasoning_model = os.environ.get("LOCAL_REASONING_MODEL", "llama3.1:70b")

    if triage_model:
        config.triage_model = triage_model
    if reasoning_model:
        config.reasoning_model = reasoning_model

    return config


if __name__ == "__main__":
    main()
