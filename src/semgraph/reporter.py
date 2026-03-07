"""Output formatting: CLI table, markdown report, JSON."""

from __future__ import annotations

import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from semgraph.pipeline import CommitAnalysis, PipelineStats

logger = logging.getLogger(__name__)


def print_cli_report(
    results: List[CommitAnalysis],
    stats: PipelineStats,
    repo_name: str,
):
    """Print a rich CLI report of findings."""
    try:
        from rich.console import Console
        from rich.table import Table
        from rich.panel import Panel
        from rich import box
    except ImportError:
        _print_plain_report(results, stats, repo_name)
        return

    console = Console()

    # Stats panel
    stats_text = (
        f"Total commits scanned: {stats.total_commits}\n"
        f"After metadata filter: {stats.after_metadata_filter}\n"
        f"After diff filter: {stats.after_diff_filter}\n"
        f"With semantic changes: {stats.commits_with_semantic_changes}\n"
        f"LLM triaged: {stats.triaged}\n"
        f"Triage passed: {stats.triage_passed}\n"
        f"Deep analyzed: {stats.deep_analyzed}\n"
        f"Findings: {stats.findings}"
    )
    console.print(Panel(stats_text, title=f"semgraph: {repo_name}", border_style="blue"))

    # Findings table
    findings = [r for r in results if r.deep_result or r.semantic_changes]
    if not findings:
        console.print("[green]No security-relevant changes detected.[/green]")
        return

    table = Table(title="Findings", box=box.ROUNDED)
    table.add_column("Commit", style="cyan", width=10)
    table.add_column("Severity", width=10)
    table.add_column("Title", width=40)
    table.add_column("Confidence", width=10)

    sev_colors = {"critical": "red", "high": "yellow", "medium": "blue", "low": "green"}

    for r in findings:
        if r.deep_result:
            sev = r.deep_result.severity
            color = sev_colors.get(sev, "white")
            table.add_row(
                r.commit_sha[:8],
                f"[{color}]{sev}[/{color}]",
                r.deep_result.title,
                f"{r.deep_result.confidence:.0%}",
            )
        elif r.semantic_changes:
            # No LLM result — show heuristic
            high = [ch for ch in r.semantic_changes if ch.severity_hint in ("high", "critical")]
            if high:
                sev = max(ch.severity_hint for ch in high)
                color = sev_colors.get(sev, "white")
                table.add_row(
                    r.commit_sha[:8],
                    f"[{color}]{sev}[/{color}]",
                    high[0].description[:40],
                    "heuristic",
                )

    console.print(table)

    # Detail panels for deep results
    for r in findings:
        if r.deep_result and r.deep_result.confidence >= 0.5:
            dr = r.deep_result
            detail = f"[bold]{dr.title}[/bold]\n\n"
            detail += f"{dr.description}\n\n"
            if dr.attack_scenario:
                detail += f"[red]Attack scenario:[/red] {dr.attack_scenario}\n\n"
            detail += f"[yellow]Invariant broken:[/yellow] {dr.invariant_broken}\n"
            detail += f"[green]Recommendation:[/green] {dr.recommendation}\n"
            detail += f"Confidence: {dr.confidence:.0%} | Intentional: {dr.is_intentional}"

            sev = dr.severity
            border = sev_colors.get(sev, "white")
            console.print(Panel(detail, title=f"Commit {r.commit_sha[:8]}", border_style=border))


def generate_markdown_report(
    results: List[CommitAnalysis],
    stats: PipelineStats,
    repo_name: str,
    output_path: Optional[Path] = None,
) -> str:
    """Generate a markdown report."""
    lines = [
        f"# semgraph Security Analysis: {repo_name}",
        f"*Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}*\n",
        "## Summary\n",
        f"| Metric | Count |",
        f"|--------|-------|",
        f"| Total commits | {stats.total_commits} |",
        f"| After filtering | {stats.after_diff_filter} |",
        f"| Semantic changes | {stats.commits_with_semantic_changes} |",
        f"| Findings | {stats.findings} |\n",
    ]

    findings = [r for r in results if r.deep_result or r.semantic_changes]

    if not findings:
        lines.append("**No security-relevant changes detected.**\n")
    else:
        lines.append("## Findings\n")
        for r in findings:
            if r.deep_result:
                dr = r.deep_result
                lines.append(f"### [{dr.severity.upper()}] {dr.title}")
                lines.append(f"**Commit:** `{r.commit_sha[:8]}` | **Confidence:** {dr.confidence:.0%}\n")
                lines.append(dr.description + "\n")
                if dr.attack_scenario:
                    lines.append(f"**Attack scenario:** {dr.attack_scenario}\n")
                lines.append(f"**Invariant broken:** {dr.invariant_broken}\n")
                lines.append(f"**Recommendation:** {dr.recommendation}\n")
                lines.append("---\n")
            elif r.semantic_changes:
                high = [ch for ch in r.semantic_changes if ch.severity_hint in ("high", "critical")]
                if high:
                    lines.append(f"### [{high[0].severity_hint.upper()}] Commit `{r.commit_sha[:8]}`")
                    for ch in high:
                        lines.append(f"- {ch.description}")
                    lines.append("")

    report = "\n".join(lines)

    if output_path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(report)
        logger.info(f"Report written to {output_path}")

    return report


def generate_json_report(
    results: List[CommitAnalysis],
    stats: PipelineStats,
    repo_name: str,
    output_path: Optional[Path] = None,
) -> Dict:
    """Generate a JSON report."""
    report = {
        "repo": repo_name,
        "generated_at": datetime.utcnow().isoformat(),
        "stats": {
            "total_commits": stats.total_commits,
            "after_metadata_filter": stats.after_metadata_filter,
            "after_diff_filter": stats.after_diff_filter,
            "commits_with_semantic_changes": stats.commits_with_semantic_changes,
            "triaged": stats.triaged,
            "triage_passed": stats.triage_passed,
            "deep_analyzed": stats.deep_analyzed,
            "findings": stats.findings,
        },
        "findings": [],
    }

    for r in results:
        if r.deep_result:
            dr = r.deep_result
            report["findings"].append({
                "commit_sha": r.commit_sha,
                "severity": dr.severity,
                "title": dr.title,
                "description": dr.description,
                "attack_scenario": dr.attack_scenario,
                "invariant_broken": dr.invariant_broken,
                "is_intentional": dr.is_intentional,
                "confidence": dr.confidence,
                "recommendation": dr.recommendation,
            })
        elif r.semantic_changes:
            high = [ch for ch in r.semantic_changes if ch.severity_hint in ("high", "critical")]
            if high:
                report["findings"].append({
                    "commit_sha": r.commit_sha,
                    "severity": max(ch.severity_hint for ch in high),
                    "title": f"Heuristic: {high[0].description}",
                    "semantic_changes": [ch.to_dict() for ch in high],
                    "confidence": 0.4,
                })

    if output_path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(report, indent=2))
        logger.info(f"JSON report written to {output_path}")

    return report


def _print_plain_report(results, stats, repo_name):
    """Fallback plain text report when rich is not available."""
    print(f"\n=== semgraph: {repo_name} ===")
    print(f"Commits: {stats.total_commits} → Filtered: {stats.after_diff_filter} → Findings: {stats.findings}")
    for r in results:
        if r.deep_result:
            dr = r.deep_result
            print(f"\n[{dr.severity.upper()}] {r.commit_sha[:8]}: {dr.title} ({dr.confidence:.0%})")
            print(f"  {dr.description}")
