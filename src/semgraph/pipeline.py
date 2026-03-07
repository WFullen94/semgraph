"""Main orchestrator: git → filter → AST diff → LLM triage → deep analysis → store."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import List, Optional

from semgraph.ast_diff import diff_commit
from semgraph.config import AnalysisConfig, LLMConfig
from semgraph.filters import CommitFilter, FilterResult
from semgraph.git_ops import CommitDiff, GitOps
from semgraph.languages.base import SemanticChange
from semgraph.llm_client import LLMClient
from semgraph.reasoning import CommitReasoner, DeepAnalysisResult, TriageResult
from semgraph.store import Store

logger = logging.getLogger(__name__)


@dataclass
class PipelineStats:
    total_commits: int = 0
    after_metadata_filter: int = 0
    after_diff_filter: int = 0
    commits_with_semantic_changes: int = 0
    triaged: int = 0
    triage_passed: int = 0
    deep_analyzed: int = 0
    findings: int = 0


@dataclass
class CommitAnalysis:
    """Result of analyzing a single commit through the full pipeline."""
    commit_sha: str
    filter_result: Optional[FilterResult] = None
    semantic_changes: List[SemanticChange] = field(default_factory=list)
    triage_result: Optional[TriageResult] = None
    deep_result: Optional[DeepAnalysisResult] = None


class Pipeline:
    """Main analysis pipeline."""

    def __init__(
        self,
        config: AnalysisConfig | None = None,
        llm_config: LLMConfig | None = None,
    ):
        self.config = config or AnalysisConfig()
        self.llm_config = llm_config
        self.store = Store(self.config.db_path)
        self.filter = CommitFilter(self.config)
        self.reasoner = None
        if not self.config.skip_llm and llm_config:
            self.reasoner = CommitReasoner(LLMClient(llm_config))

    def analyze_repo(
        self,
        repo_url_or_path: str,
        since: Optional[datetime] = None,
        branch: Optional[str] = None,
    ) -> tuple[List[CommitAnalysis], PipelineStats]:
        """Run the full pipeline on a repository."""
        stats = PipelineStats()

        # Stage 1: Get repo
        git = self._get_repo(repo_url_or_path)
        repo_url = repo_url_or_path
        repo_name = Path(git.repo_path).name
        self.store.upsert_repo(repo_url, repo_name)

        # Stage 2: Get commits
        commits = git.get_commits(since=since, branch=branch)
        stats.total_commits = len(commits)
        logger.info(f"Found {len(commits)} commits")

        # Stage 3: Metadata filter (cheap — no diff fetching)
        filtered = self.filter.filter_commits(commits)
        stats.after_metadata_filter = len(filtered)
        logger.info(f"After metadata filter: {len(filtered)} commits")

        results: List[CommitAnalysis] = []

        for commit_info in filtered:
            # Skip if we've already analyzed this commit
            if self.store.has_commit(commit_info.sha):
                logger.debug(f"Skipping already-analyzed commit {commit_info.short_sha}")
                continue

            analysis = CommitAnalysis(commit_sha=commit_info.sha)

            # Stage 4: Get diff and run content filter
            commit_diff = git.get_commit_diff(commit_info.sha)
            filter_result = self.filter.filter_commit_diff(commit_diff)
            analysis.filter_result = filter_result

            if not filter_result.passed:
                continue
            stats.after_diff_filter += 1

            # Stage 5: AST semantic diff
            semantic_changes = diff_commit(commit_diff, filter_result.interesting_files)
            analysis.semantic_changes = semantic_changes

            if not semantic_changes and not filter_result.dep_changes:
                # No interesting semantic changes found
                continue
            stats.commits_with_semantic_changes += 1

            # Save commit and semantic changes
            self.store.save_commit(repo_url, {
                "sha": commit_info.sha,
                "short_sha": commit_info.short_sha,
                "message": commit_info.message,
                "author": commit_info.author,
                "author_email": commit_info.author_email,
                "authored_date": str(commit_info.authored_date),
                "files_changed": commit_info.files_changed,
                "insertions": commit_info.insertions,
                "deletions": commit_info.deletions,
                "is_merge": commit_info.is_merge,
            })
            self.store.save_semantic_changes(
                commit_info.sha, repo_url, [ch.to_dict() for ch in semantic_changes]
            )

            # Stage 6: LLM triage (cheap model)
            if self.reasoner and semantic_changes:
                stats.triaged += 1
                triage = self.reasoner.triage(commit_info, semantic_changes, repo_url)
                analysis.triage_result = triage

                if (
                    triage.is_security_relevant
                    and triage.confidence >= self.config.triage_confidence_threshold
                ):
                    stats.triage_passed += 1

                    # Stage 7: Deep analysis (expensive model)
                    diff_text = "\n".join(
                        fd.diff_text for fd in filter_result.interesting_files if fd.diff_text
                    )
                    deep = self.reasoner.deep_analyze(
                        commit_info, semantic_changes, diff_text, repo_url
                    )
                    analysis.deep_result = deep
                    stats.deep_analyzed += 1

                    # Save finding
                    if deep.confidence >= 0.5:
                        self.store.save_finding({
                            "commit_sha": commit_info.sha,
                            "repo_url": repo_url,
                            "severity": deep.severity,
                            "title": deep.title,
                            "description": deep.description,
                            "attack_scenario": deep.attack_scenario,
                            "recommendation": deep.recommendation,
                            "confidence": deep.confidence,
                            "llm_model": self.llm_config.reasoning_model if self.llm_config else None,
                            "llm_reasoning": deep.invariant_broken,
                            "semantic_changes": [ch.to_dict() for ch in semantic_changes],
                        })
                        stats.findings += 1
            elif semantic_changes:
                # No LLM — use heuristic severity from AST changes
                high_severity = [
                    ch for ch in semantic_changes
                    if ch.severity_hint in ("high", "critical")
                ]
                if high_severity:
                    self.store.save_finding({
                        "commit_sha": commit_info.sha,
                        "repo_url": repo_url,
                        "severity": max(ch.severity_hint for ch in high_severity),
                        "title": f"Suspicious changes in {commit_info.short_sha}",
                        "description": "; ".join(ch.description for ch in high_severity),
                        "confidence": 0.4,
                        "semantic_changes": [ch.to_dict() for ch in semantic_changes],
                    })
                    stats.findings += 1

            results.append(analysis)

        # Update repo last analyzed
        if filtered:
            self.store.update_repo_analyzed(repo_url, filtered[0].sha)

        logger.info(
            f"Pipeline complete: {stats.total_commits} commits → "
            f"{stats.after_diff_filter} filtered → "
            f"{stats.commits_with_semantic_changes} with changes → "
            f"{stats.findings} findings"
        )

        return results, stats

    def _get_repo(self, repo_url_or_path: str) -> GitOps:
        """Clone or open a local repo."""
        path = Path(repo_url_or_path)
        if path.exists() and (path / ".git").exists():
            return GitOps.from_local(path, self.config)
        elif "://" in repo_url_or_path or repo_url_or_path.startswith("git@"):
            return GitOps.clone(repo_url_or_path, self.config)
        else:
            raise ValueError(
                f"'{repo_url_or_path}' is not a valid git repo path or URL"
            )

    def close(self):
        self.store.close()
