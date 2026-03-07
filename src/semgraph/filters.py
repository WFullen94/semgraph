"""Cheap pre-filters to eliminate boring commits before expensive analysis."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import List, Set

from semgraph.config import (
    DEPENDENCY_FILES,
    LANGUAGE_MAP,
    SECURITY_KEYWORDS,
    SKIP_DIRS,
    SKIP_EXTENSIONS,
    AnalysisConfig,
)
from semgraph.git_ops import CommitDiff, CommitInfo, FileDiff

logger = logging.getLogger(__name__)


@dataclass
class FilterResult:
    commit: CommitInfo
    passed: bool
    reasons: List[str]
    interesting_files: List[FileDiff]
    dep_changes: List[FileDiff]
    is_dependency_change: bool = False
    security_keyword_hits: Set[str] = None

    def __post_init__(self):
        if self.security_keyword_hits is None:
            self.security_keyword_hits = set()


class CommitFilter:
    """Multi-stage cheap filtering. No LLM calls — all heuristic."""

    def __init__(self, config: AnalysisConfig | None = None):
        self.config = config or AnalysisConfig()

    def filter_commits(self, commits: List[CommitInfo]) -> List[CommitInfo]:
        """Quick pre-filter on commit metadata (before fetching diffs)."""
        results = []
        for c in commits:
            if c.is_merge:
                continue
            if not c.files_changed:
                continue
            # Skip commits that only touch non-code files
            if not any(_is_code_file(f) or _is_dep_file(f) for f in c.files_changed):
                continue
            # Skip massive auto-generated commits
            total_changes = c.insertions + c.deletions
            if total_changes > self.config.max_diff_lines:
                logger.debug(f"Skipping {c.short_sha}: too large ({total_changes} lines)")
                continue
            if total_changes < self.config.min_diff_lines:
                continue
            results.append(c)
        return results

    def filter_commit_diff(self, commit_diff: CommitDiff) -> FilterResult:
        """Deep filter on actual diff content. Returns FilterResult with reasons."""
        commit = commit_diff.commit
        reasons: List[str] = []
        interesting_files: List[FileDiff] = []
        dep_changes: List[FileDiff] = []
        keyword_hits: Set[str] = set()

        for fd in commit_diff.file_diffs:
            # Skip non-code files (but keep dependency files)
            if _is_dep_file(fd.path):
                dep_changes.append(fd)
                reasons.append(f"dependency file changed: {fd.path}")
                continue

            if not _is_code_file(fd.path):
                continue

            if _in_skip_dir(fd.path):
                continue

            # Check diff text for security keywords
            diff_lower = (fd.diff_text or "").lower()
            for kw in SECURITY_KEYWORDS:
                if kw in diff_lower:
                    keyword_hits.add(kw)

            # Check if the diff is only whitespace/comments
            if fd.change_type == "M" and _is_trivial_diff(fd.diff_text):
                continue

            interesting_files.append(fd)

        # Also check commit message for security keywords
        msg_lower = commit.message.lower()
        for kw in SECURITY_KEYWORDS:
            if kw in msg_lower:
                keyword_hits.add(kw)

        if keyword_hits:
            reasons.append(f"security keywords: {', '.join(sorted(keyword_hits))}")

        passed = bool(interesting_files or dep_changes)

        return FilterResult(
            commit=commit,
            passed=passed,
            reasons=reasons,
            interesting_files=interesting_files,
            dep_changes=dep_changes,
            is_dependency_change=bool(dep_changes),
            security_keyword_hits=keyword_hits,
        )


def _is_code_file(path: str) -> bool:
    """Check if file is a source code file we can analyze."""
    p = PurePosixPath(path)
    return p.suffix in LANGUAGE_MAP


def _is_dep_file(path: str) -> bool:
    """Check if file is a dependency manifest."""
    return PurePosixPath(path).name in DEPENDENCY_FILES


def _in_skip_dir(path: str) -> bool:
    """Check if file is in a directory we should skip."""
    parts = PurePosixPath(path).parts
    return any(part in SKIP_DIRS for part in parts)


# Regex for lines that are only comments or whitespace
_TRIVIAL_LINE = re.compile(r"^\s*(#.*|//.*|/\*.*\*/|\*.*|<!--.*-->|$)")


def _is_trivial_diff(diff_text: str | None) -> bool:
    """Check if a diff only contains whitespace/comment changes."""
    if not diff_text:
        return True
    for line in diff_text.splitlines():
        if not line.startswith(("+", "-")):
            continue
        if line.startswith(("+++", "---")):
            continue
        content = line[1:]  # Strip the +/- prefix
        if not _TRIVIAL_LINE.match(content):
            return False
    return True
