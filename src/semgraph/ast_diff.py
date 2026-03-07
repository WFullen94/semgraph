"""Orchestrate per-language AST semantic diffing."""

from __future__ import annotations

import logging
from pathlib import PurePosixPath
from typing import Dict, List, Optional, Type

from semgraph.config import LANGUAGE_MAP
from semgraph.git_ops import CommitDiff, FileDiff
from semgraph.languages.base import LanguageAnalyzer, SemanticChange

logger = logging.getLogger(__name__)

# Registry of language analyzers
_ANALYZERS: Dict[str, Type[LanguageAnalyzer]] = {}


def register_analyzer(language: str, analyzer_class: Type[LanguageAnalyzer]):
    _ANALYZERS[language] = analyzer_class


def _ensure_analyzers_loaded():
    """Lazy-load analyzers to avoid import issues."""
    if not _ANALYZERS:
        from semgraph.languages.python import PythonAnalyzer
        register_analyzer("python", PythonAnalyzer)
        try:
            from semgraph.languages.javascript import JavaScriptAnalyzer
            register_analyzer("javascript", JavaScriptAnalyzer)
            register_analyzer("typescript", JavaScriptAnalyzer)
        except ImportError:
            pass  # tree-sitter-javascript not installed


def get_analyzer(file_path: str) -> Optional[LanguageAnalyzer]:
    """Get the appropriate analyzer for a file based on its extension."""
    _ensure_analyzers_loaded()
    ext = PurePosixPath(file_path).suffix
    language = LANGUAGE_MAP.get(ext)
    if not language:
        return None
    analyzer_class = _ANALYZERS.get(language)
    if not analyzer_class:
        return None
    return analyzer_class()


def diff_file(file_diff: FileDiff) -> List[SemanticChange]:
    """Compute semantic changes for a single file diff."""
    analyzer = get_analyzer(file_diff.path)
    if analyzer is None:
        return []

    return analyzer.diff_semantics(
        old_source=file_diff.old_content,
        new_source=file_diff.new_content,
        file_path=file_diff.path,
    )


def diff_commit(commit_diff: CommitDiff, file_diffs: Optional[List[FileDiff]] = None) -> List[SemanticChange]:
    """Compute all semantic changes for a commit.

    Args:
        commit_diff: The full commit diff.
        file_diffs: Optionally, a pre-filtered list of file diffs to analyze.
            If None, all file diffs from the commit are used.
    """
    files = file_diffs if file_diffs is not None else commit_diff.file_diffs
    all_changes: List[SemanticChange] = []

    for fd in files:
        try:
            changes = diff_file(fd)
            all_changes.extend(changes)
        except Exception as e:
            logger.warning(f"AST diff failed for {fd.path}: {e}")

    return all_changes
