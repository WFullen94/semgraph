"""Git operations: clone, log, diff extraction."""

from __future__ import annotations

import logging
import shutil
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Optional

from git import Repo, GitCommandError

from semgraph.config import AnalysisConfig

logger = logging.getLogger(__name__)


@dataclass
class CommitInfo:
    sha: str
    short_sha: str
    message: str
    author: str
    author_email: str
    authored_date: datetime
    files_changed: List[str]
    insertions: int
    deletions: int
    parents: List[str]

    @property
    def is_merge(self) -> bool:
        return len(self.parents) > 1


@dataclass
class FileDiff:
    path: str
    old_path: Optional[str]  # For renames
    change_type: str  # A, D, M, R (add, delete, modify, rename)
    old_content: Optional[str]
    new_content: Optional[str]
    diff_text: str


@dataclass
class CommitDiff:
    commit: CommitInfo
    file_diffs: List[FileDiff] = field(default_factory=list)


class GitOps:
    """Handles all git interactions for a single repository."""

    def __init__(self, repo_path: Path, config: Optional[AnalysisConfig] = None):
        self.repo_path = repo_path
        self.config = config or AnalysisConfig()
        self.repo = Repo(str(repo_path))

    @classmethod
    def clone(cls, url: str, config: Optional[AnalysisConfig] = None) -> "GitOps":
        config = config or AnalysisConfig()
        repos_dir = config.repos_dir
        repos_dir.mkdir(parents=True, exist_ok=True)

        # Derive a directory name from the URL
        repo_name = url.rstrip("/").split("/")[-1].removesuffix(".git")
        target = repos_dir / repo_name

        if target.exists():
            logger.info(f"Repo already cloned at {target}, pulling latest")
            repo = Repo(str(target))
            try:
                repo.remotes.origin.pull()
            except GitCommandError as e:
                logger.warning(f"Pull failed (maybe detached HEAD): {e}")
            return cls(target, config)

        logger.info(f"Cloning {url} → {target}")
        kwargs = {}
        if config.clone_depth > 0:
            kwargs["depth"] = config.clone_depth
        Repo.clone_from(url, str(target), **kwargs)
        return cls(target, config)

    @classmethod
    def from_local(cls, path: str | Path, config: Optional[AnalysisConfig] = None) -> "GitOps":
        path = Path(path)
        if not (path / ".git").exists():
            raise ValueError(f"{path} is not a git repository")
        return cls(path, config)

    def get_commits(
        self,
        since: Optional[datetime] = None,
        until: Optional[datetime] = None,
        max_count: Optional[int] = None,
        branch: Optional[str] = None,
    ) -> List[CommitInfo]:
        """Get commit history with metadata."""
        if since is None:
            since = datetime.now(timezone.utc) - timedelta(days=self.config.since_days)

        max_count = max_count or self.config.max_commits
        rev = branch or "HEAD"

        kwargs = {"max_count": max_count, "since": since.isoformat()}
        if until:
            kwargs["until"] = until.isoformat()

        commits = []
        try:
            for commit in self.repo.iter_commits(rev, **kwargs):
                stats = commit.stats
                commits.append(CommitInfo(
                    sha=commit.hexsha,
                    short_sha=commit.hexsha[:8],
                    message=commit.message.strip(),
                    author=str(commit.author),
                    author_email=commit.author.email or "",
                    authored_date=commit.authored_datetime,
                    files_changed=list(stats.files.keys()),
                    insertions=stats.total.get("insertions", 0),
                    deletions=stats.total.get("deletions", 0),
                    parents=[p.hexsha for p in commit.parents],
                ))
        except GitCommandError as e:
            logger.error(f"Error reading commits: {e}")

        return commits

    def get_commit_diff(self, commit_sha: str) -> CommitDiff:
        """Get the full diff for a single commit."""
        commit = self.repo.commit(commit_sha)
        info = CommitInfo(
            sha=commit.hexsha,
            short_sha=commit.hexsha[:8],
            message=commit.message.strip(),
            author=str(commit.author),
            author_email=commit.author.email or "",
            authored_date=commit.authored_datetime,
            files_changed=list(commit.stats.files.keys()),
            insertions=commit.stats.total.get("insertions", 0),
            deletions=commit.stats.total.get("deletions", 0),
            parents=[p.hexsha for p in commit.parents],
        )

        file_diffs = []
        if commit.parents:
            parent = commit.parents[0]
            diffs = parent.diff(commit, create_patch=True)
        else:
            # Initial commit — diff against empty tree
            diffs = commit.diff(None, create_patch=True)

        for d in diffs:
            change_type = d.change_type  # A, D, M, R
            old_content = None
            new_content = None

            try:
                if d.a_blob and change_type != "A":
                    old_content = _safe_decode(d.a_blob.data_stream.read())
                if d.b_blob and change_type != "D":
                    new_content = _safe_decode(d.b_blob.data_stream.read())
            except Exception as e:
                logger.debug(f"Could not read blob for {d.a_path or d.b_path}: {e}")

            diff_text = ""
            if d.diff:
                diff_text = _safe_decode(d.diff) if isinstance(d.diff, bytes) else d.diff

            file_diffs.append(FileDiff(
                path=d.b_path or d.a_path,
                old_path=d.a_path if d.a_path != d.b_path else None,
                change_type=change_type,
                old_content=old_content,
                new_content=new_content,
                diff_text=diff_text,
            ))

        return CommitDiff(commit=info, file_diffs=file_diffs)

    def get_file_at_commit(self, commit_sha: str, file_path: str) -> Optional[str]:
        """Get file contents at a specific commit."""
        try:
            commit = self.repo.commit(commit_sha)
            blob = commit.tree / file_path
            return _safe_decode(blob.data_stream.read())
        except (KeyError, GitCommandError):
            return None

    def cleanup(self):
        """Remove cloned repo to save disk space."""
        if self.config.repos_dir in self.repo_path.parents:
            logger.info(f"Cleaning up {self.repo_path}")
            shutil.rmtree(self.repo_path, ignore_errors=True)


def _safe_decode(data: bytes) -> Optional[str]:
    """Try to decode bytes as text, return None for binary files."""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        try:
            return data.decode("latin-1")
        except UnicodeDecodeError:
            return None
