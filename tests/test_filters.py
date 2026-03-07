"""Tests for cheap commit filtering."""

import pytest
from semgraph.config import AnalysisConfig
from semgraph.filters import CommitFilter, _is_code_file, _is_dep_file, _is_trivial_diff, _in_skip_dir
from semgraph.git_ops import CommitDiff, CommitInfo, FileDiff
from datetime import datetime, timezone


def _make_commit(**kwargs) -> CommitInfo:
    defaults = {
        "sha": "abc123def456",
        "short_sha": "abc123de",
        "message": "fix auth bug",
        "author": "dev",
        "author_email": "dev@example.com",
        "authored_date": datetime.now(timezone.utc),
        "files_changed": ["src/auth.py"],
        "insertions": 10,
        "deletions": 5,
        "parents": ["parent1"],
    }
    defaults.update(kwargs)
    return CommitInfo(**defaults)


class TestFileClassification:
    def test_python_is_code(self):
        assert _is_code_file("src/main.py")

    def test_js_is_code(self):
        assert _is_code_file("app/index.js")

    def test_markdown_is_not_code(self):
        assert not _is_code_file("README.md")

    def test_requirements_is_dep(self):
        assert _is_dep_file("requirements.txt")

    def test_package_json_is_dep(self):
        assert _is_dep_file("package.json")

    def test_regular_file_is_not_dep(self):
        assert not _is_dep_file("main.py")

    def test_node_modules_skipped(self):
        assert _in_skip_dir("node_modules/foo/bar.js")

    def test_src_not_skipped(self):
        assert not _in_skip_dir("src/main.py")


class TestTrivialDiff:
    def test_empty_is_trivial(self):
        assert _is_trivial_diff("")

    def test_none_is_trivial(self):
        assert _is_trivial_diff(None)

    def test_comment_only_is_trivial(self):
        diff = "+# this is a comment\n-# old comment"
        assert _is_trivial_diff(diff)

    def test_code_change_is_not_trivial(self):
        diff = "+    x = eval(user_input)\n-    x = safe_parse(user_input)"
        assert not _is_trivial_diff(diff)


class TestCommitFilter:
    def test_skip_merge_commits(self):
        f = CommitFilter()
        commits = [_make_commit(parents=["p1", "p2"])]
        assert f.filter_commits(commits) == []

    def test_skip_no_files(self):
        f = CommitFilter()
        commits = [_make_commit(files_changed=[])]
        assert f.filter_commits(commits) == []

    def test_skip_non_code_only(self):
        f = CommitFilter()
        commits = [_make_commit(files_changed=["README.md", "docs/guide.txt"])]
        assert f.filter_commits(commits) == []

    def test_keep_code_changes(self):
        f = CommitFilter()
        commits = [_make_commit(files_changed=["src/auth.py"])]
        assert len(f.filter_commits(commits)) == 1

    def test_keep_dep_changes(self):
        f = CommitFilter()
        commits = [_make_commit(files_changed=["requirements.txt"])]
        assert len(f.filter_commits(commits)) == 1

    def test_skip_too_large(self):
        f = CommitFilter(AnalysisConfig(max_diff_lines=100))
        commits = [_make_commit(insertions=5000, deletions=5000)]
        assert f.filter_commits(commits) == []


class TestDiffFilter:
    def test_security_keywords_detected(self):
        f = CommitFilter()
        fd = FileDiff(
            path="src/auth.py",
            old_path=None,
            change_type="M",
            old_content="verify=True",
            new_content="verify=False",
            diff_text="+verify=False\n-verify=True",
        )
        commit = _make_commit()
        result = f.filter_commit_diff(CommitDiff(commit=commit, file_diffs=[fd]))
        assert result.passed
        assert "verify" in result.security_keyword_hits or "auth" in result.security_keyword_hits

    def test_dep_file_detected(self):
        f = CommitFilter()
        fd = FileDiff(
            path="requirements.txt",
            old_path=None,
            change_type="M",
            old_content="flask==2.0",
            new_content="flask==3.0",
            diff_text="+flask==3.0\n-flask==2.0",
        )
        commit = _make_commit()
        result = f.filter_commit_diff(CommitDiff(commit=commit, file_diffs=[fd]))
        assert result.passed
        assert result.is_dependency_change
