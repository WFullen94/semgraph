"""Tests for SQLite store."""

import pytest
import tempfile
from pathlib import Path
from semgraph.store import Store


@pytest.fixture
def store():
    with tempfile.TemporaryDirectory() as tmpdir:
        s = Store(Path(tmpdir) / "test.db")
        yield s
        s.close()


class TestStore:
    def test_upsert_repo(self, store):
        store.upsert_repo("https://github.com/test/repo", "repo")
        repo = store.get_repo("https://github.com/test/repo")
        assert repo is not None
        assert repo["name"] == "repo"

    def test_save_commit(self, store):
        store.upsert_repo("https://github.com/test/repo", "repo")
        store.save_commit("https://github.com/test/repo", {
            "sha": "abc123",
            "message": "test commit",
            "author": "dev",
        })
        assert store.has_commit("abc123")
        assert not store.has_commit("xyz789")

    def test_save_semantic_changes(self, store):
        store.upsert_repo("https://github.com/test/repo", "repo")
        store.save_commit("https://github.com/test/repo", {"sha": "abc123"})
        store.save_semantic_changes("abc123", "https://github.com/test/repo", [
            {"kind": "call_added", "description": "eval added in process()"},
        ])
        changes = store.get_semantic_changes("abc123")
        assert len(changes) == 1
        assert changes[0]["kind"] == "call_added"

    def test_save_finding(self, store):
        store.upsert_repo("https://github.com/test/repo", "repo")
        store.save_commit("https://github.com/test/repo", {"sha": "abc123"})
        store.save_finding({
            "commit_sha": "abc123",
            "repo_url": "https://github.com/test/repo",
            "severity": "high",
            "title": "eval injection",
            "description": "User input passed to eval",
            "confidence": 0.9,
        })
        findings = store.get_findings()
        assert len(findings) == 1
        assert findings[0]["severity"] == "high"

    def test_findings_filter_severity(self, store):
        store.upsert_repo("url", "repo")
        store.save_commit("url", {"sha": "a1"})
        store.save_commit("url", {"sha": "a2"})
        store.save_finding({
            "commit_sha": "a1", "repo_url": "url",
            "severity": "low", "title": "t1", "description": "d1",
        })
        store.save_finding({
            "commit_sha": "a2", "repo_url": "url",
            "severity": "high", "title": "t2", "description": "d2",
        })
        high = store.get_findings(min_severity="high")
        assert len(high) == 1
        assert high[0]["severity"] == "high"

    def test_stats(self, store):
        store.upsert_repo("url", "repo")
        s = store.get_stats()
        assert s["repos"] == 1
        assert s["commits"] == 0
