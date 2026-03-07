"""SQLite persistence for analysis results."""

from __future__ import annotations

import json
import logging
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

SCHEMA = """
CREATE TABLE IF NOT EXISTS repos (
    url TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    last_analyzed TEXT,
    last_commit_sha TEXT,
    metadata TEXT DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS commits (
    sha TEXT PRIMARY KEY,
    repo_url TEXT NOT NULL,
    short_sha TEXT,
    message TEXT,
    author TEXT,
    author_email TEXT,
    authored_date TEXT,
    files_changed TEXT DEFAULT '[]',
    insertions INTEGER DEFAULT 0,
    deletions INTEGER DEFAULT 0,
    is_merge INTEGER DEFAULT 0,
    FOREIGN KEY (repo_url) REFERENCES repos(url)
);

CREATE TABLE IF NOT EXISTS semantic_changes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    commit_sha TEXT NOT NULL,
    repo_url TEXT NOT NULL,
    kind TEXT NOT NULL,
    description TEXT NOT NULL,
    location TEXT,
    old_snippet TEXT,
    new_snippet TEXT,
    severity_hint TEXT DEFAULT 'medium',
    dangerous_call TEXT,
    FOREIGN KEY (commit_sha) REFERENCES commits(sha)
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    commit_sha TEXT NOT NULL,
    repo_url TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    attack_scenario TEXT,
    recommendation TEXT,
    confidence REAL DEFAULT 0.0,
    llm_model TEXT,
    llm_reasoning TEXT,
    semantic_changes TEXT DEFAULT '[]',
    created_at TEXT DEFAULT (datetime('now')),
    FOREIGN KEY (commit_sha) REFERENCES commits(sha)
);

CREATE INDEX IF NOT EXISTS idx_commits_repo ON commits(repo_url);
CREATE INDEX IF NOT EXISTS idx_changes_commit ON semantic_changes(commit_sha);
CREATE INDEX IF NOT EXISTS idx_findings_repo ON findings(repo_url);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
"""


class Store:
    def __init__(self, db_path: Path):
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.db_path = db_path
        self.conn = sqlite3.connect(str(db_path))
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self._init_schema()

    def _init_schema(self):
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def close(self):
        self.conn.close()

    # -- Repos --

    def upsert_repo(self, url: str, name: str, metadata: Optional[Dict] = None):
        self.conn.execute(
            """INSERT INTO repos (url, name, metadata) VALUES (?, ?, ?)
               ON CONFLICT(url) DO UPDATE SET name=excluded.name, metadata=excluded.metadata""",
            (url, name, json.dumps(metadata or {})),
        )
        self.conn.commit()

    def update_repo_analyzed(self, url: str, last_commit_sha: str):
        self.conn.execute(
            "UPDATE repos SET last_analyzed=?, last_commit_sha=? WHERE url=?",
            (datetime.utcnow().isoformat(), last_commit_sha, url),
        )
        self.conn.commit()

    def get_repo(self, url: str) -> Optional[Dict]:
        row = self.conn.execute("SELECT * FROM repos WHERE url=?", (url,)).fetchone()
        return dict(row) if row else None

    def get_last_commit_sha(self, url: str) -> Optional[str]:
        row = self.conn.execute(
            "SELECT last_commit_sha FROM repos WHERE url=?", (url,)
        ).fetchone()
        return row["last_commit_sha"] if row else None

    # -- Commits --

    def save_commit(self, repo_url: str, commit_data: Dict):
        self.conn.execute(
            """INSERT OR IGNORE INTO commits
               (sha, repo_url, short_sha, message, author, author_email,
                authored_date, files_changed, insertions, deletions, is_merge)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                commit_data["sha"],
                repo_url,
                commit_data.get("short_sha", commit_data["sha"][:8]),
                commit_data.get("message", ""),
                commit_data.get("author", ""),
                commit_data.get("author_email", ""),
                commit_data.get("authored_date", ""),
                json.dumps(commit_data.get("files_changed", [])),
                commit_data.get("insertions", 0),
                commit_data.get("deletions", 0),
                1 if commit_data.get("is_merge") else 0,
            ),
        )
        self.conn.commit()

    def has_commit(self, sha: str) -> bool:
        row = self.conn.execute("SELECT 1 FROM commits WHERE sha=?", (sha,)).fetchone()
        return row is not None

    # -- Semantic Changes --

    def save_semantic_changes(self, commit_sha: str, repo_url: str, changes: List[Dict]):
        for ch in changes:
            self.conn.execute(
                """INSERT INTO semantic_changes
                   (commit_sha, repo_url, kind, description, location,
                    old_snippet, new_snippet, severity_hint, dangerous_call)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    commit_sha,
                    repo_url,
                    ch["kind"],
                    ch["description"],
                    ch.get("location", ""),
                    ch.get("old_snippet"),
                    ch.get("new_snippet"),
                    ch.get("severity_hint", "medium"),
                    ch.get("dangerous_call"),
                ),
            )
        self.conn.commit()

    def get_semantic_changes(self, commit_sha: str) -> List[Dict]:
        rows = self.conn.execute(
            "SELECT * FROM semantic_changes WHERE commit_sha=?", (commit_sha,)
        ).fetchall()
        return [dict(r) for r in rows]

    # -- Findings --

    def save_finding(self, finding: Dict):
        self.conn.execute(
            """INSERT INTO findings
               (commit_sha, repo_url, severity, title, description,
                attack_scenario, recommendation, confidence,
                llm_model, llm_reasoning, semantic_changes)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                finding["commit_sha"],
                finding["repo_url"],
                finding["severity"],
                finding["title"],
                finding["description"],
                finding.get("attack_scenario"),
                finding.get("recommendation"),
                finding.get("confidence", 0.0),
                finding.get("llm_model"),
                finding.get("llm_reasoning"),
                json.dumps(finding.get("semantic_changes", [])),
            ),
        )
        self.conn.commit()

    def get_findings(
        self,
        repo_url: Optional[str] = None,
        min_severity: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict]:
        query = "SELECT * FROM findings"
        params: List[Any] = []
        conditions = []

        if repo_url:
            conditions.append("repo_url = ?")
            params.append(repo_url)
        if min_severity:
            sev_order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
            min_val = sev_order.get(min_severity, 0)
            allowed = [s for s, v in sev_order.items() if v >= min_val]
            placeholders = ",".join("?" * len(allowed))
            conditions.append(f"severity IN ({placeholders})")
            params.extend(allowed)

        if conditions:
            query += " WHERE " + " AND ".join(conditions)
        query += " ORDER BY created_at DESC LIMIT ?"
        params.append(limit)

        rows = self.conn.execute(query, params).fetchall()
        return [dict(r) for r in rows]

    # -- Stats --

    def get_stats(self) -> Dict:
        stats = {}
        for table in ["repos", "commits", "semantic_changes", "findings"]:
            row = self.conn.execute(f"SELECT COUNT(*) as cnt FROM {table}").fetchone()
            stats[table] = row["cnt"]

        # Severity breakdown
        rows = self.conn.execute(
            "SELECT severity, COUNT(*) as cnt FROM findings GROUP BY severity"
        ).fetchall()
        stats["findings_by_severity"] = {r["severity"]: r["cnt"] for r in rows}

        return stats
