"""LLM triage and deep analysis prompts for commit-level reasoning."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from semgraph.config import ModelTier
from semgraph.git_ops import CommitInfo
from semgraph.languages.base import SemanticChange
from semgraph.llm_client import LLMClient

logger = logging.getLogger(__name__)

TRIAGE_SYSTEM = """You are a security analyst specializing in code review.
You analyze semantic changes in commits to determine if they weaken security properties.
Respond ONLY with valid JSON. No explanation outside the JSON."""

TRIAGE_PROMPT = """Analyze this commit for security-relevant changes.

Commit: {sha} by {author}
Message: {message}
Repository: {repo_url}

Semantic changes detected:
{changes_summary}

Does this commit weaken any security property? Consider:
- Removed validation, authentication, or authorization checks
- Added dangerous calls (eval, exec, subprocess, pickle)
- Weakened security defaults (verify=True → False, shell=False → True)
- Changed crypto or hashing in a way that weakens it
- Removed error handling that could mask failures
- Changed function signatures in ways that break safety contracts

Respond with JSON:
{{
  "is_security_relevant": true/false,
  "confidence": 0.0-1.0,
  "reason": "brief explanation",
  "severity_estimate": "low|medium|high|critical"
}}"""

DEEP_ANALYSIS_SYSTEM = """You are an expert security researcher performing deep analysis of code changes.
You identify subtle security issues that automated tools miss.
Respond ONLY with valid JSON. No explanation outside the JSON."""

DEEP_ANALYSIS_PROMPT = """Perform deep security analysis of this commit.

Commit: {sha} by {author}
Date: {date}
Message: {message}
Repository: {repo_url}

Semantic changes:
{changes_summary}

Code diff:
{diff_text}

Analyze thoroughly:
1. What security invariant or property was changed?
2. Could an attacker exploit this change? How?
3. What's the blast radius?
4. Is this intentional hardening, or an accidental weakening?

Respond with JSON:
{{
  "title": "Short finding title",
  "severity": "low|medium|high|critical",
  "description": "Detailed explanation of the security impact",
  "invariant_broken": "What security property was weakened or broken",
  "attack_scenario": "How an attacker could exploit this, or null if not exploitable",
  "is_intentional": true/false,
  "confidence": 0.0-1.0,
  "recommendation": "What should be done about this"
}}"""


@dataclass
class TriageResult:
    commit_sha: str
    is_security_relevant: bool
    confidence: float
    reason: str
    severity_estimate: str
    raw_response: Dict[str, Any]


@dataclass
class DeepAnalysisResult:
    commit_sha: str
    title: str
    severity: str
    description: str
    invariant_broken: str
    attack_scenario: Optional[str]
    is_intentional: bool
    confidence: float
    recommendation: str
    raw_response: Dict[str, Any]


class CommitReasoner:
    """Handles LLM-based triage and deep analysis of commits."""

    def __init__(self, llm_client: LLMClient):
        self.llm = llm_client

    def triage(
        self,
        commit: CommitInfo,
        changes: List[SemanticChange],
        repo_url: str,
    ) -> TriageResult:
        """Quick triage with cheap model. Returns whether commit needs deep analysis."""
        changes_summary = _format_changes(changes)

        prompt = TRIAGE_PROMPT.format(
            sha=commit.short_sha,
            author=commit.author,
            message=commit.message[:500],
            repo_url=repo_url,
            changes_summary=changes_summary,
        )

        result = self.llm.query_structured(prompt, ModelTier.TRIAGE, system=TRIAGE_SYSTEM)

        if result.get("parse_error"):
            logger.warning(f"Triage parse error for {commit.short_sha}")
            return TriageResult(
                commit_sha=commit.sha,
                is_security_relevant=True,  # Err on side of caution
                confidence=0.3,
                reason="LLM response parse error — escalating to be safe",
                severity_estimate="medium",
                raw_response=result,
            )

        return TriageResult(
            commit_sha=commit.sha,
            is_security_relevant=result.get("is_security_relevant", False),
            confidence=result.get("confidence", 0.0),
            reason=result.get("reason", ""),
            severity_estimate=result.get("severity_estimate", "low"),
            raw_response=result,
        )

    def deep_analyze(
        self,
        commit: CommitInfo,
        changes: List[SemanticChange],
        diff_text: str,
        repo_url: str,
    ) -> DeepAnalysisResult:
        """Deep analysis with expensive model."""
        changes_summary = _format_changes(changes)

        # Truncate diff to keep token count manageable
        max_diff = 6000
        if len(diff_text) > max_diff:
            diff_text = diff_text[:max_diff] + "\n... [truncated]"

        prompt = DEEP_ANALYSIS_PROMPT.format(
            sha=commit.short_sha,
            author=commit.author,
            date=str(commit.authored_date),
            message=commit.message[:500],
            repo_url=repo_url,
            changes_summary=changes_summary,
            diff_text=diff_text,
        )

        result = self.llm.query_structured(prompt, ModelTier.REASONING, system=DEEP_ANALYSIS_SYSTEM)

        if result.get("parse_error"):
            logger.warning(f"Deep analysis parse error for {commit.short_sha}")
            return DeepAnalysisResult(
                commit_sha=commit.sha,
                title=f"Potential security change in {commit.short_sha}",
                severity="medium",
                description="LLM response could not be parsed. Manual review recommended.",
                invariant_broken="Unknown",
                attack_scenario=None,
                is_intentional=False,
                confidence=0.3,
                recommendation="Manual review recommended",
                raw_response=result,
            )

        return DeepAnalysisResult(
            commit_sha=commit.sha,
            title=result.get("title", "Untitled finding"),
            severity=result.get("severity", "medium"),
            description=result.get("description", ""),
            invariant_broken=result.get("invariant_broken", "Unknown"),
            attack_scenario=result.get("attack_scenario"),
            is_intentional=result.get("is_intentional", False),
            confidence=result.get("confidence", 0.0),
            recommendation=result.get("recommendation", ""),
            raw_response=result,
        )


def _format_changes(changes: List[SemanticChange]) -> str:
    """Format semantic changes into a concise summary for LLM context."""
    if not changes:
        return "No semantic changes detected by static analysis."

    lines = []
    for ch in changes:
        line = f"- [{ch.severity_hint.upper()}] {ch.description}"
        if ch.dangerous_call:
            line += f" (dangerous: {ch.dangerous_call})"
        if ch.old_snippet and ch.new_snippet:
            line += f"\n  Before: {ch.old_snippet}"
            line += f"\n  After:  {ch.new_snippet}"
        lines.append(line)

    return "\n".join(lines)
