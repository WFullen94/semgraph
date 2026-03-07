"""Configuration: security patterns, LLM settings, language mappings."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Dict, List, Set


# ---------------------------------------------------------------------------
# Security-relevant patterns (language-agnostic keywords)
# ---------------------------------------------------------------------------

DANGEROUS_CALLS: Set[str] = {
    # Code execution
    "eval", "exec", "compile", "__import__",
    # Subprocess / shell
    "subprocess.run", "subprocess.call", "subprocess.Popen",
    "os.system", "os.popen", "os.exec", "os.execvp",
    # Deserialization
    "pickle.loads", "pickle.load", "yaml.load", "yaml.unsafe_load",
    "marshal.loads", "shelve.open",
    # Network
    "urllib.request.urlopen", "requests.get", "requests.post",
    "httpx.get", "httpx.post",
    # Crypto / hashing (weakening)
    "hashlib.md5", "hashlib.sha1",
    # Native code
    "ctypes.CDLL", "ctypes.cdll.LoadLibrary", "cffi.FFI",
    # File ops
    "shutil.rmtree", "os.remove", "os.unlink",
}

SECURITY_KEYWORDS: Set[str] = {
    "auth", "authn", "authz", "token", "jwt", "oauth",
    "password", "passwd", "credential", "secret",
    "encrypt", "decrypt", "cipher", "hash", "hmac", "sign", "verify",
    "permission", "privilege", "role", "acl", "rbac",
    "sanitize", "escape", "validate", "whitelist", "allowlist",
    "csrf", "xss", "sqli", "injection",
    "tls", "ssl", "certificate", "cert",
    "session", "cookie",
    "subprocess", "eval", "exec", "shell",
    "pickle", "deserializ", "marshal",
}

VALIDATION_PATTERNS: Set[str] = {
    "assert", "raise ValueError", "raise TypeError",
    "if not ", "if len(", "is None",
    "verify=True", "check_hostname=True",
    "hmac.compare_digest",
}

# Patterns that weaken security when removed or changed
SECURITY_DEFAULTS: Dict[str, str] = {
    "verify=True": "verify=False",
    "check_hostname=True": "check_hostname=False",
    "shell=False": "shell=True",
    "safe_load": "load",
    "escape(": "(",
}

# ---------------------------------------------------------------------------
# File filtering
# ---------------------------------------------------------------------------

SKIP_EXTENSIONS: Set[str] = {
    ".md", ".txt", ".rst", ".csv", ".json", ".yaml", ".yml",
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".eot",
    ".lock", ".sum",
    ".min.js", ".min.css",
    ".map",
    ".pyc", ".pyo",
}

SKIP_DIRS: Set[str] = {
    "node_modules", ".git", "__pycache__", ".tox", ".mypy_cache",
    "venv", ".venv", "env", ".env",
    "dist", "build", "egg-info",
    ".idea", ".vscode",
    "vendor", "third_party",
}

DEPENDENCY_FILES: Set[str] = {
    "requirements.txt", "requirements-dev.txt", "requirements-test.txt",
    "setup.py", "setup.cfg", "pyproject.toml",
    "Pipfile", "Pipfile.lock",
    "package.json", "package-lock.json", "yarn.lock",
    "go.mod", "go.sum",
    "Cargo.toml", "Cargo.lock",
    "Gemfile", "Gemfile.lock",
    "pom.xml", "build.gradle",
}

# Language detection by extension
LANGUAGE_MAP: Dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".go": "go",
    ".rs": "rust",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".hpp": "cpp",
    ".java": "java",
    ".rb": "ruby",
}

# ---------------------------------------------------------------------------
# LLM configuration
# ---------------------------------------------------------------------------


class ModelTier(Enum):
    TRIAGE = "triage"      # Fast, cheap — filtering
    REASONING = "reasoning"  # Slow, smart — deep analysis


class LLMProvider(Enum):
    ANTHROPIC = "anthropic"
    OPENAI = "openai"
    LOCAL = "local"  # ollama / llama.cpp


@dataclass
class LLMConfig:
    provider: LLMProvider = LLMProvider.ANTHROPIC
    triage_model: str = "claude-haiku-4-5-20251001"
    reasoning_model: str = "claude-sonnet-4-20250514"
    triage_max_tokens: int = 1024
    reasoning_max_tokens: int = 4096
    api_key: str = ""
    base_url: str = ""  # For local models

    def model_for_tier(self, tier: ModelTier) -> str:
        if tier == ModelTier.TRIAGE:
            return self.triage_model
        return self.reasoning_model

    def max_tokens_for_tier(self, tier: ModelTier) -> int:
        if tier == ModelTier.TRIAGE:
            return self.triage_max_tokens
        return self.reasoning_max_tokens


# ---------------------------------------------------------------------------
# Analysis configuration
# ---------------------------------------------------------------------------


@dataclass
class AnalysisConfig:
    max_commits: int = 500
    max_file_size: int = 100_000  # bytes
    max_diff_lines: int = 5000
    min_diff_lines: int = 1
    since_days: int = 30
    clone_depth: int = 0  # 0 = full clone (needed for history)
    skip_llm: bool = False
    triage_confidence_threshold: float = 0.5
    data_dir: Path = field(default_factory=lambda: Path("data"))
    reports_dir: Path = field(default_factory=lambda: Path("reports"))

    @property
    def repos_dir(self) -> Path:
        return self.data_dir / "repos"

    @property
    def db_path(self) -> Path:
        return self.data_dir / "semgraph.db"


# ---------------------------------------------------------------------------
# High-risk repo categories (for watch-risky mode)
# ---------------------------------------------------------------------------

HIGH_RISK_CATEGORIES: Dict[str, List[str]] = {
    "crypto": ["openssl", "libsodium", "gnupg", "age", "age-encryption"],
    "auth": ["oauth2-proxy", "keycloak", "passport", "django-allauth"],
    "web_framework": ["django", "flask", "fastapi", "express", "rails"],
    "parser": ["lxml", "beautifulsoup4", "pyyaml", "toml", "msgpack"],
    "serialization": ["protobuf", "flatbuffers", "avro", "thrift"],
    "package_manager": ["pip", "npm", "cargo", "go"],
    "container": ["docker", "containerd", "podman", "buildkit"],
    "ci_cd": ["jenkins", "github-actions", "gitlab-runner"],
}
