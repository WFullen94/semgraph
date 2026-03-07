"""Abstract base for language-specific AST analyzers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Set


class ChangeKind(Enum):
    FUNCTION_ADDED = "function_added"
    FUNCTION_REMOVED = "function_removed"
    FUNCTION_SIGNATURE_CHANGED = "function_signature_changed"
    FUNCTION_BODY_CHANGED = "function_body_changed"
    CALL_ADDED = "call_added"
    CALL_REMOVED = "call_removed"
    IMPORT_ADDED = "import_added"
    IMPORT_REMOVED = "import_removed"
    VALIDATION_REMOVED = "validation_removed"
    VALIDATION_ADDED = "validation_added"
    EXCEPTION_HANDLING_CHANGED = "exception_handling_changed"
    SECURITY_DEFAULT_WEAKENED = "security_default_weakened"
    SECURITY_DEFAULT_STRENGTHENED = "security_default_strengthened"
    CONTROL_FLOW_CHANGED = "control_flow_changed"
    CLASS_CHANGED = "class_changed"
    RETURN_CHANGED = "return_changed"


@dataclass
class SemanticChange:
    kind: ChangeKind
    description: str
    location: str  # e.g., "function validate_token, line 42"
    old_snippet: Optional[str] = None
    new_snippet: Optional[str] = None
    severity_hint: str = "medium"  # low, medium, high, critical
    dangerous_call: Optional[str] = None  # If a dangerous call was added/removed

    def to_dict(self) -> dict:
        return {
            "kind": self.kind.value,
            "description": self.description,
            "location": self.location,
            "old_snippet": self.old_snippet,
            "new_snippet": self.new_snippet,
            "severity_hint": self.severity_hint,
            "dangerous_call": self.dangerous_call,
        }


@dataclass
class FunctionInfo:
    name: str
    params: List[str]
    return_annotation: Optional[str] = None
    decorators: List[str] = field(default_factory=list)
    calls: Set[str] = field(default_factory=set)
    has_validation: bool = False
    line_start: int = 0
    line_end: int = 0
    body_hash: str = ""  # Hash of normalized body for quick comparison


@dataclass
class FileSemantics:
    """Extracted semantic information from a single file."""
    functions: Dict[str, FunctionInfo] = field(default_factory=dict)
    imports: Set[str] = field(default_factory=set)
    classes: Set[str] = field(default_factory=set)
    global_calls: Set[str] = field(default_factory=set)
    exports: Set[str] = field(default_factory=set)


class LanguageAnalyzer(ABC):
    """Base class for language-specific semantic analysis."""

    @abstractmethod
    def parse_semantics(self, source: str) -> Optional[FileSemantics]:
        """Extract semantic info from source code."""
        ...

    @abstractmethod
    def diff_semantics(
        self, old_source: Optional[str], new_source: Optional[str], file_path: str
    ) -> List[SemanticChange]:
        """Compare old and new source, return semantic changes."""
        ...

    def _diff_functions(
        self,
        old_funcs: Dict[str, FunctionInfo],
        new_funcs: Dict[str, FunctionInfo],
        file_path: str,
    ) -> List[SemanticChange]:
        """Shared logic: diff function sets between old and new."""
        from semgraph.config import DANGEROUS_CALLS

        changes: List[SemanticChange] = []

        all_names = set(old_funcs.keys()) | set(new_funcs.keys())
        for name in sorted(all_names):
            old_fn = old_funcs.get(name)
            new_fn = new_funcs.get(name)

            if old_fn is None and new_fn is not None:
                dangerous = new_fn.calls & DANGEROUS_CALLS
                changes.append(SemanticChange(
                    kind=ChangeKind.FUNCTION_ADDED,
                    description=f"New function `{name}` added",
                    location=f"{file_path}:{new_fn.line_start}",
                    new_snippet=f"def {name}({', '.join(new_fn.params)})",
                    severity_hint="high" if dangerous else "low",
                    dangerous_call=", ".join(dangerous) if dangerous else None,
                ))
                continue

            if old_fn is not None and new_fn is None:
                was_validation = old_fn.has_validation or any(
                    kw in name.lower()
                    for kw in ("valid", "check", "verify", "sanitiz", "auth")
                )
                changes.append(SemanticChange(
                    kind=ChangeKind.FUNCTION_REMOVED,
                    description=f"Function `{name}` removed",
                    location=f"{file_path}:{old_fn.line_start}",
                    old_snippet=f"def {name}({', '.join(old_fn.params)})",
                    severity_hint="high" if was_validation else "medium",
                ))
                continue

            # Both exist — check for changes
            if old_fn.params != new_fn.params:
                changes.append(SemanticChange(
                    kind=ChangeKind.FUNCTION_SIGNATURE_CHANGED,
                    description=f"Function `{name}` signature changed",
                    location=f"{file_path}:{new_fn.line_start}",
                    old_snippet=f"def {name}({', '.join(old_fn.params)})",
                    new_snippet=f"def {name}({', '.join(new_fn.params)})",
                    severity_hint="medium",
                ))

            if old_fn.body_hash != new_fn.body_hash:
                # Check for added/removed dangerous calls
                added_calls = new_fn.calls - old_fn.calls
                removed_calls = old_fn.calls - new_fn.calls
                dangerous_added = added_calls & DANGEROUS_CALLS
                dangerous_removed = removed_calls & DANGEROUS_CALLS

                if dangerous_added:
                    changes.append(SemanticChange(
                        kind=ChangeKind.CALL_ADDED,
                        description=f"Dangerous call(s) added in `{name}`: {', '.join(dangerous_added)}",
                        location=f"{file_path}:{new_fn.line_start}",
                        severity_hint="high",
                        dangerous_call=", ".join(dangerous_added),
                    ))
                if dangerous_removed:
                    changes.append(SemanticChange(
                        kind=ChangeKind.CALL_REMOVED,
                        description=f"Dangerous call(s) removed from `{name}`: {', '.join(dangerous_removed)}",
                        location=f"{file_path}:{new_fn.line_start}",
                        severity_hint="low",
                        dangerous_call=", ".join(dangerous_removed),
                    ))

                # Check validation changes
                if old_fn.has_validation and not new_fn.has_validation:
                    changes.append(SemanticChange(
                        kind=ChangeKind.VALIDATION_REMOVED,
                        description=f"Validation removed from `{name}`",
                        location=f"{file_path}:{new_fn.line_start}",
                        severity_hint="high",
                    ))
                elif not old_fn.has_validation and new_fn.has_validation:
                    changes.append(SemanticChange(
                        kind=ChangeKind.VALIDATION_ADDED,
                        description=f"Validation added to `{name}`",
                        location=f"{file_path}:{new_fn.line_start}",
                        severity_hint="low",
                    ))

                # If body changed but nothing specific flagged, still note it
                if not dangerous_added and not dangerous_removed:
                    if old_fn.has_validation == new_fn.has_validation:
                        changes.append(SemanticChange(
                            kind=ChangeKind.FUNCTION_BODY_CHANGED,
                            description=f"Function `{name}` body modified",
                            location=f"{file_path}:{new_fn.line_start}",
                            severity_hint="low",
                        ))

        return changes

    def _diff_imports(
        self,
        old_imports: Set[str],
        new_imports: Set[str],
        file_path: str,
    ) -> List[SemanticChange]:
        """Shared logic: diff import sets."""
        changes: List[SemanticChange] = []
        for imp in sorted(new_imports - old_imports):
            changes.append(SemanticChange(
                kind=ChangeKind.IMPORT_ADDED,
                description=f"Import added: `{imp}`",
                location=file_path,
                new_snippet=imp,
                severity_hint="low",
            ))
        for imp in sorted(old_imports - new_imports):
            changes.append(SemanticChange(
                kind=ChangeKind.IMPORT_REMOVED,
                description=f"Import removed: `{imp}`",
                location=file_path,
                old_snippet=imp,
                severity_hint="low",
            ))
        return changes
