"""Python-specific AST semantic analysis using stdlib ast module."""

from __future__ import annotations

import ast
import hashlib
import logging
from typing import Dict, List, Optional, Set

from semgraph.config import DANGEROUS_CALLS, SECURITY_DEFAULTS, VALIDATION_PATTERNS
from semgraph.languages.base import (
    ChangeKind,
    FileSemantics,
    FunctionInfo,
    LanguageAnalyzer,
    SemanticChange,
)

logger = logging.getLogger(__name__)


class PythonAnalyzer(LanguageAnalyzer):
    """AST-based semantic analysis for Python source code."""

    def parse_semantics(self, source: str) -> Optional[FileSemantics]:
        try:
            tree = ast.parse(source)
        except SyntaxError:
            logger.debug("Failed to parse Python source")
            return None

        semantics = FileSemantics()

        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fn_info = self._extract_function(node, source)
                semantics.functions[node.name] = fn_info
            elif isinstance(node, ast.ClassDef):
                semantics.classes.add(node.name)
                # Extract methods
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        qualified = f"{node.name}.{item.name}"
                        semantics.functions[qualified] = self._extract_function(item, source)
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                for imp in _extract_imports(node):
                    semantics.imports.add(imp)

        # Top-level calls
        for node in ast.iter_child_nodes(tree):
            if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
                call_name = _get_call_name(node.value)
                if call_name:
                    semantics.global_calls.add(call_name)

        return semantics

    def diff_semantics(
        self, old_source: Optional[str], new_source: Optional[str], file_path: str
    ) -> List[SemanticChange]:
        old_sem = self.parse_semantics(old_source) if old_source else FileSemantics()
        new_sem = self.parse_semantics(new_source) if new_source else FileSemantics()

        if old_sem is None:
            old_sem = FileSemantics()
        if new_sem is None:
            new_sem = FileSemantics()

        changes: List[SemanticChange] = []
        changes.extend(self._diff_functions(old_sem.functions, new_sem.functions, file_path))
        changes.extend(self._diff_imports(old_sem.imports, new_sem.imports, file_path))
        changes.extend(self._check_security_defaults(old_source, new_source, file_path))

        return changes

    def _extract_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef, source: str) -> FunctionInfo:
        params = []
        for arg in node.args.args:
            param = arg.arg
            params.append(param)
        for arg in node.args.kwonlyargs:
            params.append(arg.arg)

        # Decorators
        decorators = []
        for dec in node.decorator_list:
            if isinstance(dec, ast.Name):
                decorators.append(dec.id)
            elif isinstance(dec, ast.Attribute):
                decorators.append(ast.dump(dec))

        # Return annotation
        ret = None
        if node.returns:
            try:
                ret = ast.unparse(node.returns)
            except Exception:
                pass

        # Calls within the function
        calls: Set[str] = set()
        has_validation = False
        for child in ast.walk(node):
            if isinstance(child, ast.Call):
                call_name = _get_call_name(child)
                if call_name:
                    calls.add(call_name)
            # Check for validation patterns
            if isinstance(child, ast.Assert):
                has_validation = True
            elif isinstance(child, ast.Raise):
                has_validation = True
            elif isinstance(child, ast.If):
                # Check for "if not x" style validation
                if isinstance(child.test, ast.UnaryOp) and isinstance(child.test.op, ast.Not):
                    has_validation = True

        # Body hash for quick comparison
        try:
            body_source = ast.dump(node)
            body_hash = hashlib.md5(body_source.encode()).hexdigest()
        except Exception:
            body_hash = ""

        return FunctionInfo(
            name=node.name,
            params=params,
            return_annotation=ret,
            decorators=decorators,
            calls=calls,
            has_validation=has_validation,
            line_start=node.lineno,
            line_end=node.end_lineno or node.lineno,
            body_hash=body_hash,
        )

    def _check_security_defaults(
        self,
        old_source: Optional[str],
        new_source: Optional[str],
        file_path: str,
    ) -> List[SemanticChange]:
        """Check for weakened security defaults (e.g., verify=True → verify=False)."""
        changes: List[SemanticChange] = []
        if not old_source or not new_source:
            return changes

        for secure, insecure in SECURITY_DEFAULTS.items():
            old_has_secure = secure in old_source
            new_has_insecure = insecure in new_source
            if old_has_secure and new_has_insecure and secure not in new_source:
                changes.append(SemanticChange(
                    kind=ChangeKind.SECURITY_DEFAULT_WEAKENED,
                    description=f"Security default weakened: `{secure}` → `{insecure}`",
                    location=file_path,
                    old_snippet=secure,
                    new_snippet=insecure,
                    severity_hint="critical",
                ))

        return changes


def _get_call_name(node: ast.Call) -> Optional[str]:
    """Extract the full dotted name from a Call node."""
    if isinstance(node.func, ast.Name):
        return node.func.id
    elif isinstance(node.func, ast.Attribute):
        parts = []
        current = node.func
        while isinstance(current, ast.Attribute):
            parts.append(current.attr)
            current = current.value
        if isinstance(current, ast.Name):
            parts.append(current.id)
            return ".".join(reversed(parts))
    return None


def _extract_imports(node: ast.Import | ast.ImportFrom) -> List[str]:
    """Extract import names from an import statement."""
    results = []
    if isinstance(node, ast.Import):
        for alias in node.names:
            results.append(alias.name)
    elif isinstance(node, ast.ImportFrom):
        module = node.module or ""
        for alias in node.names:
            if module:
                results.append(f"{module}.{alias.name}")
            else:
                results.append(alias.name)
    return results
