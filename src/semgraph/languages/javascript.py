"""JavaScript/TypeScript AST analysis using tree-sitter."""

from __future__ import annotations

import hashlib
import logging
from typing import Dict, List, Optional, Set

from semgraph.config import DANGEROUS_CALLS
from semgraph.languages.base import (
    ChangeKind,
    FileSemantics,
    FunctionInfo,
    LanguageAnalyzer,
    SemanticChange,
)

logger = logging.getLogger(__name__)

# JS-specific dangerous calls (mapped to the generic set where possible)
JS_DANGEROUS_CALLS: Set[str] = {
    "eval", "Function",
    "child_process.exec", "child_process.execSync",
    "child_process.spawn", "child_process.spawnSync",
    "require('child_process')",
    "JSON.parse",  # Not dangerous alone, but context-dependent
    "document.write", "innerHTML",
    "setTimeout", "setInterval",  # When used with string args
    "fs.writeFileSync", "fs.writeFile",
    "fs.unlinkSync", "fs.unlink",
    "fs.rmSync", "fs.rm",
}

try:
    import tree_sitter
    from tree_sitter import Language, Parser

    TREE_SITTER_AVAILABLE = True
except ImportError:
    TREE_SITTER_AVAILABLE = False


class JavaScriptAnalyzer(LanguageAnalyzer):
    """Tree-sitter based JS/TS semantic analysis."""

    def __init__(self):
        if not TREE_SITTER_AVAILABLE:
            raise ImportError("tree-sitter is required for JavaScript analysis")
        self._parser = None
        self._language = None

    def _get_parser(self) -> "Parser":
        if self._parser is None:
            try:
                import tree_sitter_javascript
                self._language = Language(tree_sitter_javascript.language())
                self._parser = Parser(self._language)
            except ImportError:
                raise ImportError(
                    "tree-sitter-javascript is required. Install: pip install tree-sitter-javascript"
                )
        return self._parser

    def parse_semantics(self, source: str) -> Optional[FileSemantics]:
        try:
            parser = self._get_parser()
        except ImportError:
            return None

        tree = parser.parse(source.encode("utf-8"))
        semantics = FileSemantics()

        root = tree.root_node
        self._walk_node(root, semantics, source)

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

        return changes

    def _walk_node(self, node, semantics: FileSemantics, source: str):
        """Recursively walk the tree-sitter AST."""
        node_type = node.type

        if node_type in ("function_declaration", "method_definition", "arrow_function"):
            fn_info = self._extract_function(node, source)
            if fn_info:
                semantics.functions[fn_info.name] = fn_info

        elif node_type == "variable_declarator":
            # const foo = function() {} or const foo = () => {}
            name_node = node.child_by_field_name("name")
            value_node = node.child_by_field_name("value")
            if name_node and value_node and value_node.type in ("arrow_function", "function"):
                fn_info = self._extract_function(value_node, source, name_override=name_node.text.decode())
                if fn_info:
                    semantics.functions[fn_info.name] = fn_info

        elif node_type == "class_declaration":
            name_node = node.child_by_field_name("name")
            if name_node:
                semantics.classes.add(name_node.text.decode())

        elif node_type in ("import_statement", "import_declaration"):
            imp_text = node.text.decode().strip()
            semantics.imports.add(imp_text)

        elif node_type == "call_expression":
            call_name = self._get_call_name(node)
            if call_name:
                semantics.global_calls.add(call_name)

        for child in node.children:
            self._walk_node(child, semantics, source)

    def _extract_function(self, node, source: str, name_override: str = None) -> Optional[FunctionInfo]:
        """Extract function info from a tree-sitter node."""
        # Get name
        name = name_override
        if not name:
            name_node = node.child_by_field_name("name")
            if name_node:
                name = name_node.text.decode()
            elif node.type == "method_definition":
                name_node = node.child_by_field_name("name")
                if name_node:
                    name = name_node.text.decode()

        if not name:
            return None

        # Get parameters
        params = []
        params_node = node.child_by_field_name("parameters")
        if params_node:
            for child in params_node.children:
                if child.type in ("identifier", "required_parameter", "optional_parameter"):
                    param_name = child.text.decode().rstrip("?").split(":")[0].strip()
                    if param_name not in ("(", ")", ","):
                        params.append(param_name)

        # Get calls and check for validation
        calls: Set[str] = set()
        has_validation = False
        self._collect_calls(node, calls)

        # Check for throw statements (validation)
        body_text = node.text.decode()
        if "throw " in body_text or "assert" in body_text:
            has_validation = True

        body_hash = hashlib.md5(body_text.encode()).hexdigest()

        return FunctionInfo(
            name=name,
            params=params,
            calls=calls,
            has_validation=has_validation,
            line_start=node.start_point[0] + 1,
            line_end=node.end_point[0] + 1,
            body_hash=body_hash,
        )

    def _collect_calls(self, node, calls: Set[str]):
        """Recursively collect function call names."""
        if node.type == "call_expression":
            call_name = self._get_call_name(node)
            if call_name:
                calls.add(call_name)
        for child in node.children:
            self._collect_calls(child, calls)

    def _get_call_name(self, node) -> Optional[str]:
        """Extract function name from a call_expression node."""
        func_node = node.child_by_field_name("function")
        if not func_node:
            return None
        if func_node.type == "identifier":
            return func_node.text.decode()
        elif func_node.type == "member_expression":
            return func_node.text.decode()
        return None
