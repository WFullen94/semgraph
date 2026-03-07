"""Tests for AST semantic diffing."""

import pytest
from semgraph.languages.python import PythonAnalyzer
from semgraph.languages.base import ChangeKind


class TestPythonSemantics:
    def setup_method(self):
        self.analyzer = PythonAnalyzer()

    def test_parse_function(self):
        source = '''
def validate_token(token, secret):
    if not token:
        raise ValueError("missing token")
    return hmac.compare_digest(token, expected)
'''
        sem = self.analyzer.parse_semantics(source)
        assert sem is not None
        assert "validate_token" in sem.functions
        fn = sem.functions["validate_token"]
        assert fn.params == ["token", "secret"]
        assert fn.has_validation  # has raise ValueError

    def test_parse_imports(self):
        source = "import os\nfrom subprocess import run\n"
        sem = self.analyzer.parse_semantics(source)
        assert "os" in sem.imports
        assert "subprocess.run" in sem.imports

    def test_parse_class_methods(self):
        source = '''
class Auth:
    def check_password(self, pwd):
        return bcrypt.verify(pwd, self.hash)
'''
        sem = self.analyzer.parse_semantics(source)
        assert "Auth.check_password" in sem.functions

    def test_syntax_error_returns_none(self):
        source = "def broken(:\n    pass"
        sem = self.analyzer.parse_semantics(source)
        assert sem is None


class TestPythonDiff:
    def setup_method(self):
        self.analyzer = PythonAnalyzer()

    def test_function_added(self):
        old = "def foo(): pass"
        new = "def foo(): pass\ndef bar(): pass"
        changes = self.analyzer.diff_semantics(old, new, "test.py")
        kinds = [ch.kind for ch in changes]
        assert ChangeKind.FUNCTION_ADDED in kinds

    def test_function_removed(self):
        old = "def foo(): pass\ndef bar(): pass"
        new = "def foo(): pass"
        changes = self.analyzer.diff_semantics(old, new, "test.py")
        kinds = [ch.kind for ch in changes]
        assert ChangeKind.FUNCTION_REMOVED in kinds

    def test_dangerous_call_added(self):
        old = '''
def process(data):
    return data.strip()
'''
        new = '''
def process(data):
    return eval(data)
'''
        changes = self.analyzer.diff_semantics(old, new, "test.py")
        dangerous = [ch for ch in changes if ch.kind == ChangeKind.CALL_ADDED]
        assert len(dangerous) > 0
        assert any("eval" in (ch.dangerous_call or "") for ch in dangerous)

    def test_validation_removed(self):
        old = '''
def process(data):
    if not data:
        raise ValueError("empty")
    return data
'''
        new = '''
def process(data):
    return data
'''
        changes = self.analyzer.diff_semantics(old, new, "test.py")
        kinds = [ch.kind for ch in changes]
        assert ChangeKind.VALIDATION_REMOVED in kinds

    def test_import_added(self):
        old = "import os"
        new = "import os\nimport subprocess"
        changes = self.analyzer.diff_semantics(old, new, "test.py")
        import_added = [ch for ch in changes if ch.kind == ChangeKind.IMPORT_ADDED]
        assert len(import_added) > 0

    def test_security_default_weakened(self):
        old = "requests.get(url, verify=True)"
        new = "requests.get(url, verify=False)"
        changes = self.analyzer.diff_semantics(old, new, "test.py")
        weakened = [ch for ch in changes if ch.kind == ChangeKind.SECURITY_DEFAULT_WEAKENED]
        assert len(weakened) > 0

    def test_no_changes_same_code(self):
        code = "def foo():\n    return 42\n"
        changes = self.analyzer.diff_semantics(code, code, "test.py")
        assert len(changes) == 0

    def test_signature_change(self):
        old = "def foo(a, b): pass"
        new = "def foo(a): pass"
        changes = self.analyzer.diff_semantics(old, new, "test.py")
        sig_changes = [ch for ch in changes if ch.kind == ChangeKind.FUNCTION_SIGNATURE_CHANGED]
        assert len(sig_changes) > 0

    def test_new_file(self):
        new = "import pickle\ndef load(data):\n    return pickle.loads(data)\n"
        changes = self.analyzer.diff_semantics(None, new, "test.py")
        assert len(changes) > 0

    def test_deleted_file(self):
        old = "def validate(x):\n    assert x > 0\n"
        changes = self.analyzer.diff_semantics(old, None, "test.py")
        removed = [ch for ch in changes if ch.kind == ChangeKind.FUNCTION_REMOVED]
        assert len(removed) > 0
