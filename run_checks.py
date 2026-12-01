"""Bounded offline checks; invoke only through gate.py in the local venv."""
import hashlib
import importlib.metadata
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch
from urllib.parse import unquote, urlparse

ROOT = Path(__file__).resolve().parent
SHA = "21b3619b8ef492bab5292cb164ccef78230e8041"


def verify_origin(upstream):
    def git(*args):
        return subprocess.check_output(
            ["git", "--no-optional-locks", "-c", "core.fsmonitor=false", "-c", "core.autocrlf=true",
             "-c", "core.filemode=false", "-C", str(upstream), *args],
            text=True).strip()
    assert git("rev-parse", "HEAD") == SHA, "checkout SHA mismatch"
    assert git("remote", "get-url", "origin") == (
        "https://github.com/noamgat/lm-format-enforcer.git")
    assert not git("status", "--porcelain", "--untracked-files=no"), "dirty checkout"
    dist = importlib.metadata.distribution("lm-format-enforcer")
    assert dist.version == "0.11.2"
    origin = json.loads(dist.read_text("direct_url.json"))
    assert Path(unquote(urlparse(origin["url"]).path)).resolve() == upstream
    installed = Path(dist.locate_file("lmformatenforcer")).resolve()
    assert sys.prefix != sys.base_prefix, "use a dedicated virtual environment"
    assert installed.is_relative_to(Path(sys.prefix).resolve()), "not a local package"
    # Compare every installed/source Python file before executing package code.
    source = upstream / "lmformatenforcer"
    source_paths = {p.relative_to(source) for p in source.rglob("*.py")}
    installed_paths = {p.relative_to(installed) for p in installed.rglob("*.py")}
    assert source_paths == installed_paths
    for relative in source_paths:
        expected = subprocess.check_output(
            ["git", "-C", str(upstream), "show",
             f"{SHA}:lmformatenforcer/{relative.as_posix()}"])
        # Git checkout may use CRLF on this Windows-mounted tree.
        for content in ((source / relative).read_bytes(),
                        (installed / relative).read_bytes()):
            assert hashlib.sha256(content.replace(b"\r\n", b"\n")).digest() == (
                hashlib.sha256(expected.replace(b"\r\n", b"\n")).digest())
    spec = importlib.util.find_spec("lmformatenforcer")
    assert Path(spec.origin).resolve() == installed / "__init__.py"
    assert os.environ["OTEL_SDK_DISABLED"] == "true"
    assert os.environ["HOME"] == os.environ["XDG_CONFIG_HOME"]
    assert not any(k for k in os.environ if k.endswith(("TOKEN", "KEY", "PASSWORD")))
    print(f"ORIGIN PASS: {SHA}; {installed}; {len(source_paths)} Python files", flush=True)


if len(sys.argv) != 2:
    raise SystemExit("Run gate.py with --upstream pointing to the verified checkout")
verify_origin(Path(sys.argv[1]).resolve())
# -I excludes the current directory; add only this trusted exercise after provenance.
sys.path.insert(0, str(ROOT))
import prefix_audit as audit
from lmformatenforcer import StringParser, UnionParser


class Contract(unittest.TestCase):
    def test_exact_json(self):
        for prefix, expected in (
            ("", '{"prefix":"","allowed_next":["a","r"],"can_end":false}'),
            ("a", '{"prefix":"a","allowed_next":["c"],"can_end":false}'),
            ("accept", '{"prefix":"accept","allowed_next":[],"can_end":true}'),
            ("reject", '{"prefix":"reject","allowed_next":[],"can_end":true}')):
            self.assertEqual(audit.render(prefix), expected)

    def test_all_valid_states_fresh(self):
        for label in ("accept", "reject"):
            for index in range(len(label) + 1):
                prefix = label[:index]
                result = audit.inspect_prefix(prefix)
                expected = ["a", "r"] if index == 0 else sorted(set(label[index:index+1]))
                self.assertEqual(result, {"prefix": prefix, "allowed_next": expected,
                                          "can_end": index == len(label)})
        self.assertEqual(audit.inspect_prefix("")["allowed_next"], ["a", "r"])

    def test_inputs(self):
        self.assertEqual(audit.inspect_prefix(), {"error": "invalid_input"})
        for value in (None, False, 0, [], {}, b"a"):
            self.assertEqual(audit.inspect_prefix(value), {"error": "invalid_input"})
        for value in ("x", "acceptx", "rejectx", "Accept", "acx", "a\n", "🙂", "a"*16):
            self.assertEqual(audit.inspect_prefix(value), {"error": "invalid_prefix"})
        for value in ("a"*17, "🙂"*17):
            with patch.object(audit, "fresh_parser", side_effect=AssertionError("too late")):
                self.assertEqual(audit.inspect_prefix(value), {"error": "input_too_long"})

    def test_membership_before_add(self):
        # Upstream UnionParser silently returns an empty union for an invalid char.
        # A result-only test cannot detect that violation; observe actual calls.
        calls = []
        class Observed:
            def __init__(self, inner):
                self.inner = inner
            def get_allowed_characters(self):
                return self.inner.get_allowed_characters()
            def can_end(self):
                return self.inner.can_end()
            def add_character(self, char):
                calls.append(char)
                self_outer.assertIn(char, self.get_allowed_characters())
                return Observed(self.inner.add_character(char))
        self_outer = self
        factory = audit.fresh_parser
        for value, expected in (("x", []), ("acceptx", list("accept"))):
            calls.clear()
            with patch.object(audit, "fresh_parser", lambda: Observed(factory())):
                self.assertEqual(audit.inspect_prefix(value), {"error": "invalid_prefix"})
            self.assertEqual(calls, expected)

    def test_pinned_immutable_states(self):
        original = UnionParser([StringParser("accept"), StringParser("reject")])
        advanced = original.add_character("a")
        self.assertIsInstance(advanced, StringParser)
        self.assertEqual(set(original.get_allowed_characters()), {"a", "r"})
        self.assertEqual(advanced.get_allowed_characters(), "c")
        self.assertFalse(original.can_end())
        self.assertFalse(advanced.can_end())

    def test_sort_and_unique(self):
        for ordering in ("raar", "ar", "rraa"):
            class Unordered:
                def get_allowed_characters(self):
                    return ordering
                def can_end(self):
                    return False
            with patch.object(audit, "fresh_parser", Unordered):
                self.assertEqual(audit.render(""),
                                 '{"prefix":"","allowed_next":["a","r"],"can_end":false}')


def suite_result(module):
    with patch.dict(globals(), audit=module):
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Contract)
        return unittest.TextTestRunner(verbosity=2).run(suite)


if __name__ == "__main__":
    import types
    assert suite_result(audit).wasSuccessful(), "contract failure"
    source = (ROOT / "prefix_audit.py").read_text()
    mutations = {
        "discard_returned_state": ("parser = parser.add_character(character)",
                                    "parser.add_character(character)"),
        "skip_membership_check": ("if character not in parser.get_allowed_characters():",
                                  "if False:")}
    for name, (before, after) in mutations.items():
        assert source.count(before) == 1
        mutant = types.ModuleType(name)
        exec(compile(source.replace(before, after), name, "exec"), mutant.__dict__)
        result = suite_result(mutant)
        assert not result.wasSuccessful(), f"surviving mutant: {name}"
        print(f"MUTANT KILLED: {name} ({len(result.failures)} failures, "
              f"{len(result.errors)} errors)", flush=True)
    print("PASS: contract, provenance, pinned states, and both mutation controls")
