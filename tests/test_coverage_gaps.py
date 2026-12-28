"""Extra branch coverage for helpers, formats, and edge paths."""

from __future__ import annotations

import ast
import io
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

from helpers import write_file
from zero_token_gates.cli import main
from zero_token_gates.config import apply_cli_overrides, load_config
from zero_token_gates.demo import run_demo
from zero_token_gates.gates.complexity_and_security import function_complexity
from zero_token_gates.redact import redact_snippet
from zero_token_gates.registry import resolve_gates
from zero_token_gates.runner import run_gates
from zero_token_gates.walk import count_source_lines, iter_files, should_skip


class CoverageGapTests(unittest.TestCase):
    """Cover remaining branches that the primary suites leave thin."""

    def test_redact_snippet_trims_long_lines(self) -> None:
        snippet = redact_snippet("x" * 200, limit=20)
        self.assertTrue(snippet.endswith("..."))
        self.assertEqual(len(snippet), 20)

    def test_count_source_lines_variants(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            empty = root / "empty.py"
            empty.write_bytes(b"")
            no_nl = root / "nonew.py"
            no_nl.write_bytes(b"x = 1")
            self.assertEqual(count_source_lines(empty), 0)
            self.assertEqual(count_source_lines(no_nl), 1)

    def test_skip_and_iter_missing_root(self) -> None:
        missing = Path("definitely-missing-ztg-root")
        self.assertEqual(iter_files(missing), [])
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            skipped = root / ".venv" / "lib.py"
            write_file(skipped, "VALUE = 1\n")
            self.assertTrue(should_skip(skipped, root))

    def test_cli_overrides_reject_non_positive(self) -> None:
        config = load_config(Path("."))
        with self.assertRaises(ValueError):
            apply_cli_overrides(config, max_file_lines=0)
        with self.assertRaises(ValueError):
            apply_cli_overrides(config, max_complexity=-1)

    def test_empty_gate_selection_raises(self) -> None:
        with self.assertRaises(ValueError):
            resolve_gates(",")

    def test_comprehension_complexity(self) -> None:
        tree = ast.parse("def f(xs):\n    return [x for x in xs if x]\n")
        func = tree.body[0]
        assert isinstance(func, ast.FunctionDef)
        self.assertGreaterEqual(function_complexity(func), 3)

    def test_demo_report_ok(self) -> None:
        report = run_demo()
        self.assertTrue(report["ok"])
        self.assertGreater(int(report["poisoned"]["finding_count"]), 0)
        self.assertEqual(int(report["clean"]["finding_count"]), 0)

    def test_cli_json_scan(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(root / "ok.py", "VALUE = 1\n")
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                code = main(["--path", str(root), "--format", "json", "--gates", "preflight"])
            self.assertEqual(code, 0)
            self.assertIn('"ok": true', stdout.getvalue())

    def test_file_path_is_rejected(self) -> None:
        with TemporaryDirectory() as tmp:
            target = Path(tmp) / "file.py"
            write_file(target, "VALUE = 1\n")
            with self.assertRaises(ValueError):
                run_gates(target)
