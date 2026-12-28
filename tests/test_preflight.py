"""Preflight hygiene gate tests."""

from __future__ import annotations

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from helpers import scan_repo, write_file


class PreflightTests(unittest.TestCase):
    """Verify UTF-8, syntax, and conflict-marker checks."""

    def test_clean_tree_passes(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(root / "ok.py", "VALUE = 1\n")
            report = scan_repo(root, "preflight")
            self.assertTrue(report["ok"])

    def test_syntax_error_is_flagged(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(root / "broken.py", "def oops(\n")
            report = scan_repo(root, "preflight")
            self.assertFalse(report["ok"])

    def test_conflict_markers_are_flagged(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            start = "<" * 7
            end = ">" * 7
            write_file(root / "conflict.txt", f"{start} HEAD\nmine\n{end} branch\n")
            report = scan_repo(root, "preflight")
            self.assertFalse(report["ok"])

    def test_invalid_utf8_is_flagged(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bad.txt").write_bytes(b"\xff\xfe not utf-8")
            report = scan_repo(root, "preflight")
            self.assertFalse(report["ok"])
