"""Sandbox boundary gate tests."""

from __future__ import annotations

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from helpers import scan_repo, write_file


class SandboxBoundaryTests(unittest.TestCase):
    """Verify traversal, subprocess strings, and escaped writes."""

    def test_traversal_literal_is_flagged(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            marker = "." + "./etc/passwd"
            write_file(root / "paths.py", f'TARGET = "{marker}"\n')
            report = scan_repo(root, "sandbox_boundary")
            self.assertFalse(report["ok"])

    def test_subprocess_string_command_is_flagged(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(
                root / "run.py",
                "import subprocess\nsubprocess.run('echo hi')\n",
            )
            report = scan_repo(root, "sandbox_boundary")
            self.assertFalse(report["ok"])

    def test_absolute_write_outside_root_is_flagged(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            outside = Path(tmp).resolve().parent / "outside-write.txt"
            write_file(
                root / "writer.py",
                f"from pathlib import Path\nPath({str(outside)!r}).write_text('x')\n",
            )
            report = scan_repo(root, "sandbox_boundary")
            self.assertFalse(report["ok"])

    def test_relative_write_passes(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(
                root / "writer.py",
                "from pathlib import Path\nPath('out.txt').write_text('x')\n",
            )
            report = scan_repo(root, "sandbox_boundary")
            self.assertTrue(report["ok"])
