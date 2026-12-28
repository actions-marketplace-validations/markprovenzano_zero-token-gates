"""Anti-hardcoding gate tests."""

from __future__ import annotations

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from helpers import scan_repo, synth_windows_path, write_file


class AntiHardcodingTests(unittest.TestCase):
    """Verify model lists, magic constants, and machine paths."""

    def test_model_name_list_is_flagged(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(root / "models.py", 'MODEL_NAMES = ["synth_alpha", "synth_beta"]\n')
            report = scan_repo(root, "anti_hardcoding")
            self.assertFalse(report["ok"])
            self.assertTrue(
                any("model-name list" in str(item["message"]) for item in report["findings"])
            )

    def test_magic_retry_constant_is_flagged(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(root / "retry.py", "retry_count = 4\n")
            report = scan_repo(root, "anti_hardcoding")
            self.assertFalse(report["ok"])

    def test_machine_path_is_flagged(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            escaped = synth_windows_path().replace("\\", "\\\\")
            write_file(root / "paths.py", f'NOTE = "{escaped}"\n')
            report = scan_repo(root, "anti_hardcoding")
            self.assertFalse(report["ok"])

    def test_clean_module_passes(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(root / "ok.py", "NAMES = ['synth_only']\ncount = 1\n")
            report = scan_repo(root, "anti_hardcoding")
            self.assertTrue(report["ok"])
