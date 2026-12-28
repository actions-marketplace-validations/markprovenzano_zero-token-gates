"""Static-Knob Ratchet Gate tests."""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from helpers import scan_repo, write_file


class PolicyCapGateTests(unittest.TestCase):
    """Verify Python caps, JSON knobs, safety markers, and baselines."""

    def test_python_limit_is_flagged(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(root / "caps.py", "MAX_TOKEN_LIMIT = 100\n")
            report = scan_repo(root, "policy_cap_gate")
            self.assertFalse(report["ok"])

    def test_safety_invariant_marker_allows_cap(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(
                root / "caps.py",
                "# safety-invariant: documented hard stop\nMAX_TOKEN_LIMIT = 100\n",
            )
            report = scan_repo(root, "policy_cap_gate")
            self.assertTrue(report["ok"])

    def test_json_timeout_knob_is_flagged(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(root / "config.json", '{"timeout_seconds": 12}\n')
            report = scan_repo(root, "policy_cap_gate")
            self.assertFalse(report["ok"])

    def test_ratchet_baseline_freezes_existing_knobs(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(root / "caps.py", "MAX_TOKEN_LIMIT = 100\n")
            write_file(root / "config.json", '{"timeout_seconds": 12}\n')
            baseline = {
                "python_names": ["MAX_TOKEN_LIMIT"],
                "json_keys": {"config.json": ["timeout_seconds"]},
            }
            write_file(root / "zero-token-gates.ratchet.json", json.dumps(baseline))
            report = scan_repo(root, "policy_cap_gate")
            self.assertTrue(report["ok"])
            write_file(root / "extra.py", "NEW_RETRY_LIMIT = 3\n")
            blocked = scan_repo(root, "policy_cap_gate")
            self.assertFalse(blocked["ok"])

    def test_invalid_json_is_flagged(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(root / "broken.json", "{")
            report = scan_repo(root, "policy_cap_gate")
            self.assertFalse(report["ok"])
