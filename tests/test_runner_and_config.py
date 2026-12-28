"""Runner, config, registry, and package dogfood tests."""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from helpers import scan_repo, write_clean_repo, write_file
from zero_token_gates.config import apply_cli_overrides, load_config
from zero_token_gates.registry import list_gate_ids, resolve_gates
from zero_token_gates.runner import run_gates

REPO_ROOT = Path(__file__).resolve().parents[1]


class RunnerAndConfigTests(unittest.TestCase):
    """Verify config loading, gate selection, and repository dogfood."""

    def test_resolve_all_and_subset(self) -> None:
        all_ids = list_gate_ids()
        self.assertEqual([gate.gate_id for gate in resolve_gates("all")], all_ids)
        subset = resolve_gates("preflight,secrets_and_pii")
        self.assertEqual([gate.gate_id for gate in subset], ["preflight", "secrets_and_pii"])

    def test_unknown_gate_raises(self) -> None:
        with self.assertRaises(ValueError):
            resolve_gates("missing_gate")

    def test_load_config_and_cli_overrides(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(root / "zero-token-gates.json", json.dumps({"max_file_lines": 20}))
            config = load_config(root)
            self.assertEqual(config.max_file_lines, 20)
            updated = apply_cli_overrides(config, max_file_lines=12, max_complexity=4)
            self.assertEqual(updated.max_file_lines, 12)
            self.assertEqual(updated.max_complexity, 4)

    def test_invalid_config_raises(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(root / "zero-token-gates.json", "[]")
            with self.assertRaises(ValueError):
                load_config(root)

    def test_missing_explicit_config_raises(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(ValueError):
                load_config(root, root / "missing.json")

    def test_run_gates_rejects_missing_path(self) -> None:
        with self.assertRaises(ValueError):
            run_gates(Path("definitely-missing-ztg-path"))

    def test_subset_scan_on_clean_repo(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_clean_repo(root)
            report = scan_repo(root, "preflight")
            self.assertTrue(report["ok"])
            self.assertEqual(report["gates"], ["preflight"])

    def test_repo_dogfood_is_clean(self) -> None:
        report = run_gates(REPO_ROOT)
        self.assertTrue(report["ok"], msg=str(report["findings"]))
