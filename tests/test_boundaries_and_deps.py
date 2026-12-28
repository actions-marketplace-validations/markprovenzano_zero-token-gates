"""Import boundary and declared-dependency gate tests."""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from helpers import scan_repo, write_clean_repo, write_file


class BoundariesAndDepsTests(unittest.TestCase):
    """Verify stdlib, declared deps, and optional layer rules."""

    def test_clean_repo_passes(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_clean_repo(root)
            report = scan_repo(root, "boundaries_and_deps")
            self.assertTrue(report["ok"])

    def test_undeclared_import_is_flagged(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_clean_repo(root)
            write_file(root / "src" / "synth_clean" / "net.py", "import requests\n")
            report = scan_repo(root, "boundaries_and_deps")
            self.assertFalse(report["ok"])
            self.assertTrue(
                any("requests" in str(item["message"]) for item in report["findings"])
            )

    def test_declared_dependency_is_allowed(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_clean_repo(root)
            write_file(
                root / "pyproject.toml",
                '[project]\nname = "synth-clean"\nversion = "0.0.0"\n'
                'dependencies = ["requests>=2"]\n',
            )
            write_file(root / "src" / "synth_clean" / "net.py", "import requests\n")
            report = scan_repo(root, "boundaries_and_deps")
            self.assertTrue(report["ok"])

    def test_layer_rule_blocks_cross_import(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_clean_repo(root)
            write_file(
                root / "src" / "synth_clean" / "core.py",
                "import synth_clean.adapters\n",
            )
            write_file(root / "src" / "synth_clean" / "adapters.py", "VALUE = 1\n")
            config = {
                "layer_rules": [
                    {"path": "src/synth_clean/core.py", "forbid": ["synth_clean.adapters"]}
                ]
            }
            write_file(root / "zero-token-gates.json", json.dumps(config))
            report = scan_repo(root, "boundaries_and_deps")
            self.assertFalse(report["ok"])

    def test_invalid_pyproject_is_flagged(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(root / "pyproject.toml", "[[[")
            write_file(root / "app.py", "VALUE = 1\n")
            report = scan_repo(root, "boundaries_and_deps")
            self.assertFalse(report["ok"])
