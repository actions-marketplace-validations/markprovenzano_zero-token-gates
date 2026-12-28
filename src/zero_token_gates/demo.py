"""Offline demo that builds synthetic poisoned and clean fixtures at runtime."""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any

from zero_token_gates.findings import Finding
from zero_token_gates.report import build_report
from zero_token_gates.runner import run_gates

CLEAN_SOURCE = '''"""Clean fixture module."""

from pathlib import Path


def load_label(path: Path) -> str:
    """Return a stripped label from a UTF-8 file."""
    return path.read_text(encoding="utf-8").strip()
'''

CLEAN_PYPROJECT = """[project]
name = "synth-clean"
version = "0.0.0"
requires-python = ">=3.11"
dependencies = []
"""


def _synth_secret() -> str:
    return "".join(["sk-", "a" * 32])


def _synth_windows_path() -> str:
    return "".join(["C:", "\\", "Users", "\\", "synthuser", "\\", "notes.txt"])


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def write_clean_fixture(root: Path) -> None:
    """Write a small clean repository fixture."""
    _write(root / "pyproject.toml", CLEAN_PYPROJECT)
    _write(root / "src" / "synth_clean" / "__init__.py", '"""Clean package."""\n')
    _write(root / "src" / "synth_clean" / "app.py", CLEAN_SOURCE)


def write_poisoned_fixture(root: Path) -> None:
    """Write a synthetic poisoned repository fixture."""
    _write(
        root / "pyproject.toml",
        "[project]\nname = \"synth-poison\"\nversion = \"0.0.0\"\ndependencies = []\n",
    )
    poisoned = "\n".join(
        [
            '"""Poisoned fixture module."""',
            "import requests",
            "MAX_TOKEN_LIMIT = 100",
            "retry_count = 4",
            'MODEL_NAMES = ["synth_alpha", "synth_beta"]',
            f'TOKEN = "{_synth_secret()}"',
            f'HOME_NOTE = "{_synth_windows_path().replace(chr(92), chr(92) * 2)}"',
            'TRAVERSAL = "TRAVERSAL_PLACEHOLDER"',
            "def run_user(code):",
            "    return eval(code)",
            "",
        ]
    )
    poisoned = poisoned.replace("TRAVERSAL_PLACEHOLDER", "." + "./etc/passwd")
    _write(root / "src" / "synth_poison" / "__init__.py", '"""Poisoned package."""\n')
    _write(root / "src" / "synth_poison" / "app.py", poisoned)
    _write(root / "config.json", '{"timeout_seconds": 12}\n')
    _write(root / "broken.py", "def oops(\n")
    _write(root / "conflict.txt", "<<<<<<< HEAD\nmine\n=======\ntheirs\n>>>>>>> branch\n")


def run_demo() -> dict[str, Any]:
    """Run the poisoned vs clean fixture showcase and return a combined report."""
    with tempfile.TemporaryDirectory(prefix="ztg-demo-") as tmp:
        base = Path(tmp)
        poisoned_root = base / "poisoned"
        clean_root = base / "clean"
        write_poisoned_fixture(poisoned_root)
        write_clean_fixture(clean_root)
        poisoned = run_gates(poisoned_root)
        clean = run_gates(clean_root)
    poisoned_ok = (not poisoned["ok"]) and int(poisoned["finding_count"]) > 0
    clean_ok = bool(clean["ok"]) and int(clean["finding_count"]) == 0
    extra_lines = [
        "",
        "poisoned fixture:",
        f"  findings={poisoned['finding_count']} status={'caught' if poisoned_ok else 'missed'}",
        "clean fixture:",
        f"  findings={clean['finding_count']} status={'clean' if clean_ok else 'blocked'}",
    ]
    findings: list[Finding] = []
    report = build_report(
        path="demo",
        gates=list(poisoned.get("gates", [])),
        findings=findings,
        mode="demo",
        extra={
            "ok": poisoned_ok and clean_ok,
            "poisoned": poisoned,
            "clean": clean,
            "text_extra": extra_lines,
            "finding_count": int(poisoned["finding_count"]) + int(clean["finding_count"]),
            "error_count": int(poisoned["error_count"]) + int(clean["error_count"]),
        },
    )
    return report
