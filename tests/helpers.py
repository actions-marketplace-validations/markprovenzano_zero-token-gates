"""Shared helpers that build synthetic fixtures at runtime."""

from __future__ import annotations

from pathlib import Path

from zero_token_gates.runner import RunOptions, run_gates


def synth_api_key() -> str:
    """Build a low-entropy synthetic API key at runtime."""
    return "".join(["sk-", "b" * 32])


def synth_org_id() -> str:
    """Build a low-entropy synthetic provider org identifier at runtime."""
    return "".join(["org_", "c" * 16])


def synth_bearer() -> str:
    """Build a low-entropy synthetic bearer token at runtime."""
    return "".join(["Bearer ", "d" * 24])


def synth_windows_path() -> str:
    """Build a synthetic personal Windows path at runtime."""
    return "".join(["C:", "\\", "Users", "\\", "synthuser", "\\", "notes.txt"])


def write_file(path: Path, text: str) -> None:
    """Write UTF-8 text, creating parent directories as needed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def scan_repo(root: Path, gates: str = "all", max_file_lines: int | None = None) -> dict:
    """Run gates against a fixture repository."""
    return run_gates(root, RunOptions(gates=gates, max_file_lines=max_file_lines))


def write_clean_repo(root: Path) -> None:
    """Write a tiny clean package tree."""
    write_file(
        root / "pyproject.toml",
        '[project]\nname = "synth-clean"\nversion = "0.0.0"\ndependencies = []\n',
    )
    write_file(root / "src" / "synth_clean" / "__init__.py", '"""Clean package."""\n')
    write_file(
        root / "src" / "synth_clean" / "app.py",
        "from pathlib import Path\n\n\ndef label(path: Path) -> str:\n"
        '    return path.read_text(encoding="utf-8").strip()\n',
    )
