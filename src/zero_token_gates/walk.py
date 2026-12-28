"""Repository walking helpers that skip VCS, cache, and virtualenv directories."""

from __future__ import annotations

from pathlib import Path

SKIP_DIR_NAMES: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        "node_modules",
        "dist",
        "build",
        "htmlcov",
        ".eggs",
    }
)

SKIP_SUFFIXES: frozenset[str] = frozenset(
    {".pyc", ".pyo", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".whl", ".so", ".dll", ".exe"}
)
SKIP_FILE_NAMES: frozenset[str] = frozenset({".coverage", "coverage.xml"})


def relative_posix(path: Path, root: Path) -> str:
    """Return a POSIX path relative to ``root`` when the file lives under it."""
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def should_skip(path: Path, root: Path) -> bool:
    """Return True when ``path`` sits under a skipped directory or has a binary suffix."""
    try:
        parts = path.resolve().relative_to(root.resolve()).parts
    except ValueError:
        parts = path.parts
    if any(part in SKIP_DIR_NAMES or part.endswith(".egg-info") for part in parts):
        return True
    if path.name in SKIP_FILE_NAMES or path.name.startswith(".coverage"):
        return True
    return path.suffix.lower() in SKIP_SUFFIXES


def iter_files(root: Path) -> list[Path]:
    """Return sorted files under ``root`` excluding skipped directories."""
    files: list[Path] = []
    if not root.exists():
        return files
    for path in sorted(root.rglob("*")):
        if path.is_file() and not should_skip(path, root):
            files.append(path)
    return files


def python_files(paths: list[Path]) -> list[Path]:
    """Return the Python modules from a collected file list."""
    return [path for path in paths if path.suffix == ".py"]


def json_files(paths: list[Path]) -> list[Path]:
    """Return JSON files from a collected file list."""
    return [path for path in paths if path.suffix.lower() == ".json"]


def count_source_lines(path: Path) -> int:
    """Count source lines, treating a trailing newline as the end of the last line."""
    data = path.read_bytes()
    if not data:
        return 0
    newlines = data.count(b"\n")
    if data.endswith(b"\n"):
        return newlines
    return newlines + 1
