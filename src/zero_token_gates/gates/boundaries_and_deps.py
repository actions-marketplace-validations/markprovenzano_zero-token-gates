"""Stdlib or declared-dependency import boundaries and optional layer rules."""

from __future__ import annotations

import ast
import re
import sys
import tomllib
from pathlib import Path

from zero_token_gates.context import ScanContext
from zero_token_gates.findings import Finding, error_finding

GATE_ID = "boundaries_and_deps"
CATEGORY = "boundaries"
GATE = (GATE_ID, CATEGORY)

_DEP_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+")


def _normalize(name: str) -> str:
    return name.lower().replace("-", "_")


def _extract_import_roots(tree: ast.AST) -> set[str]:
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            roots.add(node.module.split(".")[0])
    return roots


def _extract_full_imports(tree: ast.AST) -> set[str]:
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            modules.add(node.module)
    return modules


def _string_specs(values: object) -> list[str]:
    if not isinstance(values, list):
        return []
    return [item for item in values if isinstance(item, str)]


def _optional_specs(optional: object) -> list[str]:
    if not isinstance(optional, dict):
        return []
    raw: list[str] = []
    for group in optional.values():
        raw.extend(_string_specs(group))
    return raw


def _declared_dependencies(pyproject: dict[str, object]) -> set[str]:
    project = pyproject.get("project", {})
    if not isinstance(project, dict):
        return set()
    raw = _string_specs(project.get("dependencies"))
    raw.extend(_optional_specs(project.get("optional-dependencies")))
    names: set[str] = set()
    for spec in raw:
        match = _DEP_NAME_RE.match(spec.strip())
        if match:
            names.add(_normalize(match.group(0)))
    return names


def _first_party_roots(ctx: ScanContext) -> set[str]:
    roots: set[str] = set()
    src = ctx.root / "src"
    search_roots = [src] if src.is_dir() else [ctx.root]
    for base in search_roots:
        for child in base.iterdir():
            if child.name.startswith("."):
                continue
            if child.is_dir() and (child / "__init__.py").is_file():
                roots.add(child.name)
            elif child.suffix == ".py" and child.name != "__init__.py":
                roots.add(child.stem)
    tests = ctx.root / "tests"
    if tests.is_dir():
        roots.add("tests")
        for child in tests.iterdir():
            if child.suffix == ".py":
                roots.add(child.stem)
    return roots


def _load_pyproject(root: Path) -> dict[str, object] | None:
    path = root / "pyproject.toml"
    if not path.is_file():
        return None
    try:
        payload = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return None
    return payload if isinstance(payload, dict) else None


def _allowed_roots(ctx: ScanContext) -> set[str]:
    allowed = {_normalize(name) for name in sys.stdlib_module_names}
    allowed.update(_normalize(name) for name in _first_party_roots(ctx))
    allowed.update(_normalize(name) for name in ctx.config.allowed_import_roots)
    pyproject = _load_pyproject(ctx.root)
    if pyproject is not None:
        allowed.update(_declared_dependencies(pyproject))
        project = pyproject.get("project")
        if isinstance(project, dict) and isinstance(project.get("name"), str):
            allowed.add(_normalize(str(project["name"])))
    return allowed


def _scan_files(ctx: ScanContext) -> list[Path]:
    src = ctx.root / "src"
    if src.is_dir():
        selected = [path for path in ctx.py_files if src in path.parents or path.parent == src]
        tests = ctx.root / "tests"
        if tests.is_dir():
            selected.extend(
                path for path in ctx.py_files if tests in path.parents or path.parent == tests
            )
        return selected
    return list(ctx.py_files)


def _forbidden_hit(module: str, forbidden: tuple[str, ...]) -> str | None:
    for prefix in forbidden:
        if module == prefix or module.startswith(prefix + "."):
            return prefix
    return None


def _layer_findings(ctx: ScanContext, rel: str, modules: set[str]) -> list[Finding]:
    findings: list[Finding] = []
    for rule in ctx.config.layer_rules:
        prefix = rule.path.rstrip("/")
        if rel != prefix and not rel.startswith(prefix + "/"):
            continue
        for module in sorted(modules):
            hit = _forbidden_hit(module, rule.forbid)
            if hit is not None:
                findings.append(
                    error_finding(
                        GATE,
                        rel,
                        f"forbidden cross-layer import {module!r}",
                    )
                )
    return findings


def run(ctx: ScanContext) -> list[Finding]:
    """Verify import boundaries against stdlib, declared deps, and optional layer rules."""
    findings: list[Finding] = []
    pyproject_path = ctx.root / "pyproject.toml"
    if pyproject_path.is_file() and _load_pyproject(ctx.root) is None:
        findings.append(
            error_finding(GATE, "pyproject.toml", "invalid pyproject.toml")
        )
    allowed = _allowed_roots(ctx)
    forbidden = ctx.config.forbidden_imports
    for path in _scan_files(ctx):
        tree = ctx.parse_python(path)
        if tree is None:
            continue
        rel = ctx.rel(path)
        for root in sorted(_extract_import_roots(tree)):
            if _normalize(root) not in allowed:
                findings.append(
                    error_finding(
                        GATE,
                        rel,
                        f"undeclared third-party import {root!r}",
                    )
                )
        modules = _extract_full_imports(tree)
        for module in sorted(modules):
            hit = _forbidden_hit(module, forbidden)
            if hit is not None:
                findings.append(
                    error_finding(
                        GATE,
                        rel,
                        f"forbidden import {module!r}",
                    )
                )
        findings.extend(_layer_findings(ctx, rel, modules))
    return findings
