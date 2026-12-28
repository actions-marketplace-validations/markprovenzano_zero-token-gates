"""Detect hardcoded model-name lists, magic runtime constants, and machine paths."""

from __future__ import annotations

import ast
import re

from zero_token_gates.context import ScanContext
from zero_token_gates.findings import Finding, error_finding
from zero_token_gates.redact import redact_snippet

GATE_ID = "anti_hardcoding"
CATEGORY = "hygiene"
GATE = (GATE_ID, CATEGORY)

MAGIC_NAME_RE = re.compile(r"(timeout|retry|retries|budget)", re.IGNORECASE)
MODEL_NAME_RE = re.compile(r"model", re.IGNORECASE)
PERSONAL_PATH_RE = re.compile(
    r"(?:[A-Za-z]:[\\/]+Users[\\/]+[^\\/\s\"']+)|(?:/(?:home|Users)/[A-Za-z0-9._-]+/)"
)
MIN_MODEL_LIST = 2


def _target_names(target: ast.AST) -> list[str]:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, ast.Tuple | ast.List):
        names: list[str] = []
        for elt in target.elts:
            names.extend(_target_names(elt))
        return names
    return []


def _assignment_names(stmt: ast.stmt) -> tuple[list[str], ast.AST | None]:
    if isinstance(stmt, ast.Assign):
        names = [name for tgt in stmt.targets for name in _target_names(tgt)]
        return names, stmt.value
    if isinstance(stmt, ast.AnnAssign):
        return _target_names(stmt.target), stmt.value
    return [], None


def _string_list_size(node: ast.AST | None) -> int:
    if not isinstance(node, ast.List | ast.Tuple | ast.Set):
        return 0
    values = [
        elt
        for elt in node.elts
        if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
    ]
    if len(values) != len(node.elts):
        return 0
    return len(values)


def _is_numeric_literal(node: ast.AST | None) -> bool:
    if isinstance(node, ast.Constant):
        return isinstance(node.value, int | float) and not isinstance(node.value, bool)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.UAdd | ast.USub):
        return _is_numeric_literal(node.operand)
    return False


def _docstring_ids(tree: ast.AST) -> set[int]:
    ids: set[int] = set()
    scoped = (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
    for node in ast.walk(tree):
        if isinstance(node, scoped) and node.body and isinstance(node.body[0], ast.Expr):
            val = node.body[0].value
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                ids.add(id(val))
    return ids


def _snippet(ctx: ScanContext, rel: str, lineno: int) -> str:
    text = ctx.texts.get(rel, "")
    lines = text.splitlines()
    if 1 <= lineno <= len(lines):
        return redact_snippet(lines[lineno - 1])
    return ""


def _scan_assignments(ctx: ScanContext, rel: str, tree: ast.AST) -> list[Finding]:
    findings: list[Finding] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign | ast.AnnAssign):
            continue
        names, value = _assignment_names(node)
        for name in names:
            if MODEL_NAME_RE.search(name) and _string_list_size(value) >= MIN_MODEL_LIST:
                findings.append(
                    error_finding(
                        GATE,
                        rel,
                        f"hardcoded model-name list assigned to {name!r}",
                        line=node.lineno,
                        snippet=_snippet(ctx, rel, node.lineno),
                    )
                )
            if MAGIC_NAME_RE.search(name) and _is_numeric_literal(value):
                findings.append(
                    error_finding(
                        GATE,
                        rel,
                        f"magic timeout/retry/budget constant assigned to {name!r}",
                        line=node.lineno,
                        snippet=_snippet(ctx, rel, node.lineno),
                    )
                )
    return findings


def _scan_paths(ctx: ScanContext, rel: str, tree: ast.AST) -> list[Finding]:
    findings: list[Finding] = []
    skip = _docstring_ids(tree)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
            continue
        if id(node) in skip:
            continue
        if PERSONAL_PATH_RE.search(node.value):
            findings.append(
                error_finding(
                    GATE,
                    rel,
                    "hardcoded personal or machine path",
                    line=node.lineno,
                    snippet=_snippet(ctx, rel, node.lineno),
                )
            )
    return findings


def run(ctx: ScanContext) -> list[Finding]:
    """Scan Python source for hardcoded models, magic constants, and machine paths."""
    findings: list[Finding] = []
    for path in ctx.py_files:
        tree = ctx.parse_python(path)
        if tree is None:
            continue
        rel = ctx.rel(path)
        findings.extend(_scan_assignments(ctx, rel, tree))
        findings.extend(_scan_paths(ctx, rel, tree))
    return findings
