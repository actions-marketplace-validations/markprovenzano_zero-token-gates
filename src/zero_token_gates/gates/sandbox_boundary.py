"""Flag path traversal, unguarded subprocess commands, and writes outside allowed roots."""

from __future__ import annotations

import ast
from pathlib import Path

from zero_token_gates.context import ScanContext
from zero_token_gates.findings import Finding, error_finding
from zero_token_gates.redact import redact_snippet

GATE_ID = "sandbox_boundary"
CATEGORY = "sandbox"
GATE = (GATE_ID, CATEGORY)
_OPEN_MODE_ARG_COUNT = 2

WRITE_MODES = frozenset({"w", "a", "x", "w+", "a+", "x+", "wb", "ab", "xb", "r+", "rb+"})
WRITE_ATTRS = frozenset({"write_text", "write_bytes", "unlink", "mkdir", "rmdir", "touch"})
TRAVERSAL_MARKERS = ("." + "./", "." + ".\\")


def _snippet(ctx: ScanContext, rel: str, lineno: int) -> str:
    text = ctx.texts.get(rel, "")
    lines = text.splitlines()
    if 1 <= lineno <= len(lines):
        return redact_snippet(lines[lineno - 1])
    return ""


def _literal_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _allowed_roots(ctx: ScanContext) -> list[Path]:
    roots: list[Path] = []
    for item in ctx.config.allowed_write_roots:
        candidate = Path(item)
        if not candidate.is_absolute():
            candidate = ctx.root / candidate
        roots.append(candidate.resolve())
    return roots or [ctx.root]


def _is_within_allowed(path_text: str, ctx: ScanContext) -> bool:
    candidate = Path(path_text)
    if not candidate.is_absolute():
        return True
    resolved = candidate.resolve()
    for root in _allowed_roots(ctx):
        try:
            resolved.relative_to(root)
            return True
        except ValueError:
            continue
    return False


def _open_mode(node: ast.Call) -> str | None:
    if len(node.args) >= _OPEN_MODE_ARG_COUNT:
        mode = _literal_str(node.args[1])
        if mode is not None:
            return mode
    for kw in node.keywords:
        if kw.arg == "mode":
            return _literal_str(kw.value)
    return "r"


def _is_open_call(node: ast.Call) -> bool:
    if isinstance(node.func, ast.Name) and node.func.id == "open":
        return True
    return isinstance(node.func, ast.Attribute) and node.func.attr == "open"


def _subprocess_string_command(node: ast.Call) -> bool:
    if not isinstance(node.func, ast.Attribute):
        return False
    if not isinstance(node.func.value, ast.Name) or node.func.value.id != "subprocess":
        return False
    if not node.args:
        return False
    return _literal_str(node.args[0]) is not None


def _scan_call(ctx: ScanContext, rel: str, node: ast.Call) -> list[Finding]:
    findings: list[Finding] = []
    if _subprocess_string_command(node):
        findings.append(
            error_finding(
                GATE,
                rel,
                "unguarded subprocess call with a string command",
                line=node.lineno,
                snippet=_snippet(ctx, rel, node.lineno),
            )
        )
    path_text: str | None = None
    if _is_open_call(node) and node.args:
        mode = _open_mode(node) or "r"
        if any(token in mode for token in ("w", "a", "x", "+")):
            path_text = _literal_str(node.args[0])
    elif isinstance(node.func, ast.Attribute) and node.func.attr in WRITE_ATTRS:
        path_text = _literal_str(node.func.value)
        if path_text is None and isinstance(node.func.value, ast.Call) and node.func.value.args:
            path_text = _literal_str(node.func.value.args[0])
    if path_text and Path(path_text).is_absolute() and not _is_within_allowed(path_text, ctx):
        findings.append(
            error_finding(
                GATE,
                rel,
                "filesystem write outside allowed roots",
                line=node.lineno,
                snippet=_snippet(ctx, rel, node.lineno),
            )
        )
    return findings


def _scan_traversal(ctx: ScanContext, rel: str, tree: ast.AST) -> list[Finding]:
    findings: list[Finding] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
            continue
        if any(marker in node.value for marker in TRAVERSAL_MARKERS):
            findings.append(
                error_finding(
                    GATE,
                    rel,
                    "path traversal marker in string literal",
                    line=node.lineno,
                    snippet=_snippet(ctx, rel, node.lineno),
                )
            )
    return findings


def run(ctx: ScanContext) -> list[Finding]:
    """Scan Python modules for traversal, unguarded subprocess, and escaped writes."""
    findings: list[Finding] = []
    for path in ctx.py_files:
        tree = ctx.parse_python(path)
        if tree is None:
            continue
        rel = ctx.rel(path)
        findings.extend(_scan_traversal(ctx, rel, tree))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                findings.extend(_scan_call(ctx, rel, node))
    return findings
