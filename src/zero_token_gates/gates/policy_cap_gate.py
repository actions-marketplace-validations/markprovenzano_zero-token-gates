"""Static-Knob Ratchet Gate for Python policy caps and JSON config knobs."""

from __future__ import annotations

import ast
import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from zero_token_gates.config import discover_ratchet_path, load_json_object
from zero_token_gates.context import ScanContext
from zero_token_gates.findings import Finding, error_finding
from zero_token_gates.redact import redact_snippet

GATE_ID = "policy_cap_gate"
CATEGORY = "policy"
GATE = (GATE_ID, CATEGORY)

POLICY_CAP_NAME_RE = re.compile(
    r"(?:_CAP|_CEILING|_CONCURRENCY|_COOLDOWN_SECONDS|_TIMEOUT_SECONDS|_RPM|_RPD"
    r"|_SPLIT|_RATIO|_SHARE|_THRESHOLD|_LIMIT|_BUDGET_SECONDS|_PRIORITY)$"
    r"|(?:_RPM_|_RPD_)"
)
STATIC_RATIO_SPLIT_RE = re.compile(r"^\d+/\d+(?:/\d+)*$")
STATIC_PREFERENCE_LITERALS: frozenset[str] = frozenset(
    {"cloud_first", "local_first", "prefer_cloud", "prefer_local"}
)
SAFETY_INVARIANT_MARKER = "safety-invariant:"


def _is_numeric_literal(node: ast.AST | None) -> bool:
    if isinstance(node, ast.Constant):
        return isinstance(node.value, int | float) and not isinstance(node.value, bool)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.UAdd | ast.USub):
        return _is_numeric_literal(node.operand)
    return False


def _is_static_policy_string(node: ast.AST | None) -> bool:
    if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
        return False
    text = node.value.strip().lower()
    return bool(STATIC_RATIO_SPLIT_RE.fullmatch(text) or text in STATIC_PREFERENCE_LITERALS)


def _assignment_names(stmt: ast.stmt) -> tuple[list[str], ast.AST | None]:
    if isinstance(stmt, ast.Assign):
        names = [tgt.id for tgt in stmt.targets if isinstance(tgt, ast.Name)]
        return names, stmt.value
    if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
        return [stmt.target.id], stmt.value
    return [], None


def _has_safety_marker(lines: list[str], lineno: int) -> bool:
    idx = lineno - 1
    if 0 <= idx < len(lines) and SAFETY_INVARIANT_MARKER in lines[idx].lower():
        return True
    return bool(0 <= idx - 1 < len(lines) and SAFETY_INVARIANT_MARKER in lines[idx - 1].lower())


def _snippet(ctx: ScanContext, rel: str, lineno: int) -> str:
    text = ctx.texts.get(rel, "")
    lines = text.splitlines()
    if 1 <= lineno <= len(lines):
        return redact_snippet(lines[lineno - 1])
    return ""


def _load_baseline(ctx: ScanContext) -> dict[str, Any]:
    path = discover_ratchet_path(ctx.root, ctx.config.ratchet_baseline)
    if path is None or not path.is_file():
        return {}
    try:
        return load_json_object(path)
    except ValueError:
        return {"_invalid": str(path)}


def _python_allowlist(baseline: Mapping[str, Any]) -> set[str]:
    raw = baseline.get("python_names", baseline.get("grandfathered_python", []))
    if not isinstance(raw, list):
        return set()
    return {str(item).strip() for item in raw if str(item).strip()}


def _json_allowlist(baseline: Mapping[str, Any], rel: str) -> set[str] | None:
    raw = baseline.get("json_keys", baseline.get("grandfathered_keys", {}))
    if not isinstance(raw, Mapping):
        return None
    if rel not in raw and "*" not in raw:
        return set() if raw else None
    keys = raw.get(rel, raw.get("*", []))
    if not isinstance(keys, list):
        return set()
    return {str(item).strip() for item in keys if str(item).strip()}


def _scan_python(ctx: ScanContext, allowed: set[str], ratchet_on: bool) -> list[Finding]:
    findings: list[Finding] = []
    for path in ctx.py_files:
        tree = ctx.parse_python(path)
        text = ctx.read_text(path)
        if tree is None or text is None or not isinstance(tree, ast.Module):
            continue
        rel = ctx.rel(path)
        lines = text.splitlines()
        for stmt in tree.body:
            names, value = _assignment_names(stmt)
            if not names or not (_is_numeric_literal(value) or _is_static_policy_string(value)):
                continue
            if _has_safety_marker(lines, stmt.lineno):
                continue
            for name in names:
                if not (name.isupper() and POLICY_CAP_NAME_RE.search(name)):
                    continue
                if ratchet_on and name in allowed:
                    continue
                findings.append(
                    error_finding(
                        GATE,
                        rel,
                        f"static policy literal {name!r} is not ratcheted",
                        line=stmt.lineno,
                        snippet=_snippet(ctx, rel, stmt.lineno),
                    )
                )
    return findings


def _is_numeric_json_value(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int | float):
        return True
    return bool(
        isinstance(value, list)
        and value
        and all(isinstance(item, int | float) and not isinstance(item, bool) for item in value)
    )


def _collect_json_knobs(payload: Any, suffixes: tuple[str, ...]) -> set[str]:
    found: set[str] = set()
    if isinstance(payload, Mapping):
        for key, value in payload.items():
            key_str = str(key)
            key_low = key_str.lower()
            if _is_numeric_json_value(value) and any(key_low.endswith(sfx) for sfx in suffixes):
                found.add(key_str)
            found.update(_collect_json_knobs(value, suffixes))
    elif isinstance(payload, list):
        for item in payload:
            found.update(_collect_json_knobs(item, suffixes))
    return found


def _scan_json(ctx: ScanContext, baseline: Mapping[str, Any], ratchet_on: bool) -> list[Finding]:
    findings: list[Finding] = []
    suffixes = ctx.config.knob_key_suffixes
    skip_names = {
        Path(name).name
        for name in (
            ctx.config.ratchet_baseline or "",
            "zero-token-gates.ratchet.json",
            ".zero-token-gates.ratchet.json",
        )
        if name
    }
    for path in ctx.json_files:
        if path.name in skip_names:
            continue
        rel = ctx.rel(path)
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            findings.append(
                error_finding(GATE, rel, f"unable to parse JSON ({exc})")
            )
            continue
        allowed = _json_allowlist(baseline, rel) if ratchet_on else None
        for key in sorted(_collect_json_knobs(payload, suffixes)):
            if allowed is not None and key in allowed:
                continue
            findings.append(
                error_finding(
                    GATE,
                    rel,
                    f"unapproved static catalog knob {key!r}",
                )
            )
    return findings


def run(ctx: ScanContext) -> list[Finding]:
    """Enforce the static-knob ratchet against Python caps and JSON config knobs."""
    baseline = _load_baseline(ctx)
    findings: list[Finding] = []
    if "_invalid" in baseline:
        findings.append(
            error_finding(
                GATE,
                str(baseline["_invalid"]),
                "ratchet baseline file is not valid JSON",
            )
        )
        baseline = {}
    ratchet_on = bool(baseline)
    allowed = _python_allowlist(baseline)
    findings.extend(_scan_python(ctx, allowed, ratchet_on))
    findings.extend(_scan_json(ctx, baseline, ratchet_on))
    return findings
