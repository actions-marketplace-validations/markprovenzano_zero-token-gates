"""Repository hygiene: UTF-8 decoding, Python parse validity, and merge markers."""

from __future__ import annotations

import ast

from zero_token_gates.context import ScanContext
from zero_token_gates.findings import Finding, error_finding

GATE_ID = "preflight"
CATEGORY = "hygiene"
GATE = (GATE_ID, CATEGORY)

CONFLICT_START = "<<<<<<<"
CONFLICT_END = ">>>>>>>"


def run(ctx: ScanContext) -> list[Finding]:
    """Check UTF-8 decoding, Python syntax, and merge conflict markers."""
    findings: list[Finding] = []
    for path in ctx.files:
        rel = ctx.rel(path)
        try:
            raw = path.read_bytes()
        except OSError as exc:
            findings.append(error_finding(GATE, rel, f"unable to read file ({exc})"))
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            findings.append(error_finding(GATE, rel, "file is not valid UTF-8"))
            continue
        ctx.texts[rel] = text
        lines = text.splitlines()
        has_start = any(line.startswith(CONFLICT_START) for line in lines)
        has_end = any(line.startswith(CONFLICT_END) for line in lines)
        if has_start or has_end:
            findings.append(
                error_finding(GATE, rel, "merge conflict markers present")
            )
        if path.suffix != ".py":
            continue
        try:
            tree = ast.parse(text)
        except SyntaxError as exc:
            findings.append(
                error_finding(
                    GATE,
                    rel,
                    f"Python syntax error: {exc.msg}",
                    line=exc.lineno,
                )
            )
            continue
        ctx.trees[rel] = tree
    return findings
