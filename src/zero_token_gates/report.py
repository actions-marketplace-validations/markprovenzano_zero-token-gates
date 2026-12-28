"""Text, JSON, and Markdown renderers for gate reports."""

from __future__ import annotations

import json
from typing import Any

from zero_token_gates.findings import Finding
from zero_token_gates.redact import redact_text


def finding_dicts(findings: list[Finding]) -> list[dict[str, object]]:
    """Return redacted finding dictionaries."""
    rows: list[dict[str, object]] = []
    for finding in findings:
        row = finding.to_dict()
        row["message"] = redact_text(str(row["message"]))
        row["snippet"] = redact_text(str(row["snippet"]))
        rows.append(row)
    return rows


def build_report(
    *,
    path: str,
    gates: list[str],
    findings: list[Finding],
    mode: str = "scan",
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Assemble a redacted report payload."""
    errors = [item for item in findings if item.severity == "error"]
    payload: dict[str, Any] = {
        "mode": mode,
        "path": path,
        "gates": gates,
        "finding_count": len(findings),
        "error_count": len(errors),
        "ok": not errors,
        "findings": finding_dicts(findings),
    }
    if extra:
        payload.update(extra)
    return payload


def render_text(report: dict[str, Any]) -> str:
    """Render a compact terminal report."""
    lines = [
        f"zero-token-gates {report.get('mode', 'scan')}",
        f"path: {report.get('path')}",
        f"gates: {', '.join(report.get('gates', []))}",
        f"findings: {report.get('finding_count', 0)}",
        f"status: {'clean' if report.get('ok') else 'blocked'}",
    ]
    for item in report.get("findings", []):
        loc = item.get("path", "")
        if item.get("line"):
            loc = f"{loc}:{item['line']}"
        lines.append(f"- [{item.get('gate_id')}] {loc} {item.get('message')}")
        snippet = item.get("snippet")
        if snippet:
            lines.append(f"  {snippet}")
    extra_lines = report.get("text_extra")
    if isinstance(extra_lines, list):
        lines.extend(str(line) for line in extra_lines)
    return redact_text("\n".join(lines) + "\n")


def render_json(report: dict[str, Any]) -> str:
    """Render a machine-readable JSON report."""
    public = {key: value for key, value in report.items() if key != "text_extra"}
    return redact_text(json.dumps(public, indent=2, sort_keys=True) + "\n")


def render_markdown(report: dict[str, Any]) -> str:
    """Render a GitHub-flavored Markdown report."""
    status = "clean" if report.get("ok") else "blocked"
    lines = [
        "# zero-token-gates report",
        "",
        f"- Mode: `{report.get('mode', 'scan')}`",
        f"- Path: `{report.get('path')}`",
        f"- Gates: `{', '.join(report.get('gates', []))}`",
        f"- Findings: `{report.get('finding_count', 0)}`",
        f"- Status: **{status}**",
        "",
    ]
    findings = report.get("findings", [])
    if not findings:
        lines.append("No findings.")
        lines.append("")
        return redact_text("\n".join(lines))
    lines.extend(
        [
            "| Gate | Path | Line | Message |",
            "| --- | --- | --- | --- |",
        ]
    )
    for item in findings:
        line = "" if item.get("line") is None else str(item.get("line"))
        message = str(item.get("message", "")).replace("|", "\\|")
        lines.append(f"| {item.get('gate_id')} | `{item.get('path')}` | {line} | {message} |")
    lines.append("")
    return redact_text("\n".join(lines))


def render_list_gates(rows: list[tuple[str, str, str]]) -> str:
    """Render gate IDs, categories, and descriptions."""
    lines = ["gate_id  category  description"]
    for gate_id, category, description in rows:
        lines.append(f"{gate_id}  {category}  {description}")
    return "\n".join(lines) + "\n"
