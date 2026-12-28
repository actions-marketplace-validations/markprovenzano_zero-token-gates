"""Finding records shared by every gate and renderer."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Finding:
    """One deterministic gate finding with a redacted snippet."""

    gate_id: str
    category: str
    severity: str
    path: str
    line: int | None
    message: str
    snippet: str = ""

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable mapping for this finding."""
        return {
            "gate_id": self.gate_id,
            "category": self.category,
            "severity": self.severity,
            "path": self.path,
            "line": self.line,
            "message": self.message,
            "snippet": self.snippet,
        }


def error_finding(
    gate: tuple[str, str],
    path: str,
    message: str,
    line: int | None = None,
    snippet: str = "",
) -> Finding:
    """Build an error-severity finding from a ``(gate_id, category)`` pair."""
    gate_id, category = gate
    return Finding(
        gate_id=gate_id,
        category=category,
        severity="error",
        path=path,
        line=line,
        message=message,
        snippet=snippet,
    )
