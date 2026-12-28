"""Redact secret-looking values from snippets and rendered reports."""

from __future__ import annotations

import re

_REDACT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
    re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\bsk-(?:proj|svcacct|admin|ant)-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9]{32,}\b"),
    re.compile(r"\bxai-[A-Za-z0-9_-]{24,}\b"),
    re.compile(r"\bgsk_[A-Za-z0-9]{24,}\b"),
    re.compile(r"\bnvapi-[A-Za-z0-9_-]{24,}\b"),
    re.compile(r"\bhf_[A-Za-z0-9]{24,}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._-]{20,}\b", re.IGNORECASE),
    re.compile(r"\borg_[A-Za-z0-9]{16,}\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    re.compile(
        r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|token)\s*=\s*['\"][^'\"]+['\"]"
    ),
)

_PLACEHOLDER = "[REDACTED]"


def redact_text(text: str) -> str:
    """Replace matched secret values with a stable placeholder."""
    redacted = text
    for pattern in _REDACT_PATTERNS:
        redacted = pattern.sub(_PLACEHOLDER, redacted)
    return redacted


def redact_snippet(line: str, *, limit: int = 160) -> str:
    """Return a trimmed, redacted source line suitable for reports."""
    cleaned = redact_text(line.strip())
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: limit - 3] + "..."
