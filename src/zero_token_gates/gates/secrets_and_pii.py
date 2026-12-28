"""High-signal secret, password, personal-path, and PII leak checks."""

from __future__ import annotations

import re

from zero_token_gates.context import ScanContext
from zero_token_gates.findings import Finding, error_finding
from zero_token_gates.redact import redact_snippet

GATE_ID = "secrets_and_pii"
CATEGORY = "security"
GATE = (GATE_ID, CATEGORY)

SECRET_PATTERNS: tuple[tuple[str, str], ...] = (
    ("aws_access_key", r"\bAKIA[0-9A-Z]{16}\b"),
    ("github_pat", r"\bgh[pousr]_[A-Za-z0-9]{36}\b"),
    ("github_fine_grained_pat", r"\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
    ("slack_token", r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    ("google_api_key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("openai_api_key", r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}\b"),
    ("openai_legacy_api_key", r"\bsk-[A-Za-z0-9]{32,}\b"),
    ("anthropic_api_key", r"\bsk-ant-(?:api\d{2}|admin\d{2})-[A-Za-z0-9_-]{20,}\b"),
    ("xai_api_key", r"\bxai-[A-Za-z0-9_-]{24,}\b"),
    ("groq_api_key", r"\bgsk_[A-Za-z0-9]{24,}\b"),
    ("nvidia_nim_api_key", r"\bnvapi-[A-Za-z0-9_-]{24,}\b"),
    ("huggingface_token", r"\bhf_[A-Za-z0-9]{24,}\b"),
    ("bearer_token", r"\bBearer\s+[A-Za-z0-9._-]{20,}\b"),
    ("provider_org_id", r"\borg_[A-Za-z0-9]{16,}\b"),
    ("private_key_block", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
)

PASSWORD_ASSIGN_RE = re.compile(
    r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|token)\s*=\s*['\"]([^'\"]+)['\"]"
)
_MIN_PASSWORD_LEN = 4
PLACEHOLDER_VALUES: frozenset[str] = frozenset(
    {
        "",
        "changeme",
        "placeholder",
        "redacted",
        "example",
        "your-api-key",
        "your_api_key",
        "<your-api-key>",
        "none",
        "null",
        "todo",
    }
)

PII_PATTERNS: tuple[tuple[str, str], ...] = (
    ("email_address", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ("us_ssn", r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
    (
        "us_phone_number",
        r"(?<!\d)(?:\+1[-.\s])?(?:\(\d{3}\)[-.\s]?|\d{3}[-.])\d{3}[-.]\d{4}(?!\d)",
    ),
)

PERSONAL_PATH_PATTERNS: tuple[tuple[str, str], ...] = (
    ("windows_user_path", r"[A-Za-z]:[\\/]+Users[\\/]+[^\\/\s\"']+"),
    ("unix_home_path", r"(?<![A-Za-z0-9_])/(?:home|Users)/[A-Za-z0-9._-]+/"),
)

_COMPILED_SECRETS = tuple((label, re.compile(pattern)) for label, pattern in SECRET_PATTERNS)
_COMPILED_PII = tuple((label, re.compile(pattern)) for label, pattern in PII_PATTERNS)
_COMPILED_PATHS = tuple((label, re.compile(pattern)) for label, pattern in PERSONAL_PATH_PATTERNS)

# Example addresses in licenses and docs stay allowed.
_ALLOWED_EMAIL_SUFFIXES: tuple[str, ...] = (
    "@example.com",
    "@example.org",
    "@users.noreply.github.com",
)


def _password_hit(line: str) -> bool:
    match = PASSWORD_ASSIGN_RE.search(line)
    if match is None:
        return False
    value = match.group(1).strip()
    if value.lower() in PLACEHOLDER_VALUES:
        return False
    if value.startswith(("$", "{", "<")):
        return False
    return len(value) >= _MIN_PASSWORD_LEN


def _email_allowed(match: str) -> bool:
    lowered = match.lower()
    return any(lowered.endswith(suffix) for suffix in _ALLOWED_EMAIL_SUFFIXES)


def scan_line(line: str) -> list[str]:
    """Return labels for secret, password, PII, or personal-path hits on one line."""
    hits: list[str] = []
    for label, pattern in _COMPILED_SECRETS:
        if pattern.search(line):
            hits.append(label)
    if _password_hit(line):
        hits.append("hardcoded_password")
    for label, pattern in _COMPILED_PII:
        found = pattern.search(line)
        if found is None:
            continue
        if label == "email_address" and _email_allowed(found.group(0)):
            continue
        hits.append(label)
    for label, pattern in _COMPILED_PATHS:
        if pattern.search(line):
            hits.append(label)
    return hits


def run(ctx: ScanContext) -> list[Finding]:
    """Scan repository text files for secrets, PII, and personal local paths."""
    findings: list[Finding] = []
    for path in ctx.files:
        text = ctx.read_text(path)
        if text is None:
            continue
        rel = ctx.rel(path)
        for lineno, line in enumerate(text.splitlines(), start=1):
            labels = scan_line(line)
            if not labels:
                continue
            findings.append(
                error_finding(
                    GATE,
                    rel,
                    "matched " + ", ".join(labels),
                    line=lineno,
                    snippet=redact_snippet(line),
                )
            )
    return findings
