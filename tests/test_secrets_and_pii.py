"""Secret, password, path, and PII gate tests."""

from __future__ import annotations

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from helpers import (
    scan_repo,
    synth_api_key,
    synth_bearer,
    synth_org_id,
    synth_windows_path,
    write_file,
)
from zero_token_gates.gates.secrets_and_pii import scan_line
from zero_token_gates.redact import redact_text


class SecretsAndPiiTests(unittest.TestCase):
    """Verify high-signal leak detection and redaction."""

    def test_scan_line_detects_runtime_secrets(self) -> None:
        self.assertIn("openai_legacy_api_key", scan_line(synth_api_key()))
        self.assertIn("provider_org_id", scan_line(synth_org_id()))
        self.assertIn("bearer_token", scan_line(synth_bearer()))

    def test_password_assignment_and_placeholder(self) -> None:
        assigned = "password = " + '"synth-pass"'
        self.assertIn("hardcoded_password", scan_line(assigned))
        self.assertEqual(scan_line('password = "changeme"'), [])

    def test_personal_path_and_email(self) -> None:
        self.assertIn("windows_user_path", scan_line(synth_windows_path()))
        leaked = "".join(["owner", "@", "mailhost.test"])
        allowed = "".join(["dev", "@", "example.com"])
        self.assertIn("email_address", scan_line(leaked))
        self.assertEqual(scan_line(allowed), [])

    def test_findings_redact_secret_values(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = synth_api_key()
            write_file(root / "leak.py", f'TOKEN = "{secret}"\n')
            report = scan_repo(root, "secrets_and_pii")
            blob = str(report)
            self.assertFalse(report["ok"])
            self.assertNotIn(secret, blob)
            self.assertIn("[REDACTED]", blob)

    def test_redact_text_masks_bearer(self) -> None:
        token = synth_bearer()
        self.assertNotIn(token.split()[1], redact_text(token))

    def test_clean_file_passes(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(root / "ok.py", "VALUE = 1\n")
            report = scan_repo(root, "secrets_and_pii")
            self.assertTrue(report["ok"])
