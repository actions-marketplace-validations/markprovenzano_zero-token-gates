"""``python -m zero_token_gates`` entrypoint coverage."""

from __future__ import annotations

import runpy
import unittest
from unittest.mock import patch


class MainModuleTests(unittest.TestCase):
    """Execute the package module entrypoint."""

    def test_module_main_list_gates(self) -> None:
        with (
            patch("sys.argv", ["zero_token_gates", "--list-gates"]),
            self.assertRaises(SystemExit) as raised,
        ):
            runpy.run_module("zero_token_gates", run_name="__main__")
        self.assertEqual(raised.exception.code, 0)
