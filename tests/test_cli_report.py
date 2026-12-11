from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from tlb_shootdown_range_validator.acceptance import main, run_acceptance


class CliReportTests(unittest.TestCase):
    def test_quick_acceptance_writes_valid_report(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "report.json"
            report = run_acceptance(output, quick=True)
            self.assertTrue(report["ok"])
            self.assertTrue(output.exists())
            loaded = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(loaded["total_checks"], report["total_checks"])
            self.assertTrue(all(check["passed"] for check in loaded["checks"]))

    def test_cli_acceptance_strict_returns_zero(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = str(Path(directory) / "cli-report.json")
            exit_code = main(["acceptance", "--quick", "--strict", "--output", output])
            self.assertEqual(exit_code, 0)
            self.assertTrue(Path(output).exists())


if __name__ == "__main__":
    unittest.main()
