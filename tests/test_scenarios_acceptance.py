from __future__ import annotations

import unittest

from tlb_shootdown_range_validator.scenarios import (
    run_boundary_checks,
    run_chaos_suite,
    run_primary_scenario,
)


class ScenarioAcceptanceTests(unittest.TestCase):
    def test_primary_interleaving_scenario_passes(self) -> None:
        result = run_primary_scenario()
        failed = [item for item in result["checks"] if not item["passed"]]
        self.assertTrue(result["ok"], msg=f"failed checks: {[item['id'] for item in failed]}")
        self.assertEqual(result["summary"]["critical_oracle_violations"], 0)
        self.assertLessEqual(result["summary"]["remap_duration_ms"], 1000.0)

    def test_boundary_checks_pass(self) -> None:
        result = run_boundary_checks()
        failed = [item["id"] for item in result["checks"] if not item["passed"]]
        self.assertTrue(result["passed"], msg=f"failed boundary checks: {failed}")

    def test_deterministic_chaos_seeds_pass(self) -> None:
        result = run_chaos_suite(case_count=8)
        failed = [item["seed"] for item in result["results"] if not item["ok"]]
        self.assertTrue(result["ok"], msg=f"failed seeds: {failed}")
        self.assertGreaterEqual(sum(item["branch"] == "quarantined" for item in result["results"]), 1)


if __name__ == "__main__":
    unittest.main()
