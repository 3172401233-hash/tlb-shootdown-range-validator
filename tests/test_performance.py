from __future__ import annotations

import unittest

from tlb_shootdown_range_validator.performance import (
    LoadProfile,
    measure_wallclock_access_path,
    percentile,
    run_slo_benchmark,
)


class PerformanceGateTests(unittest.TestCase):
    def test_percentile_boundaries(self) -> None:
        self.assertEqual(percentile([1, 2, 3, 4], 0.99), 4)
        self.assertEqual(percentile([10], 0.99), 10)

    def test_default_slo_gates_have_margin(self) -> None:
        result = run_slo_benchmark(LoadProfile(operations=3_000, remap_interval=256))
        slo = result["slo"]
        self.assertTrue(slo["throughput_passed"], msg=slo)
        self.assertTrue(slo["p99_passed"], msg=slo)
        self.assertTrue(slo["remap_passed"], msg=slo)
        self.assertGreaterEqual(slo["throughput_ratio"], 0.84)
        self.assertLessEqual(slo["p99_ratio"], 1.08)
        self.assertEqual(result["safe"]["usage"]["active_accesses"], 0)

    def test_wallclock_probe_is_clean(self) -> None:
        result = measure_wallclock_access_path(operations=1_000, cpu_count=4)
        self.assertEqual(result["active_accesses_after"], 0)
        self.assertEqual(result["critical_violations"], 0)
        self.assertGreater(result["accesses_per_second"], 1_000)


if __name__ == "__main__":
    unittest.main()
