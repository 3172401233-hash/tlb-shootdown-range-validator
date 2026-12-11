from __future__ import annotations

import unittest

from tlb_shootdown_range_validator.bounded import BoundedMap, BoundedRing, MemoryAccountant
from tlb_shootdown_range_validator.errors import CapacityExceeded


class BoundedContainerTests(unittest.TestCase):
    def test_map_rejects_live_overflow(self) -> None:
        container = BoundedMap[str, int](2)
        container["a"] = 1
        container["b"] = 2
        with self.assertRaises(CapacityExceeded):
            container["c"] = 3
        self.assertEqual(set(container), {"a", "b"})

    def test_ring_is_fixed_size_and_counts_evictions(self) -> None:
        ring = BoundedRing[int](3, record_bytes=8)
        for value in range(10):
            ring.append(value)
        self.assertEqual(ring.snapshot(), [7, 8, 9])
        self.assertEqual(len(ring), 3)
        self.assertEqual(ring.evicted, 7)

    def test_memory_accountant_enforces_budget_and_refunds(self) -> None:
        accountant = MemoryAccountant(100)
        accountant.charge(60)
        accountant.refund(20)
        self.assertEqual(accountant.used_bytes, 40)
        accountant.charge(60)
        with self.assertRaises(CapacityExceeded):
            accountant.charge(1)

    def test_map_accounting_refunds_on_delete(self) -> None:
        accountant = MemoryAccountant(1_000)
        container = BoundedMap[str, int](4, accountant, record_bytes=100)
        container["a"] = 1
        container["b"] = 2
        self.assertEqual(accountant.used_bytes, 200)
        del container["a"]
        self.assertEqual(accountant.used_bytes, 100)


if __name__ == "__main__":
    unittest.main()
