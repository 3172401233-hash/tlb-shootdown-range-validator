from __future__ import annotations

import unittest

from tlb_shootdown_range_validator.coordinator import TlbRangeCoordinator
from tlb_shootdown_range_validator.errors import ProtocolViolation
from tlb_shootdown_range_validator.legacy import LegacyRangeShootdown
from tlb_shootdown_range_validator.models import (
    AccessKind,
    CpuAck,
    FaultKind,
    InvalidationState,
    MappingState,
    PAGE_2M,
    PAGE_4K,
    QuarantineReason,
    ResourceLimits,
)
from tlb_shootdown_range_validator.scenarios import make_ack


def small_limits(**overrides: object) -> ResourceLimits:
    values: dict[str, object] = dict(
        max_vms=4,
        max_range_records=16,
        max_cpus=4,
        max_cpu_states=8,
        max_pending_invalidations=8,
        max_ticket_ledger=64,
        max_ownership_records=1024,
        max_active_accesses=64,
        max_access_samples=256,
        max_completion_events=256,
        max_fault_samples=256,
        max_remap_journal=64,
        max_scheduled_events=64,
        max_accounted_bytes=8 * 1024 * 1024,
        ack_timeout_ms=250.0,
    )
    values.update(overrides)
    return ResourceLimits(**values)  # type: ignore[arg-type]


class GenerationFenceTests(unittest.TestCase):
    def test_stale_and_mismatched_completions_never_complete_ticket(self) -> None:
        manager = TlbRangeCoordinator(small_limits(), cpu_ids=(0, 1))
        manager.install_mapping(
            vm_id="vm", start=0x1000, end=0x2000, page_size=PAGE_4K,
            owner_tenant="old", frame_id="frame",
        )
        ticket = manager.start_remap("vm", 0x1000, 0x2000, PAGE_4K)
        stale = CpuAck(
            event_id="old-event", ticket_id="old-ticket",
            fingerprint="old-fingerprint", vm_id="vm", start=0x1000, end=0x2000,
            mapping_epoch=0, page_size=PAGE_4K, owner_epoch=0,
            cpu_id=0, cpu_generation=0, arrived_at_ms=1,
        )
        stale_outcome = manager.record_completion(stale)
        replayed = make_ack(
            ticket, (0, 1), "replayed", 2,
            fingerprint="wrong", mapping_epoch=ticket.mapping_epoch + 9,
        )
        replayed_outcome = manager.record_completion(replayed)
        self.assertFalse(stale_outcome.accepted)
        self.assertEqual(stale_outcome.reason, "unknown_ticket")
        self.assertFalse(replayed_outcome.accepted)
        self.assertEqual(replayed_outcome.reason, "generation_mismatch")
        self.assertEqual(ticket.state, InvalidationState.PENDING)
        self.assertEqual(len(ticket.acks), 0)

        manager.record_completion(make_ack(ticket, (0, 1), "cpu0", 3))
        self.assertEqual(ticket.state, InvalidationState.PENDING)
        outcome = manager.record_completion(make_ack(ticket, (1, 1), "cpu1", 4))
        self.assertTrue(outcome.completed)
        self.assertEqual(ticket.state, InvalidationState.COMPLETE)

        mapping, outcome_record = manager.publish_reuse(
            vm_id="vm", start=0x1000, end=0x2000, new_page_size=PAGE_4K,
            new_tenant="new", new_owner_epoch=4, new_mapping_epoch=3, at_ms=5,
        )
        self.assertEqual(mapping.owner_tenant, "new")
        self.assertEqual(mapping.owner_epoch, 4)
        self.assertEqual(mapping.mapping_epoch, 3)
        self.assertLessEqual(outcome_record.duration_ms, 1000)

    def test_late_write_holds_cpu_ack_until_drained(self) -> None:
        manager = TlbRangeCoordinator(small_limits(), cpu_ids=(0,))
        mapping = manager.install_mapping(
            vm_id="vm", start=0x1000, end=0x2000, page_size=PAGE_4K,
            owner_tenant="old", frame_id="frame",
        )
        access = manager.start_access(
            cpu_id=0, address=0x1000, kind=AccessKind.WRITE, mapping=mapping, at_ms=1,
        )
        ticket = manager.start_remap("vm", 0x1000, 0x2000, PAGE_4K, at_ms=2)
        early = manager.record_completion(make_ack(ticket, (0, 1), "early", 3))
        self.assertFalse(early.accepted)
        self.assertEqual(early.reason, "access_not_drained")
        self.assertNotIn((0, 1), ticket.acks)

        completed = manager.complete_access(access.access_id, at_ms=4)
        self.assertEqual(completed.faults, ())
        outcome = manager.record_completion(make_ack(ticket, (0, 1), "drained", 5))
        self.assertTrue(outcome.completed)
        manager.publish_reuse(
            vm_id="vm", start=0x1000, end=0x2000, new_page_size=PAGE_4K,
            new_tenant="new", at_ms=6,
        )
        self.assertEqual(manager.critical_oracle_violations, 0)

    def test_missing_cpu_ack_fails_closed_and_blocks_reuse(self) -> None:
        manager = TlbRangeCoordinator(
            small_limits(ack_timeout_ms=20.0), cpu_ids=(0, 1)
        )
        manager.install_mapping(
            vm_id="vm", start=0x1000, end=0x2000, page_size=PAGE_4K,
            owner_tenant="old", frame_id="frame",
        )
        ticket = manager.start_remap("vm", 0x1000, 0x2000, PAGE_4K)
        manager.record_completion(make_ack(ticket, (0, 1), "cpu0", 1))
        manager.advance(30.0)
        current = manager.find_ticket(ticket.ticket_id)
        self.assertIsNotNone(current)
        self.assertEqual(current.state, InvalidationState.FAILED_CLOSED)
        self.assertEqual(current.quarantine_reason, QuarantineReason.MISSING_CPU_ACK)
        self.assertEqual(manager.ranges[ticket.range_key].state, MappingState.QUARANTINED)

        with self.assertRaises(ProtocolViolation):
            manager.publish_reuse(
                vm_id="vm", start=0x1000, end=0x2000, new_page_size=PAGE_4K,
                new_tenant="new",
            )
        late = manager.record_completion(make_ack(ticket, (1, 1), "late", 40))
        self.assertFalse(late.accepted)
        self.assertEqual(late.reason, "ticket_failed_closed")
        self.assertTrue(any(f.kind == FaultKind.UNCONFIRMED_REMAP for f in manager.faults_snapshot()))

    def test_huge_split_reuses_new_geometry_and_owner_generation(self) -> None:
        manager = TlbRangeCoordinator(small_limits(), cpu_ids=(0, 1, 2, 3))
        start = 0x200000
        end = 0x400000
        old = manager.install_mapping(
            vm_id="vm", start=start, end=end, page_size=PAGE_2M,
            owner_tenant="source", owner_epoch=1, mapping_epoch=1,
            frame_id="huge",
        )
        ticket = manager.start_remap("vm", start, end, PAGE_4K)
        for key in sorted(ticket.required_cpu_keys):
            outcome = manager.record_completion(make_ack(ticket, key, f"ack-{key[0]}", 1))
            self.assertTrue(outcome.accepted)
        new, outcome_record = manager.publish_reuse(
            vm_id="vm", start=start, end=end, new_page_size=PAGE_4K,
            new_tenant="destination", new_owner_epoch=3, new_mapping_epoch=2, at_ms=2,
        )
        self.assertEqual(new.page_size, PAGE_4K)
        self.assertEqual(len(new.frame_ids), 512)
        self.assertEqual(manager.frames["huge"].state.value, "retired")
        for frame in manager.mapping_frames(new):
            self.assertEqual(frame.tenant_id, "destination")
            self.assertEqual(frame.owner_epoch, 3)
            self.assertTrue(frame.scrubbed)
        self.assertLess(outcome_record.duration_ms, 1000)
        self.assertEqual(manager.assert_invariants(), [])

    def test_legacy_range_only_control_produces_cross_tenant_write(self) -> None:
        result = LegacyRangeShootdown().run_primary_negative_control()
        self.assertTrue(any(f.kind == FaultKind.CROSS_TENANT_WRITE for f in result.violations))
        self.assertEqual(result.completion_accepted_by_range, 1)
        self.assertEqual(result.stale_ack.ticket_id, "legacy-shootdown-generation-0")

    def test_reuse_rejects_unchanged_owner_generation(self) -> None:
        manager = TlbRangeCoordinator(small_limits(), cpu_ids=(0,))
        manager.install_mapping(
            vm_id="vm", start=0x1000, end=0x2000, page_size=PAGE_4K,
            owner_tenant="old", owner_epoch=1, content_epoch=1, frame_id="frame",
        )
        ticket = manager.start_remap("vm", 0x1000, 0x2000, PAGE_4K)
        manager.record_completion(make_ack(ticket, (0, 1), "ack", 1))
        with self.assertRaises(ProtocolViolation):
            manager.publish_reuse(
                vm_id="vm", start=0x1000, end=0x2000, new_page_size=PAGE_4K,
                new_tenant="new", new_mapping_epoch=2, new_owner_epoch=1,
                new_content_epoch=2,
            )
        self.assertEqual(manager.ranges[ticket.range_key].state, MappingState.INVALIDATED)


if __name__ == "__main__":
    unittest.main()
