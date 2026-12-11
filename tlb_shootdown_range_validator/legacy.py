from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .models import (
    AccessKind,
    CpuAck,
    FaultSample,
    FrameOwnership,
    FrameState,
    MappingDescriptor,
    MappingState,
    MemoryAccess,
    AccessState,
    RangeKey,
    PAGE_2M,
)
from .oracle import inspect_completed_access


@dataclass(slots=True)
class LegacyRunResult:
    violations: list[FaultSample]
    completion_accepted_by_range: int
    new_mapping: MappingDescriptor
    late_access: MemoryAccess
    stale_ack: CpuAck


class LegacyRangeShootdown:
    """Deliberately unsafe range-only shootdown model used as a negative control.

    This class reproduces the reported bug: completion events are correlated by
    address range only, an event from an older request generation can satisfy
    the current wait, and the new mapping is allowed to run before every CPU
    generation has drained.  It is intentionally not used by the safe
    coordinator or acceptance protocol.
    """

    def __init__(self, cpu_ids: tuple[int, ...] = (0, 1, 2, 3)) -> None:
        self.clock_ms = 0.0
        self.cpu_generations = {cpu_id: 1 for cpu_id in cpu_ids}
        self.mappings: dict[RangeKey, MappingDescriptor] = {}
        self.frames: dict[str, FrameOwnership] = {}
        self.completions: list[CpuAck] = []
        self.range_completed: set[RangeKey] = set()
        self.faults: list[FaultSample] = []
        self._access_seq = 0
        self._fault_seq = 0

    def _fault_id(self) -> str:
        self._fault_seq += 1
        return f"legacy-oracle-{self._fault_seq:03d}"

    def install_old_mapping(
        self,
        *,
        vm_id: str = "vm-migration",
        start: int = 0x200000,
        end: int = 0x400000,
        tenant: str = "tenant-source",
    ) -> tuple[RangeKey, MappingDescriptor, FrameOwnership]:
        key = RangeKey(vm_id, start, end)
        frame_id = "legacy-huge-region"
        frame = FrameOwnership(
            frame_id=frame_id,
            tenant_id=tenant,
            owner_epoch=1,
            page_size=PAGE_2M,
            content_epoch=1,
            state=FrameState.OWNED,
            allocated_at_ms=0.0,
            scrubbed=True,
        )
        mapping = MappingDescriptor(
            range_key=key,
            mapping_epoch=1,
            page_size=PAGE_2M,
            owner_tenant=tenant,
            owner_epoch=1,
            content_epoch=1,
            created_at_ms=0.0,
            state=MappingState.ACTIVE,
            published_at_ms=0.0,
            frame_id=frame_id,
            content_ready=True,
        )
        self.frames[frame_id] = frame
        self.mappings[key] = mapping
        return key, mapping, frame

    def start_late_write(self, old_mapping: MappingDescriptor, *, cpu_id: int = 1,
                         address: int = 0x201000, at_ms: float = 1.0) -> MemoryAccess:
        self._access_seq += 1
        frame = self.frames[old_mapping.frame_id]
        access = MemoryAccess(
            access_id=f"legacy-late-write-{self._access_seq}",
            sequence=self._access_seq,
            at_ms=at_ms,
            cpu_id=cpu_id,
            cpu_generation=self.cpu_generations[cpu_id],
            range_key=old_mapping.range_key,
            address=address,
            kind=AccessKind.WRITE,
            mapping_epoch=old_mapping.mapping_epoch,
            page_size=old_mapping.page_size,
            owner_epoch=old_mapping.owner_epoch,
            used_fingerprint=old_mapping.fingerprint,
            frame_id=old_mapping.frame_id,
            effective_tenant=frame.tenant_id,
            effective_owner_epoch=frame.owner_epoch,
            effective_content_epoch=frame.content_epoch,
            tlb_cached=True,
        )
        return access

    def naive_reuse_and_publish(
        self,
        key: RangeKey,
        *,
        new_tenant: str = "tenant-destination",
        new_page_size: int = 4096,
        new_mapping_epoch: int = 3,
        new_owner_epoch: int = 4,
        at_ms: float = 2.0,
    ) -> MappingDescriptor:
        old = self.mappings[key]
        old.state = MappingState.REVOKING
        old.revoked_at_ms = at_ms

        base_frame = self.frames[old.frame_id]
        base_frame.tenant_id = new_tenant
        base_frame.owner_epoch = new_owner_epoch
        base_frame.page_size = new_page_size
        base_frame.content_epoch = 2
        base_frame.scrubbed = False

        page_count = key.length // new_page_size
        child_ids = tuple(f"{old.frame_id}-4K-{index:04d}" for index in range(page_count))
        for child_id in child_ids:
            self.frames[child_id] = FrameOwnership(
                frame_id=child_id,
                tenant_id=new_tenant,
                owner_epoch=new_owner_epoch,
                page_size=new_page_size,
                content_epoch=2,
                state=FrameState.OWNED,
                allocated_at_ms=at_ms,
                scrubbed=True,
            )

        new_mapping = MappingDescriptor(
            range_key=key,
            mapping_epoch=new_mapping_epoch,
            page_size=new_page_size,
            owner_tenant=new_tenant,
            owner_epoch=new_owner_epoch,
            content_epoch=2,
            created_at_ms=at_ms,
            state=MappingState.PUBLISHED,
            published_at_ms=at_ms,
            frame_ids=child_ids,
            content_ready=True,
        )
        self.mappings[key] = new_mapping
        return new_mapping

    def report_old_generation_completion(self, key: RangeKey, *, at_ms: float = 3.0) -> CpuAck:
        stale = CpuAck(
            event_id="legacy-stale-event-old-request",
            ticket_id="legacy-shootdown-generation-0",
            fingerprint="vm-migration:[0x200000,0x400000):map=0:ps=2M:owner=0",
            vm_id=key.vm_id,
            start=key.start,
            end=key.end,
            mapping_epoch=0,
            page_size=PAGE_2M,
            owner_epoch=0,
            cpu_id=0,
            cpu_generation=0,
            arrived_at_ms=at_ms,
            flush_completed=True,
            access_drained=True,
        )
        self.completions.append(stale)
        # The bug: range-only matching treats this unrelated old-generation
        # event as completion of the current range invalidation.
        self.range_completed.add(key)
        return stale

    def complete_late_write(self, access: MemoryAccess, *, at_ms: float = 8.0) -> list[FaultSample]:
        access.state = AccessState.COMPLETED
        access.completed_at_ms = at_ms
        frame = self.frames.get(access.frame_id)
        current_mapping = self.mappings.get(access.range_key)
        faults = inspect_completed_access(
            access,
            frame,
            current_mapping,
            sample_id=self._fault_id(),
        )
        self.faults.extend(faults)
        return faults

    def run_primary_negative_control(self) -> LegacyRunResult:
        key, old_mapping, _frame = self.install_old_mapping()
        late_write = self.start_late_write(old_mapping)
        new_mapping = self.naive_reuse_and_publish(key)
        stale_ack = self.report_old_generation_completion(key)
        faults = self.complete_late_write(late_write)
        return LegacyRunResult(
            violations=faults,
            completion_accepted_by_range=len(self.range_completed),
            new_mapping=new_mapping,
            late_access=late_write,
            stale_ack=stale_ack,
        )
