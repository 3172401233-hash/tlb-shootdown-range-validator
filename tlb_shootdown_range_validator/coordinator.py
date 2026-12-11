from __future__ import annotations

import heapq
from collections import Counter
from dataclasses import dataclass
from typing import Any, Iterable

from .bounded import BoundedMap, BoundedRing, MemoryAccountant
from .errors import CapacityExceeded, ProtocolViolation
from .models import (
    CpuAck,
    CpuStatus,
    FaultKind,
    FaultSample,
    FrameOwnership,
    FrameState,
    InvalidationState,
    InvalidationTicket,
    MappingDescriptor,
    MappingState,
    MemoryAccess,
    MemoryUsage,
    QuarantineReason,
    RangeKey,
    ResourceLimits,
    ScheduledEvent,
    AccessKind,
    AccessState,
    PAGE_4K,
    PAGE_2M,
    PAGE_SIZES,
    is_aligned,
)
from .oracle import inspect_completed_access


RUNNABLE_MAPPING_STATES = {MappingState.ACTIVE, MappingState.PUBLISHED}
DRAINING_CPU_STATUSES = {
    CpuStatus.ONLINE,
    CpuStatus.OFFLINE_DRAINING,
    CpuStatus.ONLINE_DRAINING,
}


@dataclass(frozen=True, slots=True)
class CompletionOutcome:
    accepted: bool
    completed: bool
    reason: str
    ticket_id: str | None = None
    cpu_key: tuple[int, int] | None = None
    fault_id: str | None = None


@dataclass(frozen=True, slots=True)
class AccessCompletionOutcome:
    access: MemoryAccess
    faults: tuple[FaultSample, ...]


@dataclass(frozen=True, slots=True)
class RemapOutcome:
    remap_id: str
    vm_id: str
    range_label: str
    old_mapping_epoch: int
    new_mapping_epoch: int
    old_page_size: int
    new_page_size: int
    old_tenant: str
    new_tenant: str
    ticket_id: str
    required_cpu_count: int
    ack_count: int
    started_at_ms: float
    completed_at_ms: float
    duration_ms: float
    status: str


@dataclass(slots=True)
class VmRuntime:
    vm_id: str
    registered_at_ms: float
    active: bool = True
    normal_accesses: int = 0


class TlbRangeCoordinator:
    """Fail-closed coordinator for generation-fenced range shootdowns."""

    def __init__(
        self,
        limits: ResourceLimits | None = None,
        cpu_ids: Iterable[int] = (0, 1, 2, 3),
        *,
        clock_ms: float = 0.0,
    ) -> None:
        self.limits = limits or ResourceLimits()
        self.accountant = MemoryAccountant(self.limits.max_accounted_bytes)
        self.clock_ms = float(clock_ms)
        self._id_seq = 0
        self._access_seq = 0
        self._event_seq = 0

        self.vms = BoundedMap[str, VmRuntime](
            self.limits.max_vms, self.accountant, record_bytes=128
        )
        self.cpus = BoundedMap[int, Any](
            self.limits.max_cpu_states, self.accountant, record_bytes=256
        )
        self.ranges = BoundedMap[RangeKey, MappingDescriptor](
            self.limits.max_range_records, self.accountant, record_bytes=384
        )
        self.frames = BoundedMap[str, FrameOwnership](
            self.limits.max_ownership_records,
            self.accountant,
            record_bytes=192,
        )
        self.pending_tickets = BoundedMap[str, InvalidationTicket](
            self.limits.max_pending_invalidations,
            self.accountant,
            record_bytes=320,
        )
        self.ticket_ledger = BoundedRing[InvalidationTicket](
            self.limits.max_ticket_ledger,
            self.accountant,
            record_bytes=320,
        )
        self.active_accesses = BoundedMap[str, MemoryAccess](
            self.limits.max_active_accesses,
            self.accountant,
            record_bytes=224,
        )
        self.access_samples = BoundedRing[MemoryAccess](
            self.limits.max_access_samples,
            self.accountant,
            record_bytes=224,
        )
        self.completion_events = BoundedRing[CpuAck](
            self.limits.max_completion_events, self.accountant, record_bytes=288
        )
        self.faults = BoundedRing[FaultSample](
            self.limits.max_fault_samples, self.accountant, record_bytes=256
        )
        self.remap_journal = BoundedRing[RemapOutcome](
            self.limits.max_remap_journal, self.accountant, record_bytes=320
        )
        self._timeline: list[tuple[float, int, ScheduledEvent]] = []
        self.fault_counts: Counter[FaultKind] = Counter()

        self.tickets_completed = 0
        self.remaps_published = 0
        self.ranges_quarantined = 0
        self.stale_completions_rejected = 0
        self.critical_oracle_violations = 0
        self.content_bytes_delivered = 0

        for cpu_id in cpu_ids:
            self.add_cpu(int(cpu_id))

    def _next_id(self, prefix: str) -> str:
        self._id_seq += 1
        return f"{prefix}-{self._id_seq:06d}"

    def now(self) -> float:
        return self.clock_ms

    def register_vm(self, vm_id: str, *, at_ms: float | None = None) -> VmRuntime:
        if not vm_id:
            raise ValueError("vm_id must be non-empty")
        if vm_id in self.vms:
            return self.vms[vm_id]
        runtime = VmRuntime(vm_id=vm_id, registered_at_ms=self.clock_ms if at_ms is None else at_ms)
        self.vms[vm_id] = runtime
        return runtime

    def add_cpu(self, cpu_id: int, *, generation: int = 1) -> Any:
        if cpu_id < 0:
            raise ValueError("cpu_id must be non-negative")
        if cpu_id in self.cpus:
            return self.cpus[cpu_id]
        if len(self.cpus) >= self.limits.max_cpus:
            raise CapacityExceeded(
                f"max_cpus={self.limits.max_cpus} exceeded at cpu_id={cpu_id}"
            )
        from .models import CpuRuntime

        runtime = CpuRuntime(cpu_id=cpu_id, generation=generation, last_state_change_ms=self.clock_ms)
        self.cpus[cpu_id] = runtime
        return runtime

    def record_fault(
        self,
        kind: FaultKind,
        title: str,
        detail: str,
        *,
        vm_id: str = "",
        evidence: dict[str, Any] | None = None,
        severity: str = "high",
        detected_by: str = "coordinator",
        action: str = "recorded",
        at_ms: float | None = None,
    ) -> FaultSample:
        sample = FaultSample(
            sample_id=self._next_id("fault"),
            kind=kind,
            severity=severity,
            at_ms=self.clock_ms if at_ms is None else at_ms,
            vm_id=vm_id,
            title=title,
            detail=detail,
            evidence=dict(evidence or {}),
            detected_by=detected_by,
            action=action,
        )
        self.faults.append(sample)
        self.fault_counts[kind] += 1
        if severity == "critical":
            self.critical_oracle_violations += 1
        return sample

    def usage(self) -> MemoryUsage:
        return MemoryUsage(
            vms=len(self.vms),
            range_records=len(self.ranges),
            cpu_states=len(self.cpus),
            pending_invalidations=len(self.pending_tickets),
            ticket_ledger=len(self.ticket_ledger),
            ownership_records=len(self.frames),
            active_accesses=len(self.active_accesses),
            access_samples=len(self.access_samples),
            completion_events=len(self.completion_events),
            fault_samples=len(self.faults),
            remap_journal=len(self.remap_journal),
            scheduled_events=len(self._timeline),
            accounted_bytes=self.accountant.used_bytes,
            limits=self.limits,
        )

    def faults_snapshot(self) -> list[FaultSample]:
        return self.faults.snapshot()

    def find_ticket(self, ticket_id: str) -> InvalidationTicket | None:
        ticket = self.pending_tickets.get(ticket_id)
        if ticket is not None:
            return ticket
        for historical in self.ticket_ledger.snapshot():
            if historical.ticket_id == ticket_id:
                return historical
        return None

    def install_mapping(
        self,
        *,
        vm_id: str,
        start: int,
        end: int,
        page_size: int,
        owner_tenant: str,
        owner_epoch: int = 1,
        content_epoch: int = 1,
        mapping_epoch: int = 1,
        frame_id: str = "",
        frame_ids: tuple[str, ...] = (),
        content_ready: bool = True,
        at_ms: float | None = None,
    ) -> MappingDescriptor:
        self.register_vm(vm_id)
        self._validate_range_geometry(start, end, page_size)
        key = RangeKey(vm_id=vm_id, start=start, end=end)
        if key in self.ranges:
            raise ProtocolViolation(f"range already has a mapping: {key.label()}")
        now = self.clock_ms if at_ms is None else at_ms
        mapping = MappingDescriptor(
            range_key=key,
            mapping_epoch=mapping_epoch,
            page_size=page_size,
            owner_tenant=owner_tenant,
            owner_epoch=owner_epoch,
            content_epoch=content_epoch,
            created_at_ms=now,
            state=MappingState.ACTIVE,
            published_at_ms=now,
            frame_id=frame_id,
            frame_ids=tuple(frame_ids),
            content_ready=content_ready,
        )
        self.ranges[key] = mapping
        if frame_id and frame_id not in self.frames:
            self.assign_frame(
                frame_id,
                owner_tenant,
                page_size,
                owner_epoch,
                content_epoch=content_epoch if content_ready else 0,
                scrubbed=True,
                at_ms=now,
            )
        for index, child_frame_id in enumerate(frame_ids):
            if child_frame_id not in self.frames:
                self.assign_frame(
                    child_frame_id,
                    owner_tenant,
                    page_size,
                    owner_epoch,
                    content_epoch=content_epoch if content_ready else 0,
                    scrubbed=True,
                    at_ms=now,
                )
        return mapping

    @staticmethod
    def _validate_range_geometry(start: int, end: int, page_size: int) -> None:
        if page_size not in PAGE_SIZES:
            raise ValueError(f"unsupported page size: {page_size}")
        if not is_aligned(start, page_size) or not is_aligned(end, page_size):
            raise ValueError("range endpoints must be aligned to page size")
        if (end - start) % page_size != 0:
            raise ValueError("range length must be a multiple of page size")

    def assign_frame(
        self,
        frame_id: str,
        tenant_id: str,
        page_size: int,
        owner_epoch: int,
        *,
        content_epoch: int = 0,
        scrubbed: bool = False,
        at_ms: float | None = None,
    ) -> FrameOwnership:
        if page_size not in PAGE_SIZES:
            raise ValueError(f"unsupported page size: {page_size}")
        frame = FrameOwnership(
            frame_id=frame_id,
            tenant_id=tenant_id,
            owner_epoch=owner_epoch,
            page_size=page_size,
            content_epoch=content_epoch,
            state=FrameState.OWNED,
            allocated_at_ms=self.clock_ms if at_ms is None else at_ms,
            scrubbed=scrubbed,
        )
        self.frames[frame_id] = frame
        return frame

    def reassign_frame(
        self,
        frame_id: str,
        tenant_id: str,
        page_size: int,
        owner_epoch: int,
        *,
        at_ms: float | None = None,
    ) -> tuple[FrameOwnership | None, FrameOwnership]:
        old = self.frames.get(frame_id)
        if old is not None and old.state == FrameState.QUARANTINED:
            raise ProtocolViolation(f"frame {frame_id} is quarantined and cannot be reused")
        new = self.assign_frame(
            frame_id,
            tenant_id,
            page_size,
            owner_epoch,
            content_epoch=0,
            scrubbed=False,
            at_ms=at_ms,
        )
        return old, new

    def scrub_frame(self, frame_id: str) -> FrameOwnership:
        frame = self.frames[frame_id]
        frame.scrubbed = True
        frame.content_epoch = 0
        return frame

    def mapping_frames(self, mapping: MappingDescriptor) -> list[FrameOwnership]:
        ids: list[str] = []
        if mapping.frame_id:
            ids.append(mapping.frame_id)
        ids.extend(mapping.frame_ids)
        return [self.frames[frame_id] for frame_id in ids if frame_id in self.frames]

    def deliver_content(
        self,
        mapping: MappingDescriptor,
        content_epoch: int | None = None,
        *,
        payload_bytes: int = 0,
    ) -> MappingDescriptor:
        epoch = mapping.content_epoch if content_epoch is None else content_epoch
        if epoch <= 0:
            raise ValueError("content epoch must be positive")
        for frame in self.mapping_frames(mapping):
            frame.content_epoch = epoch
            frame.scrubbed = True
        mapping.content_epoch = epoch
        mapping.content_ready = True
        self.content_bytes_delivered += payload_bytes
        return mapping

    def find_mapping(self, vm_id: str, address: int) -> MappingDescriptor | None:
        for mapping in self.ranges.values():
            key = mapping.range_key
            if key.vm_id == vm_id and key.contains(address):
                return mapping
        return None

    def start_remap(
        self,
        vm_id: str,
        start: int,
        end: int,
        new_page_size: int | None = None,
        *,
        at_ms: float | None = None,
        ack_timeout_ms: float | None = None,
    ) -> InvalidationTicket:
        now = self.clock_ms if at_ms is None else at_ms
        key = RangeKey(vm_id=vm_id, start=start, end=end)
        old = self.ranges.get(key)
        if old is None:
            raise ProtocolViolation(f"cannot remap unknown range {key.label()}")
        if old.state not in RUNNABLE_MAPPING_STATES:
            raise ProtocolViolation(
                f"range {key.label()} is in state {old.state.value}; remap is not re-entrant"
            )
        for ticket in self.pending_tickets.values():
            if ticket.range_key == key and ticket.state == InvalidationState.PENDING:
                raise ProtocolViolation(f"range {key.label()} already has pending {ticket.ticket_id}")

        target_page_size = old.page_size if new_page_size is None else new_page_size
        self._validate_range_geometry(start, end, target_page_size)
        required = frozenset(
            cpu.generation_key()
            for cpu in self.cpus.values()
            if cpu.status in DRAINING_CPU_STATUSES
        )
        if not required:
            raise ProtocolViolation("no CPU generation can acknowledge the shootdown")

        sequence = self._id_seq + 1
        ticket_id = self._next_id("shoot")
        timeout = self.limits.ack_timeout_ms if ack_timeout_ms is None else ack_timeout_ms
        ticket = InvalidationTicket(
            ticket_id=ticket_id,
            sequence=sequence,
            range_key=key,
            mapping_epoch=old.mapping_epoch,
            page_size=old.page_size,
            owner_epoch=old.owner_epoch,
            fingerprint=old.fingerprint,
            created_at_ms=now,
            deadline_ms=now + timeout,
            required_cpu_keys=required,
        )
        self.pending_tickets[ticket_id] = ticket
        old.state = MappingState.REVOKING
        old.revoked_at_ms = now
        old.invalidation_id = ticket_id
        return ticket

    def record_completion(self, ack: CpuAck) -> CompletionOutcome:
        self.completion_events.append(ack)
        ticket = self.find_ticket(ack.ticket_id)
        if ticket is None:
            self.stale_completions_rejected += 1
            fault = self.record_fault(
                FaultKind.GENERATION_MISMATCH,
                "无法关联失效请求的完成事件",
                f"completion {ack.event_id} references unknown ticket {ack.ticket_id}",
                vm_id=ack.vm_id,
                evidence={"event_id": ack.event_id, "ticket_id": ack.ticket_id, "ack": self._ack_evidence(ack)},
                action="reject_completion",
            )
            return CompletionOutcome(False, False, "unknown_ticket", ack.ticket_id, ack.cpu_key(), fault.sample_id)

        if ticket.state == InvalidationState.FAILED_CLOSED:
            self.stale_completions_rejected += 1
            fault = self.record_fault(
                FaultKind.STALE_COMPLETION_MASKED,
                "超时隔离后的迟到完成不能恢复映射",
                f"ticket {ticket.ticket_id} is {ticket.state.value}; event {ack.event_id} was ignored",
                vm_id=ack.vm_id,
                evidence={"ticket_id": ticket.ticket_id, "event_id": ack.event_id, "reason": ticket.quarantine_reason},
                action="keep_range_quarantined",
            )
            return CompletionOutcome(False, False, "ticket_failed_closed", ticket.ticket_id, ack.cpu_key(), fault.sample_id)

        if ticket.state == InvalidationState.COMPLETE:
            if ack.cpu_key() in ticket.acks:
                return CompletionOutcome(True, True, "duplicate_ack_idempotent", ticket.ticket_id, ack.cpu_key())
            self.stale_completions_rejected += 1
            fault = self.record_fault(
                FaultKind.GENERATION_MISMATCH,
                "已完成失效请求收到非 required CPU 完成",
                f"event {ack.event_id} from {ack.cpu_key()} is not part of {ticket.ticket_id}",
                vm_id=ack.vm_id,
                evidence={"ticket_id": ticket.ticket_id, "ack": self._ack_evidence(ack)},
                action="reject_completion",
            )
            return CompletionOutcome(False, False, "not_required_after_complete", ticket.ticket_id, ack.cpu_key(), fault.sample_id)

        mismatch = self._fingerprint_mismatch(ticket, ack)
        if mismatch:
            ticket.ignored_events += 1
            self.stale_completions_rejected += 1
            fault = self.record_fault(
                FaultKind.GENERATION_MISMATCH,
                "完成事件属于不同映射/页大小/所有者代次",
                mismatch,
                vm_id=ack.vm_id,
                evidence={
                    "ticket": self._ticket_evidence(ticket),
                    "ack": self._ack_evidence(ack),
                },
                action="reject_completion",
            )
            return CompletionOutcome(False, False, "generation_mismatch", ticket.ticket_id, ack.cpu_key(), fault.sample_id)

        if ack.cpu_key() not in ticket.required_cpu_keys:
            ticket.ignored_events += 1
            self.stale_completions_rejected += 1
            fault = self.record_fault(
                FaultKind.GENERATION_MISMATCH,
                "完成事件的 CPU 代次不在本次失效集合",
                f"ack cpu={ack.cpu_key()} required={sorted(ticket.required_cpu_keys)}",
                vm_id=ack.vm_id,
                evidence={"ticket_id": ticket.ticket_id, "ack": self._ack_evidence(ack)},
                action="reject_completion",
            )
            return CompletionOutcome(False, False, "cpu_generation_not_required", ticket.ticket_id, ack.cpu_key(), fault.sample_id)

        blocking = self._active_accesses_for_ack(ticket, ack)
        if blocking or not ack.flush_completed or not ack.access_drained or ack.in_flight_access_ids:
            return CompletionOutcome(
                False,
                False,
                "access_not_drained",
                ticket.ticket_id,
                ack.cpu_key(),
            )

        ticket.acks[ack.cpu_key()] = ack
        if not ticket.missing_cpu_keys:
            self._complete_ticket(ticket, ack)
            return CompletionOutcome(True, True, "all_cpu_generations_acked", ticket.ticket_id, ack.cpu_key())
        return CompletionOutcome(True, False, "ack_recorded_waiting_other_cpus", ticket.ticket_id, ack.cpu_key())

    @staticmethod
    def _fingerprint_mismatch(ticket: InvalidationTicket, ack: CpuAck) -> str | None:
        if ack.ticket_id != ticket.ticket_id:
            return f"ticket id mismatch: {ack.ticket_id} != {ticket.ticket_id}"
        if ack.fingerprint != ticket.fingerprint:
            return f"fingerprint mismatch: ack={ack.fingerprint} ticket={ticket.fingerprint}"
        if ack.mapping_epoch != ticket.mapping_epoch:
            return f"mapping epoch mismatch: {ack.mapping_epoch} != {ticket.mapping_epoch}"
        if ack.page_size != ticket.page_size:
            return f"page size mismatch: {ack.page_size} != {ticket.page_size}"
        if ack.owner_epoch != ticket.owner_epoch:
            return f"owner epoch mismatch: {ack.owner_epoch} != {ticket.owner_epoch}"
        if (ack.start, ack.end) != (ticket.range_key.start, ticket.range_key.end):
            return "address range mismatch"
        if ack.vm_id != ticket.range_key.vm_id:
            return "vm id mismatch"
        return None

    def _active_accesses_for_ack(
        self, ticket: InvalidationTicket, ack: CpuAck
    ) -> list[MemoryAccess]:
        return [
            access
            for access in self.active_accesses.values()
            if access.cpu_id == ack.cpu_id
            and access.cpu_generation == ack.cpu_generation
            and access.used_fingerprint == ticket.fingerprint
        ]

    def _complete_ticket(self, ticket: InvalidationTicket, last_ack: CpuAck) -> None:
        ticket.state = InvalidationState.COMPLETE
        ticket.completed_at_ms = last_ack.arrived_at_ms
        ticket.completing_event_id = last_ack.event_id
        mapping = self.ranges.get(ticket.range_key)
        if mapping is not None and mapping.invalidation_id == ticket.ticket_id:
            mapping.state = MappingState.INVALIDATED
        del self.pending_tickets[ticket.ticket_id]
        self.ticket_ledger.append(ticket)
        self.tickets_completed += 1

    def fail_closed_ticket(
        self,
        ticket: InvalidationTicket,
        reason: QuarantineReason,
        *,
        at_ms: float | None = None,
        detail: str = "",
    ) -> FaultSample:
        if ticket.state != InvalidationState.PENDING:
            return None
        now = self.clock_ms if at_ms is None else at_ms
        ticket.state = InvalidationState.FAILED_CLOSED
        ticket.quarantine_reason = reason
        ticket.completed_at_ms = now
        mapping = self.ranges.get(ticket.range_key)
        if mapping is not None and mapping.invalidation_id == ticket.ticket_id:
            mapping.state = MappingState.QUARANTINED
            mapping.quarantined_reason = reason
            for frame in self.mapping_frames(mapping):
                frame.state = FrameState.QUARANTINED
        del self.pending_tickets[ticket.ticket_id]
        self.ticket_ledger.append(ticket)
        self.ranges_quarantined += 1
        missing = sorted(ticket.missing_cpu_keys)
        return self.record_fault(
            FaultKind.UNCONFIRMED_REMAP,
            "无法确认全部 CPU 失效完成，已停止受影响页面",
            detail
            or f"ticket {ticket.ticket_id} failed closed with {reason.value}; missing={missing}",
            vm_id=ticket.range_key.vm_id,
            evidence={
                "ticket_id": ticket.ticket_id,
                "reason": reason.value,
                "required": sorted(ticket.required_cpu_keys),
                "acks": sorted(ticket.acks.keys()),
                "missing": missing,
                "range": ticket.range_key.label(),
                "fingerprint": ticket.fingerprint,
            },
            severity="high",
            detected_by="coordinator",
            action="quarantine_range_and_refuse_new_mapping",
            at_ms=now,
        )

    def check_deadlines(self, *, at_ms: float | None = None) -> list[FaultSample]:
        now = self.clock_ms if at_ms is None else at_ms
        faults: list[FaultSample] = []
        for ticket in list(self.pending_tickets.values()):
            if ticket.state != InvalidationState.PENDING or now < ticket.deadline_ms:
                continue
            reason = (
                QuarantineReason.MISSING_CPU_ACK
                if ticket.missing_cpu_keys
                else QuarantineReason.DEADLINE_EXCEEDED
            )
            fault = self.fail_closed_ticket(ticket, reason, at_ms=now)
            if fault is not None:
                faults.append(fault)
        return faults

    def request_cpu_offline(self, cpu_id: int, *, at_ms: float | None = None) -> Any:
        cpu = self.cpus[cpu_id]
        if cpu.status != CpuStatus.ONLINE:
            raise ProtocolViolation(f"cpu {cpu_id} is not online: {cpu.status.value}")
        now = self.clock_ms if at_ms is None else at_ms
        cpu.status = CpuStatus.OFFLINE_DRAINING
        cpu.offline_requested_at_ms = now
        cpu.last_state_change_ms = now
        return cpu

    def finish_cpu_offline(self, cpu_id: int, *, at_ms: float | None = None) -> Any:
        cpu = self.cpus[cpu_id]
        if cpu.status != CpuStatus.OFFLINE_DRAINING:
            raise ProtocolViolation(f"cpu {cpu_id} is not offline draining: {cpu.status.value}")
        if cpu.active_access_ids:
            raise ProtocolViolation(
                f"cpu {cpu_id} still has active accesses: {sorted(cpu.active_access_ids)}"
            )
        now = self.clock_ms if at_ms is None else at_ms
        cpu.status = CpuStatus.OFFLINE
        cpu.last_state_change_ms = now
        cpu.offline_count += 1
        cpu.quiescent_generation = cpu.generation
        return cpu

    def online_cpu(self, cpu_id: int, *, at_ms: float | None = None) -> Any:
        cpu = self.cpus[cpu_id]
        if cpu.status != CpuStatus.OFFLINE:
            raise ProtocolViolation(f"cpu {cpu_id} is not offline: {cpu.status.value}")
        now = self.clock_ms if at_ms is None else at_ms
        cpu.generation += 1
        cpu.status = CpuStatus.ONLINE
        cpu.last_state_change_ms = now
        cpu.offline_requested_at_ms = None
        cpu.online_count += 1
        return cpu

    def start_access(
        self,
        *,
        cpu_id: int,
        address: int,
        kind: AccessKind,
        mapping: MappingDescriptor,
        at_ms: float | None = None,
        cpu_generation: int | None = None,
        tlb_cached: bool = True,
    ) -> MemoryAccess:
        cpu = self.cpus[cpu_id]
        if not mapping.range_key.contains(address):
            raise ProtocolViolation("access address is outside mapping range")
        now = self.clock_ms if at_ms is None else at_ms
        if mapping.frame_id:
            frame_id = mapping.frame_id
        elif mapping.frame_ids:
            offset_index = (address - mapping.range_key.start) // mapping.page_size
            if offset_index < 0 or offset_index >= len(mapping.frame_ids):
                raise ProtocolViolation("address does not map to a split frame")
            frame_id = mapping.frame_ids[offset_index]
        else:
            frame_id = f"frame:{mapping.range_key.vm_id}:{mapping.range_key.start:x}:{mapping.mapping_epoch}"

        frame = self.frames.get(frame_id)
        cpu_gen = cpu.generation if cpu_generation is None else cpu_generation
        self._access_seq += 1
        access = MemoryAccess(
            access_id=f"access-{self._access_seq:06d}",
            sequence=self._access_seq,
            at_ms=now,
            cpu_id=cpu_id,
            cpu_generation=cpu_gen,
            range_key=mapping.range_key,
            address=address,
            kind=kind,
            mapping_epoch=mapping.mapping_epoch,
            page_size=mapping.page_size,
            owner_epoch=mapping.owner_epoch,
            used_fingerprint=mapping.fingerprint,
            frame_id=frame_id,
            effective_tenant=frame.tenant_id if frame else mapping.owner_tenant,
            effective_owner_epoch=frame.owner_epoch if frame else mapping.owner_epoch,
            effective_content_epoch=frame.content_epoch if frame else mapping.content_epoch,
            tlb_cached=tlb_cached,
        )
        self.active_accesses[access.access_id] = access
        cpu.active_access_ids.add(access.access_id)
        return access

    def complete_access(
        self, access_id: str, *, at_ms: float | None = None
    ) -> AccessCompletionOutcome:
        access = self.active_accesses.get(access_id)
        if access is None:
            raise KeyError(f"active access not found: {access_id}")
        now = self.clock_ms if at_ms is None else at_ms
        access.state = AccessState.COMPLETED
        access.completed_at_ms = now
        cpu = self.cpus.get(access.cpu_id)
        if cpu is not None:
            cpu.active_access_ids.discard(access.access_id)
        del self.active_accesses[access.access_id]
        self.access_samples.append(access)

        frame = self.frames.get(access.frame_id)
        current_mapping = self.ranges.get(access.range_key)
        faults = inspect_completed_access(
            access,
            frame,
            current_mapping,
            sample_id=f"oracle-{access.access_id}",
        )
        for fault in faults:
            self.faults.append(fault)
            self.fault_counts[fault.kind] += 1
            if fault.severity == "critical":
                self.critical_oracle_violations += 1
        return AccessCompletionOutcome(access=access, faults=tuple(faults))

    def publish_reuse(
        self,
        *,
        vm_id: str,
        start: int,
        end: int,
        new_page_size: int,
        new_tenant: str,
        new_owner_epoch: int | None = None,
        new_content_epoch: int | None = None,
        new_mapping_epoch: int | None = None,
        frame_id: str | None = None,
        payload_bytes: int = 0,
        at_ms: float | None = None,
    ) -> tuple[MappingDescriptor, RemapOutcome]:
        key = RangeKey(vm_id=vm_id, start=start, end=end)
        old = self.ranges.get(key)
        if old is None:
            raise ProtocolViolation(f"cannot reuse unknown range {key.label()}")
        if old.state != MappingState.INVALIDATED:
            raise ProtocolViolation(
                f"refusing reuse: old mapping state={old.state.value}; "
                "invalidation completion is not globally confirmed"
            )
        ticket = self.find_ticket(old.invalidation_id or "") if old.invalidation_id else None
        if ticket is None or ticket.state != InvalidationState.COMPLETE:
            raise ProtocolViolation("refusing reuse: exact invalidation ticket is not complete")
        if ticket.fingerprint != old.fingerprint:
            raise ProtocolViolation("refusing reuse: old mapping fingerprint drifted from ticket")

        self._validate_range_geometry(start, end, new_page_size)
        now = self.clock_ms if at_ms is None else at_ms
        mapping_epoch = old.mapping_epoch + 1 if new_mapping_epoch is None else new_mapping_epoch
        owner_epoch = old.owner_epoch + 1 if new_owner_epoch is None else new_owner_epoch
        content_epoch = old.content_epoch + 1 if new_content_epoch is None else new_content_epoch
        if mapping_epoch <= old.mapping_epoch:
            raise ProtocolViolation(
                f"new mapping epoch {mapping_epoch} must exceed old epoch {old.mapping_epoch}"
            )
        if owner_epoch <= old.owner_epoch:
            raise ProtocolViolation(
                f"new owner epoch {owner_epoch} must exceed old owner epoch {old.owner_epoch}"
            )
        if content_epoch <= old.content_epoch:
            raise ProtocolViolation(
                f"new content epoch {content_epoch} must exceed old content epoch {old.content_epoch}"
            )
        length = end - start
        page_count = length // new_page_size

        if new_page_size == old.page_size and length == new_page_size and frame_id is None:
            frame_ids: tuple[str, ...] = ()
            selected_frame_id = old.frame_id or f"frame:{vm_id}:{start:x}:{mapping_epoch}"
            self.reassign_frame(
                selected_frame_id, new_tenant, new_page_size, owner_epoch, at_ms=now
            )
            self.scrub_frame(selected_frame_id)
        else:
            selected_frame_id = frame_id or f"frame:{vm_id}:{start:x}:{mapping_epoch}:base"
            if new_page_size == PAGE_2M and length == PAGE_2M:
                self.reassign_frame(selected_frame_id, new_tenant, new_page_size, owner_epoch, at_ms=now)
                self.scrub_frame(selected_frame_id)
                frame_ids = ()
            else:
                base = old.frame_id or selected_frame_id
                retired_base = self.frames.get(base)
                if retired_base is not None:
                    retired_base.state = FrameState.RETIRED
                frame_ids = tuple(
                    f"{base}-{new_page_size}-{index:04d}" for index in range(page_count)
                )
                for child_id in frame_ids:
                    self.reassign_frame(
                        child_id, new_tenant, new_page_size, owner_epoch, at_ms=now
                    )
                    self.scrub_frame(child_id)
                selected_frame_id = ""

        new_mapping = MappingDescriptor(
            range_key=key,
            mapping_epoch=mapping_epoch,
            page_size=new_page_size,
            owner_tenant=new_tenant,
            owner_epoch=owner_epoch,
            content_epoch=content_epoch,
            created_at_ms=now,
            state=MappingState.PUBLISHED,
            published_at_ms=now,
            frame_id=selected_frame_id,
            frame_ids=frame_ids,
            content_ready=True,
        )
        self.deliver_content(new_mapping, content_epoch, payload_bytes=payload_bytes)
        self.ranges[key] = new_mapping
        self.remaps_published += 1
        duration = max(0.0, now - (old.revoked_at_ms or ticket.created_at_ms))
        outcome = RemapOutcome(
            remap_id=self._next_id("remap"),
            vm_id=vm_id,
            range_label=key.label(),
            old_mapping_epoch=old.mapping_epoch,
            new_mapping_epoch=mapping_epoch,
            old_page_size=old.page_size,
            new_page_size=new_page_size,
            old_tenant=old.owner_tenant,
            new_tenant=new_tenant,
            ticket_id=ticket.ticket_id,
            required_cpu_count=len(ticket.required_cpu_keys),
            ack_count=len(ticket.acks),
            started_at_ms=ticket.created_at_ms,
            completed_at_ms=now,
            duration_ms=duration,
            status="published",
        )
        self.remap_journal.append(outcome)
        return new_mapping, outcome

    def schedule(self, at_ms: float, kind: str, payload: dict[str, Any]) -> ScheduledEvent:
        if len(self._timeline) >= self.limits.max_scheduled_events:
            raise CapacityExceeded("scheduled event queue is full")
        self._event_seq += 1
        event = ScheduledEvent(
            event_id=f"event-{self._event_seq:06d}",
            at_ms=at_ms,
            kind=kind,
            payload=dict(payload),
            sequence=self._event_seq,
        )
        self.accountant.charge(160)
        heapq.heappush(self._timeline, (at_ms, self._event_seq, event))
        return event

    def advance(self, delta_ms: float) -> dict[str, int]:
        if delta_ms < 0:
            raise ValueError("delta_ms must be non-negative")
        self.clock_ms += delta_ms
        processed = 0
        acks = 0
        accesses = 0
        while self._timeline and self._timeline[0][0] <= self.clock_ms:
            _, _, event = heapq.heappop(self._timeline)
            self.accountant.refund(160)
            processed += 1
            if event.kind == "ack":
                ack = CpuAck(**event.payload)
                result = self.record_completion(ack)
                if result.accepted:
                    acks += 1
            elif event.kind == "access_complete":
                self.complete_access(str(event.payload["access_id"]))
                accesses += 1
            elif event.kind == "cpu_offline":
                self.request_cpu_offline(int(event.payload["cpu_id"]))
            elif event.kind == "cpu_online":
                self.online_cpu(int(event.payload["cpu_id"]))
            elif event.kind == "check_deadlines":
                self.check_deadlines()
            else:
                raise ProtocolViolation(f"unknown scheduled event kind: {event.kind}")
        quarantined = len(self.check_deadlines())
        return {"processed": processed, "accepted_acks": acks, "completed_accesses": accesses, "quarantined": quarantined}

    @staticmethod
    def _ack_evidence(ack: CpuAck) -> dict[str, Any]:
        return {
            "event_id": ack.event_id,
            "ticket_id": ack.ticket_id,
            "fingerprint": ack.fingerprint,
            "vm_id": ack.vm_id,
            "range": [ack.start, ack.end],
            "mapping_epoch": ack.mapping_epoch,
            "page_size": ack.page_size,
            "owner_epoch": ack.owner_epoch,
            "cpu": ack.cpu_id,
            "cpu_generation": ack.cpu_generation,
            "arrived_at_ms": ack.arrived_at_ms,
            "flush_completed": ack.flush_completed,
            "access_drained": ack.access_drained,
            "in_flight_access_ids": list(ack.in_flight_access_ids),
        }

    @staticmethod
    def _ticket_evidence(ticket: InvalidationTicket) -> dict[str, Any]:
        return {
            "ticket_id": ticket.ticket_id,
            "fingerprint": ticket.fingerprint,
            "range": ticket.range_key.label(),
            "mapping_epoch": ticket.mapping_epoch,
            "page_size": ticket.page_size,
            "owner_epoch": ticket.owner_epoch,
            "required": sorted(ticket.required_cpu_keys),
            "acks": sorted(ticket.acks.keys()),
            "state": ticket.state.value,
        }

    def assert_invariants(self) -> list[str]:
        errors: list[str] = []
        usage = self.usage()
        if not usage.within_limits():
            errors.append(f"resource usage outside limits: {usage.as_dict()}")
        for ticket in self.pending_tickets.values():
            if ticket.state != InvalidationState.PENDING:
                errors.append(f"non-pending ticket remains in pending map: {ticket.ticket_id}")
            if ticket.is_complete():
                errors.append(f"complete ticket was not moved to ledger: {ticket.ticket_id}")
        for access in self.active_accesses.values():
            cpu = self.cpus.get(access.cpu_id)
            if cpu is None or access.access_id not in cpu.active_access_ids:
                errors.append(f"active access {access.access_id} is not tracked by its CPU")
        for fault in self.faults_snapshot():
            if fault.kind in {FaultKind.CROSS_TENANT_WRITE, FaultKind.OLD_MAPPING_READ}:
                errors.append(f"oracle violation remains in safe run: {fault.sample_id} {fault.detail}")
        return errors
