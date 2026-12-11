from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


PAGE_4K = 4 * 1024
PAGE_2M = 2 * 1024 * 1024
PAGE_1G = 1024 * 1024 * 1024
PAGE_SIZES = (PAGE_4K, PAGE_2M, PAGE_1G)


class CpuStatus(str, Enum):
    ONLINE = "online"
    OFFLINE_DRAINING = "offline_draining"
    OFFLINE = "offline"
    ONLINE_DRAINING = "online_draining"


class MappingState(str, Enum):
    ACTIVE = "active"
    REVOKING = "revoking"
    INVALIDATED = "invalidated"
    PUBLISHED = "published"
    QUARANTINED = "quarantined"


class InvalidationState(str, Enum):
    PENDING = "pending"
    COMPLETE = "complete"
    FAILED_CLOSED = "failed_closed"
    SUPERSEDED = "superseded"


class FrameState(str, Enum):
    FREE = "free"
    OWNED = "owned"
    RETIRED = "retired"
    QUARANTINED = "quarantined"


class AccessKind(str, Enum):
    READ = "read"
    WRITE = "write"


class AccessState(str, Enum):
    IN_FLIGHT = "in_flight"
    COMPLETED = "completed"
    ABORTED = "aborted"


class QuarantineReason(str, Enum):
    MISSING_CPU_ACK = "missing_cpu_ack"
    STALE_GENERATION_ACK = "stale_generation_ack"
    ACCESS_NOT_DRAINED = "access_not_drained"
    CPU_OFFLINE_DRAIN_TIMEOUT = "cpu_offline_drain_timeout"
    DEADLINE_EXCEEDED = "deadline_exceeded"
    PAGE_GEOMETRY_MISMATCH = "page_geometry_mismatch"
    OWNER_EPOCH_MISMATCH = "owner_epoch_mismatch"
    RESOURCE_LIMIT = "resource_limit"
    ORACLE_VIOLATION = "oracle_violation"


class FaultKind(str, Enum):
    STALE_COMPLETION_MASKED = "stale_completion_masked"
    CROSS_TENANT_WRITE = "cross_tenant_write"
    OLD_MAPPING_READ = "old_mapping_read"
    GENERATION_MISMATCH = "generation_mismatch"
    PAGE_SIZE_CARRY_OVER = "page_size_carry_over"
    OWNER_REUSE_CARRY_OVER = "owner_reuse_carry_over"
    MISSING_ACK = "missing_ack"
    UNCONFIRMED_REMAP = "unconfirmed_remap"
    BOUND_EXCEEDED = "bound_exceeded"
    UNAFFECTED_VM_BLOCKED = "unaffected_vm_blocked"


def align_down(value: int, alignment: int) -> int:
    return value - (value % alignment)


def align_up(value: int, alignment: int) -> int:
    if value % alignment == 0:
        return value
    return value + (alignment - value % alignment)


def is_aligned(value: int, alignment: int) -> bool:
    return value % alignment == 0


def page_size_label(page_size: int) -> str:
    if page_size == PAGE_4K:
        return "4K"
    if page_size == PAGE_2M:
        return "2M"
    if page_size == PAGE_1G:
        return "1G"
    return f"{page_size}B"


def range_fingerprint(
    vm_id: str,
    start: int,
    end: int,
    mapping_epoch: int,
    page_size: int,
    owner_epoch: int,
) -> str:
    """Immutable identity of one installed translation generation."""
    return (
        f"{vm_id}:[{start:#x},{end:#x}):"
        f"map={mapping_epoch}:ps={page_size_label(page_size)}:"
        f"owner={owner_epoch}"
    )


@dataclass(frozen=True, slots=True)
class RangeKey:
    vm_id: str
    start: int
    end: int

    def __post_init__(self) -> None:
        if not self.vm_id:
            raise ValueError("vm_id must be non-empty")
        if self.end <= self.start:
            raise ValueError("range end must be greater than start")

    @property
    def length(self) -> int:
        return self.end - self.start

    def contains(self, address: int) -> bool:
        return self.start <= address < self.end

    def label(self) -> str:
        return f"{self.vm_id}:[{self.start:#x},{self.end:#x})"


@dataclass(frozen=True, slots=True)
class ResourceLimits:
    max_vms: int = 8
    max_range_records: int = 256
    max_cpus: int = 16
    max_cpu_states: int = 64
    max_pending_invalidations: int = 64
    max_ticket_ledger: int = 2048
    max_ownership_records: int = 4096
    max_active_accesses: int = 4096
    max_access_samples: int = 8192
    max_completion_events: int = 4096
    max_fault_samples: int = 4096
    max_remap_journal: int = 2048
    max_scheduled_events: int = 16384
    max_accounted_bytes: int = 64 * 1024 * 1024
    remap_deadline_ms: float = 1000.0
    ack_timeout_ms: float = 250.0
    cpu_offline_timeout_ms: float = 250.0

    def __post_init__(self) -> None:
        positive = {
            "max_vms": self.max_vms,
            "max_range_records": self.max_range_records,
            "max_cpus": self.max_cpus,
            "max_cpu_states": self.max_cpu_states,
            "max_pending_invalidations": self.max_pending_invalidations,
            "max_ticket_ledger": self.max_ticket_ledger,
            "max_ownership_records": self.max_ownership_records,
            "max_active_accesses": self.max_active_accesses,
            "max_access_samples": self.max_access_samples,
            "max_completion_events": self.max_completion_events,
            "max_fault_samples": self.max_fault_samples,
            "max_remap_journal": self.max_remap_journal,
            "max_scheduled_events": self.max_scheduled_events,
            "max_accounted_bytes": self.max_accounted_bytes,
            "remap_deadline_ms": self.remap_deadline_ms,
            "ack_timeout_ms": self.ack_timeout_ms,
            "cpu_offline_timeout_ms": self.cpu_offline_timeout_ms,
        }
        for name, value in positive.items():
            if value <= 0:
                raise ValueError(f"{name} must be positive")
        if self.max_cpu_states < self.max_cpus:
            raise ValueError("max_cpu_states must cover max_cpus")
        if self.max_range_records < self.max_pending_invalidations:
            raise ValueError("range records must cover pending invalidations")
        if self.remap_deadline_ms < self.ack_timeout_ms:
            raise ValueError("remap deadline must not be shorter than ack timeout")


@dataclass(slots=True)
class CpuRuntime:
    cpu_id: int
    generation: int = 1
    status: CpuStatus = CpuStatus.ONLINE
    active_access_ids: set[str] = field(default_factory=set)
    last_state_change_ms: float = 0.0
    offline_requested_at_ms: float | None = None
    quiescent_generation: int = 0
    online_count: int = 1
    offline_count: int = 0
    delayed_completion_count: int = 0

    def generation_key(self) -> tuple[int, int]:
        return self.cpu_id, self.generation


@dataclass(slots=True)
class FrameOwnership:
    frame_id: str
    tenant_id: str
    owner_epoch: int
    page_size: int
    content_epoch: int = 0
    state: FrameState = FrameState.FREE
    allocated_at_ms: float = 0.0
    scrubbed: bool = False
    record_bytes: int = 192

    def owner_token(self) -> tuple[str, int]:
        return self.tenant_id, self.owner_epoch


@dataclass(slots=True)
class MappingDescriptor:
    range_key: RangeKey
    mapping_epoch: int
    page_size: int
    owner_tenant: str
    owner_epoch: int
    content_epoch: int
    created_at_ms: float
    state: MappingState = MappingState.ACTIVE
    fingerprint: str = ""
    invalidation_id: str | None = None
    published_at_ms: float | None = None
    revoked_at_ms: float | None = None
    frame_id: str = ""
    frame_ids: tuple[str, ...] = ()
    content_ready: bool = False
    quarantined_reason: QuarantineReason | None = None
    record_bytes: int = 256

    def __post_init__(self) -> None:
        if not self.fingerprint:
            self.fingerprint = range_fingerprint(
                self.range_key.vm_id,
                self.range_key.start,
                self.range_key.end,
                self.mapping_epoch,
                self.page_size,
                self.owner_epoch,
            )

    def identity(self) -> tuple[str, int, int, int]:
        return (
            self.range_key.label(),
            self.mapping_epoch,
            self.page_size,
            self.owner_epoch,
        )


@dataclass(frozen=True, slots=True)
class CpuAck:
    event_id: str
    ticket_id: str
    fingerprint: str
    vm_id: str
    start: int
    end: int
    mapping_epoch: int
    page_size: int
    owner_epoch: int
    cpu_id: int
    cpu_generation: int
    arrived_at_ms: float
    flush_completed: bool = True
    access_drained: bool = True
    in_flight_access_ids: tuple[str, ...] = ()
    is_late_old_generation: bool = False

    def cpu_key(self) -> tuple[int, int]:
        return self.cpu_id, self.cpu_generation


@dataclass(slots=True)
class InvalidationTicket:
    ticket_id: str
    sequence: int
    range_key: RangeKey
    mapping_epoch: int
    page_size: int
    owner_epoch: int
    fingerprint: str
    created_at_ms: float
    deadline_ms: float
    required_cpu_keys: frozenset[tuple[int, int]]
    acks: dict[tuple[int, int], CpuAck] = field(default_factory=dict)
    state: InvalidationState = InvalidationState.PENDING
    completed_at_ms: float | None = None
    completing_event_id: str | None = None
    quarantine_reason: QuarantineReason | None = None
    accepted_wrong_generation_count: int = 0
    ignored_events: int = 0
    record_bytes: int = 320

    @property
    def acknowledged_keys(self) -> set[tuple[int, int]]:
        return set(self.acks)

    @property
    def missing_cpu_keys(self) -> set[tuple[int, int]]:
        return set(self.required_cpu_keys) - set(self.acks)

    def is_complete(self) -> bool:
        return self.state == InvalidationState.COMPLETE and not self.missing_cpu_keys


@dataclass(slots=True)
class MemoryAccess:
    access_id: str
    sequence: int
    at_ms: float
    cpu_id: int
    cpu_generation: int
    range_key: RangeKey
    address: int
    kind: AccessKind
    mapping_epoch: int
    page_size: int
    owner_epoch: int
    used_fingerprint: str
    frame_id: str
    effective_tenant: str
    effective_owner_epoch: int
    effective_content_epoch: int
    state: AccessState = AccessState.IN_FLIGHT
    completed_at_ms: float | None = None
    tlb_cached: bool = True
    record_bytes: int = 224

    def is_old_generation_relative_to(self, mapping_epoch: int, owner_epoch: int) -> bool:
        return self.mapping_epoch < mapping_epoch or self.owner_epoch < owner_epoch


@dataclass(frozen=True, slots=True)
class FaultSample:
    sample_id: str
    kind: FaultKind
    severity: str
    at_ms: float
    vm_id: str
    title: str
    detail: str
    evidence: dict[str, Any] = field(default_factory=dict)
    detected_by: str = "oracle"
    action: str = "recorded"


@dataclass(frozen=True, slots=True)
class ScheduledEvent:
    event_id: str
    at_ms: float
    kind: str
    payload: dict[str, Any] = field(default_factory=dict)
    sequence: int = 0


@dataclass(frozen=True, slots=True)
class MemoryUsage:
    vms: int
    range_records: int
    cpu_states: int
    pending_invalidations: int
    ticket_ledger: int
    ownership_records: int
    active_accesses: int
    access_samples: int
    completion_events: int
    fault_samples: int
    remap_journal: int
    scheduled_events: int
    accounted_bytes: int
    limits: ResourceLimits

    def within_limits(self) -> bool:
        limits = self.limits
        return (
            self.vms <= limits.max_vms
            and self.range_records <= limits.max_range_records
            and self.cpu_states <= limits.max_cpu_states
            and self.pending_invalidations <= limits.max_pending_invalidations
            and self.ticket_ledger <= limits.max_ticket_ledger
            and self.ownership_records <= limits.max_ownership_records
            and self.active_accesses <= limits.max_active_accesses
            and self.access_samples <= limits.max_access_samples
            and self.completion_events <= limits.max_completion_events
            and self.fault_samples <= limits.max_fault_samples
            and self.remap_journal <= limits.max_remap_journal
            and self.scheduled_events <= limits.max_scheduled_events
            and self.accounted_bytes <= limits.max_accounted_bytes
        )

    def as_dict(self) -> dict[str, int]:
        return {
            "vms": self.vms,
            "range_records": self.range_records,
            "cpu_states": self.cpu_states,
            "pending_invalidations": self.pending_invalidations,
            "ticket_ledger": self.ticket_ledger,
            "ownership_records": self.ownership_records,
            "active_accesses": self.active_accesses,
            "access_samples": self.access_samples,
            "completion_events": self.completion_events,
            "fault_samples": self.fault_samples,
            "remap_journal": self.remap_journal,
            "scheduled_events": self.scheduled_events,
            "accounted_bytes": self.accounted_bytes,
        }
