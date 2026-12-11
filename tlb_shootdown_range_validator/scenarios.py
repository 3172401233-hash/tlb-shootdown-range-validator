from __future__ import annotations

import random
from dataclasses import asdict
from typing import Any

from .bounded import BoundedMap, BoundedRing, MemoryAccountant
from .coordinator import TlbRangeCoordinator
from .errors import CapacityExceeded, ProtocolViolation
from .legacy import LegacyRangeShootdown
from .models import (
    AccessKind,
    CpuAck,
    CpuStatus,
    FaultKind,
    InvalidationState,
    MappingState,
    PAGE_2M,
    PAGE_4K,
    QuarantineReason,
    ResourceLimits,
)


def check(
    checks: list[dict[str, Any]],
    check_id: str,
    title: str,
    passed: bool,
    detail: str,
    evidence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    item = {
        "id": check_id,
        "title": title,
        "passed": bool(passed),
        "detail": detail,
        "evidence": evidence or {},
    }
    checks.append(item)
    return item


def make_ack(ticket: Any, cpu_key: tuple[int, int], event_id: str, at_ms: float,
             **overrides: Any) -> CpuAck:
    cpu_id, cpu_generation = cpu_key
    values: dict[str, Any] = {
        "event_id": event_id,
        "ticket_id": ticket.ticket_id,
        "fingerprint": ticket.fingerprint,
        "vm_id": ticket.range_key.vm_id,
        "start": ticket.range_key.start,
        "end": ticket.range_key.end,
        "mapping_epoch": ticket.mapping_epoch,
        "page_size": ticket.page_size,
        "owner_epoch": ticket.owner_epoch,
        "cpu_id": cpu_id,
        "cpu_generation": cpu_generation,
        "arrived_at_ms": at_ms,
        "flush_completed": True,
        "access_drained": True,
        "in_flight_access_ids": (),
        "is_late_old_generation": False,
    }
    values.update(overrides)
    return CpuAck(**values)


def primary_limits() -> ResourceLimits:
    return ResourceLimits(
        max_vms=4,
        max_range_records=32,
        max_cpus=4,
        max_cpu_states=8,
        max_pending_invalidations=8,
        max_ticket_ledger=64,
        max_ownership_records=1024,
        max_active_accesses=128,
        max_access_samples=512,
        max_completion_events=512,
        max_fault_samples=512,
        max_remap_journal=64,
        max_scheduled_events=256,
        max_accounted_bytes=8 * 1024 * 1024,
        ack_timeout_ms=250.0,
        remap_deadline_ms=1000.0,
    )


def run_quarantine_scenario() -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    limits = ResourceLimits(
        max_vms=4,
        max_range_records=16,
        max_cpus=2,
        max_cpu_states=4,
        max_pending_invalidations=4,
        max_ticket_ledger=32,
        max_ownership_records=64,
        max_active_accesses=32,
        max_access_samples=128,
        max_completion_events=128,
        max_fault_samples=128,
        max_remap_journal=32,
        max_scheduled_events=64,
        max_accounted_bytes=2 * 1024 * 1024,
        ack_timeout_ms=50.0,
        remap_deadline_ms=1000.0,
    )
    manager = TlbRangeCoordinator(limits, cpu_ids=(0, 1))
    manager.install_mapping(
        vm_id="vm-stuck", start=0x500000, end=0x501000, page_size=PAGE_4K,
        owner_tenant="tenant-stuck", owner_epoch=1, frame_id="stuck-frame", at_ms=0,
    )
    normal = manager.install_mapping(
        vm_id="vm-ok", start=0x600000, end=0x601000, page_size=PAGE_4K,
        owner_tenant="tenant-ok", owner_epoch=1, frame_id="ok-frame", at_ms=0,
    )
    ticket = manager.start_remap("vm-stuck", 0x500000, 0x501000, PAGE_4K, at_ms=0)
    manager.record_completion(make_ack(ticket, (0, 1), "quarantine-cpu0", 10))
    manager.advance(60.0)
    timed_out_ticket = manager.find_ticket(ticket.ticket_id)
    affected_mapping = manager.ranges[ticket.range_key]
    quarantine_faults = [
        fault for fault in manager.faults_snapshot()
        if fault.kind == FaultKind.UNCONFIRMED_REMAP
    ]
    check(
        checks,
        "missing-cpu-ack-fails-closed",
        "CPU 1 未确认时超时必须隔离受影响范围",
        timed_out_ticket is not None
        and timed_out_ticket.state == InvalidationState.FAILED_CLOSED
        and timed_out_ticket.quarantine_reason == QuarantineReason.MISSING_CPU_ACK
        and affected_mapping.state == MappingState.QUARANTINED
        and len(quarantine_faults) == 1,
        "CPU 0 的完成不能代替 CPU 1；250ms 配置下 60ms 小超时后已停止页面",
        {
            "ticket": manager._ticket_evidence(timed_out_ticket) if timed_out_ticket else None,
            "mapping_state": affected_mapping.state.value,
            "faults": [fault.sample_id for fault in quarantine_faults],
        },
    )

    publish_blocked = False
    publish_error = ""
    try:
        manager.publish_reuse(
            vm_id="vm-stuck", start=0x500000, end=0x501000,
            new_page_size=PAGE_4K, new_tenant="tenant-new", at_ms=70,
        )
    except ProtocolViolation as exc:
        publish_blocked = True
        publish_error = str(exc)
    check(
        checks,
        "quarantined-range-cannot-reuse",
        "无法确认失效完成时禁止安装新租户映射",
        publish_blocked and "refusing reuse" in publish_error,
        publish_error or "publish unexpectedly succeeded",
        {"error": publish_error},
    )

    late_ack = make_ack(ticket, (1, 1), "quarantine-late-cpu1", 80)
    late_outcome = manager.record_completion(late_ack)
    still_quarantined = affected_mapping.state == MappingState.QUARANTINED
    check(
        checks,
        "late-ack-after-quarantine-cannot-revive",
        "隔离后的迟到完成只记录并保持停止状态",
        (not late_outcome.accepted and late_outcome.reason == "ticket_failed_closed"
         and still_quarantined),
        f"late outcome={late_outcome.reason}; mapping={affected_mapping.state.value}",
        {"outcome": asdict(late_outcome)},
    )

    normal_access = manager.start_access(
        cpu_id=0, address=0x600000, kind=AccessKind.WRITE, mapping=normal, at_ms=75
    )
    normal_result = manager.complete_access(normal_access.access_id, at_ms=76)
    check(
        checks,
        "unaffected-vm-continues-during-quarantine",
        "一个范围隔离不影响其他虚拟机正常访问",
        not normal_result.faults and manager.critical_oracle_violations == 0,
        "vm-ok 的写入正常完成且无 oracle 故障",
        {"access_id": normal_access.access_id, "faults": len(normal_result.faults)},
    )

    errors = manager.assert_invariants()
    usage = manager.usage()
    check(
        checks,
        "quarantine-resource-bounds",
        "隔离场景所有状态仍在硬上限内",
        not errors and usage.within_limits(),
        f"usage={usage.as_dict()}",
        {"errors": errors, "usage": usage.as_dict()},
    )
    return {
        "ok": all(item["passed"] for item in checks),
        "checks": checks,
        "summary": {
            "quarantined_ranges": manager.ranges_quarantined,
            "critical_violations": manager.critical_oracle_violations,
            "usage": usage.as_dict(),
        },
    }


def run_primary_scenario() -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    manager = TlbRangeCoordinator(primary_limits(), cpu_ids=(0, 1, 2, 3))
    vm_id = "vm-migration"
    start = 0x200000
    end = 0x400000

    normal_mapping = manager.install_mapping(
        vm_id="vm-normal", start=0x100000, end=0x101000, page_size=PAGE_4K,
        owner_tenant="tenant-normal", owner_epoch=1, frame_id="normal-frame", at_ms=0,
    )
    old_mapping = manager.install_mapping(
        vm_id=vm_id, start=start, end=end, page_size=PAGE_2M,
        owner_tenant="tenant-source", owner_epoch=1, content_epoch=1,
        mapping_epoch=1, frame_id="main-huge-frame", at_ms=0,
    )

    late_write = manager.start_access(
        cpu_id=1, address=start + 0x1000, kind=AccessKind.WRITE,
        mapping=old_mapping, at_ms=1.0,
    )
    ticket = manager.start_remap(vm_id, start, end, PAGE_4K, at_ms=3.0)

    stale_unknown = CpuAck(
        event_id="primary-stale-old-request",
        ticket_id="shoot-000000",
        fingerprint=f"{vm_id}:[{start:#x},{end:#x}):map=0:ps=2M:owner=0",
        vm_id=vm_id, start=start, end=end, mapping_epoch=0, page_size=PAGE_2M,
        owner_epoch=0, cpu_id=0, cpu_generation=0, arrived_at_ms=4.0,
    )
    stale_unknown_result = manager.record_completion(stale_unknown)
    replayed_old_generation = make_ack(
        ticket, (0, 1), "primary-replayed-old-generation", 5.0,
        fingerprint=f"{vm_id}:[{start:#x},{end:#x}):map=0:ps=2M:owner=0",
        mapping_epoch=0, owner_epoch=0,
    )
    replayed_result = manager.record_completion(replayed_old_generation)
    check(
        checks,
        "old-generation-completion-cannot-satisfy-current-range",
        "旧代次/旧请求完成事件必须被代次围栏拒绝",
        (not stale_unknown_result.accepted
         and stale_unknown_result.reason == "unknown_ticket"
         and not replayed_result.accepted
         and replayed_result.reason == "generation_mismatch"
         and len(ticket.acks) == 0
         and ticket.state == InvalidationState.PENDING),
        "按地址范围匹配会把旧事件误判为完成；安全实现同时校验 ticket、指纹、映射/页大小/所有者代次和 CPU 代次",
        {
            "stale_unknown": asdict(stale_unknown_result),
            "replayed": asdict(replayed_result),
            "ticket_id": ticket.ticket_id,
            "ticket_fingerprint": ticket.fingerprint,
        },
    )

    ack_cpu0 = make_ack(ticket, (0, 1), "primary-ack-cpu0", 6.0)
    cpu0_result = manager.record_completion(ack_cpu0)
    manager.request_cpu_offline(2, at_ms=7.0)
    ack_cpu2 = make_ack(ticket, (2, 1), "primary-ack-cpu2-offline-drain", 8.0)
    cpu2_result = manager.record_completion(ack_cpu2)
    ack_cpu3 = make_ack(ticket, (3, 1), "primary-ack-cpu3", 9.0)
    cpu3_result = manager.record_completion(ack_cpu3)

    early_cpu1_ack = make_ack(ticket, (1, 1), "primary-early-cpu1--claimed-drained", 10.0)
    early_cpu1_result = manager.record_completion(early_cpu1_ack)
    waiting_state = {
        "ticket_state": ticket.state.value,
        "acked_keys": sorted(ticket.acks.keys()),
        "missing_keys": sorted(ticket.missing_cpu_keys),
        "cpu1_access_active": late_write.access_id in manager.cpus[1].active_access_ids,
    }
    check(
        checks,
        "one-cpu-completion-cannot-mask-other-cpu",
        "CPU 0/2/3 的完成不能掩盖 CPU 1 的未完成迟到写",
        cpu0_result.accepted and not cpu0_result.completed
        and cpu2_result.accepted and not cpu2_result.completed
        and cpu3_result.accepted and not cpu3_result.completed
        and not early_cpu1_result.accepted
        and early_cpu1_result.reason == "access_not_drained"
        and (1, 1) not in ticket.acks
        and ticket.missing_cpu_keys == {(1, 1)},
        "聚合状态按精确 CPU 代次集合计数；CPU 1 仍有旧映射写访问时其 ACK 被挂起",
        waiting_state,
    )

    late_completion = manager.complete_access(late_write.access_id, at_ms=11.0)
    manager.finish_cpu_offline(2, at_ms=12.0)
    cpu1_ack = make_ack(ticket, (1, 1), "primary-ack-cpu1-after-write-drain", 13.0)
    cpu1_result = manager.record_completion(cpu1_ack)
    manager.online_cpu(2, at_ms=14.0)
    final_ticket = manager.find_ticket(ticket.ticket_id)
    check(
        checks,
        "late-write-drains-before-reuse",
        "另一 CPU 的迟到写在页面复用前完成且未跨租户",
        not late_completion.faults
        and late_write.state.value == "completed"
        and late_write.completed_at_ms == 11.0
        and cpu1_result.accepted and cpu1_result.completed
        and final_ticket is not None and final_ticket.state == InvalidationState.COMPLETE
        and set(final_ticket.acks) == set(ticket.required_cpu_keys),
        "迟到写仍作用于旧所有者页面；全部 required CPU 代次 ACK 后 ticket 才完成",
        {
            "late_access": {
                "id": late_write.access_id,
                "completed_at": late_write.completed_at_ms,
                "faults": [fault.kind.value for fault in late_completion.faults],
                "frame_owner_now": manager.frames[late_write.frame_id].owner_token(),
            },
            "completion": asdict(cpu1_result),
            "cpu2_generation_after_online": manager.cpus[2].generation,
            "cpu2_status": manager.cpus[2].status.value,
        },
    )

    new_mapping, remap_outcome = manager.publish_reuse(
        vm_id=vm_id, start=start, end=end, new_page_size=PAGE_4K,
        new_tenant="tenant-destination", new_owner_epoch=3, new_mapping_epoch=2,
        new_content_epoch=2, payload_bytes=2 * 1024 * 1024, at_ms=15.0,
    )
    child_frames = manager.mapping_frames(new_mapping)
    old_base = manager.frames["main-huge-frame"]
    geometry_isolation = (
        new_mapping.page_size == PAGE_4K
        and new_mapping.mapping_epoch == 2
        and new_mapping.owner_tenant == "tenant-destination"
        and new_mapping.owner_epoch == 3
        and len(child_frames) == 512
        and all(frame.tenant_id == "tenant-destination"
               and frame.owner_epoch == 3 and frame.page_size == PAGE_4K
               and frame.scrubbed for frame in child_frames)
        and old_base.state.value == "retired"
        and ticket.page_size == PAGE_2M and ticket.owner_epoch == 1
        and remap_outcome.duration_ms <= 1000.0
    )
    check(
        checks,
        "page-geometry-and-owner-epochs-are-isolated",
        "2M 拆分到 4K 与地址复用使用新几何/新所有者代次",
        geometry_isolation,
        "失效请求仍绑定 map=1/2M/owner=1；新映射为 map=2/4K/owner=3，512 个 4K 帧全部重新归属并清洗",
        {
            "ticket_fingerprint": ticket.fingerprint,
            "new_fingerprint": new_mapping.fingerprint,
            "child_frame_count": len(child_frames),
            "old_base_state": old_base.state.value,
            "duration_ms": remap_outcome.duration_ms,
        },
    )

    new_write = manager.start_access(
        cpu_id=0, address=start + 0x1000, kind=AccessKind.WRITE,
        mapping=new_mapping, at_ms=16.0,
    )
    new_write_result = manager.complete_access(new_write.access_id, at_ms=17.0)
    normal_read = manager.start_access(
        cpu_id=3, address=0x100000, kind=AccessKind.READ,
        mapping=normal_mapping, at_ms=18.0,
    )
    normal_result = manager.complete_access(normal_read.access_id, at_ms=19.0)
    duplicate_ack = make_ack(
        final_ticket, (1, 1), "primary-duplicate-cpu1-after-complete", 20.0
    )
    duplicate_result = manager.record_completion(duplicate_ack)
    check(
        checks,
        "new-tenant-and-unaffected-vm-access-safe",
        "新租户访问与未受影响 VM 均无跨代次故障，重复 ACK 幂等",
        not new_write_result.faults and not normal_result.faults
        and duplicate_result.accepted and duplicate_result.reason == "duplicate_ack_idempotent"
        and manager.critical_oracle_violations == 0,
        "新 4K 映射上的写命中 tenant-destination@3；vm-normal 持续正常",
        {
            "new_write_faults": [fault.kind.value for fault in new_write_result.faults],
            "normal_read_faults": [fault.kind.value for fault in normal_result.faults],
            "duplicate": asdict(duplicate_result),
            "critical_violations": manager.critical_oracle_violations,
        },
    )

    invariants = manager.assert_invariants()
    usage = manager.usage()
    check(
        checks,
        "primary-invariants-and-memory-bounds",
        "安全主场景零 oracle 违规且所有有界容器未超限",
        not invariants and usage.within_limits(),
        f"invariants={invariants}; usage={usage.as_dict()}",
        {"invariants": invariants, "usage": usage.as_dict()},
    )

    negative = LegacyRangeShootdown().run_primary_negative_control()
    negative_kinds = {fault.kind for fault in negative.violations}
    check(
        checks,
        "legacy-range-only-control-is-detected",
        "旧版仅按范围聚合的负对照必须产生可检测跨租户写",
        any(fault.kind == FaultKind.CROSS_TENANT_WRITE for fault in negative.violations)
        and negative.completion_accepted_by_range == 1
        and negative.stale_ack.cpu_generation == 0
        and negative.new_mapping.owner_tenant == "tenant-destination",
        "同一交错脚本在旧实现中产生 critical cross-tenant write；oracle 与安全协议形成对照",
        {
            "violation_kinds": [kind.value for kind in negative_kinds],
            "violations": [
                {"id": fault.sample_id, "kind": fault.kind.value, "detail": fault.detail}
                for fault in negative.violations
            ],
        },
    )

    quarantine = run_quarantine_scenario()
    checks.extend(quarantine["checks"])

    ok = all(item["passed"] for item in checks) and quarantine["ok"]
    return {
        "ok": ok,
        "checks": checks,
        "summary": {
            "safe_ticket_state": final_ticket.state.value if final_ticket else None,
            "remap_duration_ms": remap_outcome.duration_ms,
            "required_cpu_count": remap_outcome.required_cpu_count,
            "ack_count": remap_outcome.ack_count,
            "stale_completions_rejected": manager.stale_completions_rejected,
            "critical_oracle_violations": manager.critical_oracle_violations,
            "quarantined_ranges": manager.ranges_quarantined,
            "memory": usage.as_dict(),
            "legacy_cross_tenant_write_detected": True,
            "quarantine_ok": quarantine["ok"],
        },
        "quarantine": quarantine,
    }


def run_boundary_checks() -> dict[str, Any]:
    checks: list[dict[str, Any]] = []

    accountant = MemoryAccountant(100)
    budget_failure = False
    try:
        accountant.charge(60)
        accountant.charge(50)
    except CapacityExceeded:
        budget_failure = True
    check(checks, "memory-budget-hard-cap", "字节预算超额必须拒绝记账", budget_failure
          and accountant.used_bytes == 60, "60+50 > 100 时第二次 charge 被拒绝",
          {"used_bytes": accountant.used_bytes, "max_bytes": 100})

    ring = BoundedRing[int](3, MemoryAccountant(10_000), record_bytes=10)
    for value in range(10):
        ring.append(value)
    ring_ok = len(ring) == 3 and ring.snapshot() == [7, 8, 9] and ring.evicted == 7
    check(checks, "diagnostic-ring-bounded", "故障/样本环形缓冲必须严格限容并淘汰最旧", ring_ok,
          f"len={len(ring)} evicted={ring.evicted} snapshot={ring.snapshot()}",
          {"len": len(ring), "evicted": ring.evicted, "snapshot": ring.snapshot()})

    map_capacity_error = False
    bounded_map = BoundedMap[str, int](2)
    bounded_map["a"] = 1
    bounded_map["b"] = 2
    try:
        bounded_map["c"] = 3
    except CapacityExceeded:
        map_capacity_error = True
    check(checks, "live-map-hard-cap", "实时协议状态不能因容量满而静默淘汰", map_capacity_error
          and len(bounded_map) == 2, "第三个键触发 CapacityExceeded", {"len": len(bounded_map)})

    limits = ResourceLimits(
        max_vms=4, max_range_records=4, max_cpus=2, max_cpu_states=4,
        max_pending_invalidations=2, max_ticket_ledger=16,
        max_ownership_records=16, max_active_accesses=16,
        max_access_samples=64, max_completion_events=64, max_fault_samples=64,
        max_remap_journal=16, max_scheduled_events=32,
        max_accounted_bytes=4 * 1024 * 1024, ack_timeout_ms=1000,
    )
    manager = TlbRangeCoordinator(limits, cpu_ids=(0, 1))
    manager.install_mapping(vm_id="vm-a", start=0x1000, end=0x2000, page_size=PAGE_4K,
                            owner_tenant="a", frame_id="f-a")
    manager.install_mapping(vm_id="vm-b", start=0x3000, end=0x4000, page_size=PAGE_4K,
                            owner_tenant="b", frame_id="f-b")
    ticket_a = manager.start_remap("vm-a", 0x1000, 0x2000, PAGE_4K)
    ticket_b = manager.start_remap("vm-b", 0x3000, 0x4000, PAGE_4K)
    third_pending_error = False
    try:
        manager.install_mapping(vm_id="vm-c", start=0x5000, end=0x6000, page_size=PAGE_4K,
                                owner_tenant="c", frame_id="f-c")
        manager.start_remap("vm-c", 0x5000, 0x6000, PAGE_4K)
    except CapacityExceeded:
        third_pending_error = True
    check(checks, "pending-range-cap", "待失效范围数量有真实硬上限", third_pending_error
          and len(manager.pending_tickets) == 2
          and ticket_a.state == InvalidationState.PENDING
          and ticket_b.state == InvalidationState.PENDING,
          "max_pending_invalidations=2 时第三个范围无法进入待失效集合",
          {"pending": len(manager.pending_tickets), "limit": limits.max_pending_invalidations})

    fault_manager = TlbRangeCoordinator(
        ResourceLimits(max_fault_samples=8, max_accounted_bytes=1024 * 1024), cpu_ids=(0,)
    )
    for index in range(20):
        fault_manager.record_fault(
            FaultKind.BOUND_EXCEEDED, f"bound {index}", "synthetic",
            evidence={"index": index}, severity="info",
        )
    fault_bound_ok = len(fault_manager.faults) == 8 and fault_manager.faults.evicted >= 12
    check(checks, "fault-sample-cap", "故障样本数量有真实上限", fault_bound_ok,
          f"faults={len(fault_manager.faults)} evicted={fault_manager.faults.evicted}",
          {"count": len(fault_manager.faults), "evicted": fault_manager.faults.evicted})

    cycle_limits = ResourceLimits(
        max_vms=1, max_range_records=4, max_cpus=1, max_cpu_states=2,
        max_pending_invalidations=2, max_ticket_ledger=64,
        max_ownership_records=64, max_active_accesses=64,
        max_access_samples=256, max_completion_events=256, max_fault_samples=256,
        max_remap_journal=64, max_scheduled_events=64,
        max_accounted_bytes=8 * 1024 * 1024, ack_timeout_ms=1000,
    )
    cycler = TlbRangeCoordinator(cycle_limits, cpu_ids=(0,))
    cycler.install_mapping(vm_id="vm-cycle", start=0x1000, end=0x2000, page_size=PAGE_4K,
                           owner_tenant="tenant-cycle", owner_epoch=1, frame_id="cycle-frame")
    cycles = 500
    for index in range(cycles):
        ticket = cycler.start_remap("vm-cycle", 0x1000, 0x2000, PAGE_4K, at_ms=index * 10)
        ack = make_ack(ticket, (0, 1), f"cycle-ack-{index}", index * 10 + 1)
        outcome = cycler.record_completion(ack)
        if not outcome.completed:
            raise AssertionError(f"cycle {index} did not complete: {outcome}")
        cycler.publish_reuse(
            vm_id="vm-cycle", start=0x1000, end=0x2000, new_page_size=PAGE_4K,
            new_tenant="tenant-cycle", at_ms=index * 10 + 2,
        )
    cycle_usage = cycler.usage()
    cycle_errors = cycler.assert_invariants()
    cycle_ok = (
        not cycle_errors and cycle_usage.within_limits()
        and len(cycler.ticket_ledger) == 64
        and len(cycler.remap_journal) == 64
        and len(cycler.access_samples) == 0
        and cycler.remaps_published == cycles
        and cycler.critical_oracle_violations == 0
    )
    check(checks, "repeated-reuse-memory-plateau", "500 次地址复用后环形状态不无限增长", cycle_ok,
          f"published={cycler.remaps_published}, ledger={len(cycler.ticket_ledger)}, "
          f"journal={len(cycler.remap_journal)}, bytes={cycle_usage.accounted_bytes}",
          {"cycles": cycles, "usage": cycle_usage.as_dict(), "errors": cycle_errors})

    passed = all(item["passed"] for item in checks)
    return {"passed": passed, "checks": checks}


def run_chaos_case(seed: int) -> dict[str, Any]:
    rng = random.Random(seed)
    limits = ResourceLimits(
        max_vms=4, max_range_records=16, max_cpus=4, max_cpu_states=8,
        max_pending_invalidations=8, max_ticket_ledger=128,
        max_ownership_records=1536, max_active_accesses=256,
        max_access_samples=1024, max_completion_events=1024, max_fault_samples=1024,
        max_remap_journal=128, max_scheduled_events=256,
        max_accounted_bytes=16 * 1024 * 1024,
        ack_timeout_ms=120.0, remap_deadline_ms=1000.0,
    )
    manager = TlbRangeCoordinator(limits, cpu_ids=(0, 1, 2, 3))
    start = 0x600000
    length = PAGE_2M
    old_page = rng.choice([PAGE_4K, PAGE_2M])
    old_tenant = f"tenant-old-{seed % 3}"
    frame_prefix = f"chaos-main-{seed}"
    if old_page == PAGE_2M:
        old_frame_id = frame_prefix
        old_frame_ids: tuple[str, ...] = ()
    else:
        old_frame_id = ""
        old_frame_ids = tuple(f"{frame_prefix}-4K-{index:04d}" for index in range(length // PAGE_4K))
    old_mapping = manager.install_mapping(
        vm_id="vm-chaos", start=start, end=start + length, page_size=old_page,
        owner_tenant=old_tenant, owner_epoch=1, mapping_epoch=1,
        frame_id=old_frame_id, frame_ids=old_frame_ids, at_ms=0.0,
    )
    normal_mapping = manager.install_mapping(
        vm_id="vm-other", start=0x900000, end=0x901000, page_size=PAGE_4K,
        owner_tenant="tenant-other", owner_epoch=1, frame_id="chaos-other-frame", at_ms=0.0,
    )

    old_accesses = []
    for index in range(rng.randint(0, 4)):
        offset_index = rng.randrange(length // PAGE_4K)
        address = start + offset_index * PAGE_4K + rng.choice([0, 0x10, 0x1000])
        if address >= start + length:
            address = start + (length - PAGE_4K)
        access = manager.start_access(
            cpu_id=rng.randrange(4), address=address,
            kind=rng.choice(list(AccessKind)), mapping=old_mapping,
            at_ms=manager.clock_ms + 1.0 + index,
        )
        old_accesses.append(access)
    manager.advance(rng.uniform(1.0, 12.0))

    ticket = manager.start_remap(
        "vm-chaos", start, start + length, rng.choice([PAGE_4K, PAGE_2M]),
        at_ms=manager.clock_ms + 1.0,
    )
    manager.advance(rng.uniform(1.0, 8.0))

    stale_rejected = 0
    if rng.random() < 0.75:
        stale = make_ack(
            ticket, (rng.randrange(4), rng.randrange(0, 2)), f"chaos-stale-{seed}",
            manager.clock_ms + 1.0,
            ticket_id=f"chaos-old-request-{seed}", fingerprint="stale-generation",
            mapping_epoch=max(0, ticket.mapping_epoch - 1),
            owner_epoch=max(0, ticket.owner_epoch - 1),
        )
        outcome = manager.record_completion(stale)
        stale_rejected += int(not outcome.accepted)

    missing_key: tuple[int, int] | None = None
    fail_closed = rng.random() < 0.28
    if fail_closed:
        missing_key = rng.choice(sorted(ticket.required_cpu_keys))

    offline_cpu = rng.choice(sorted(ticket.required_cpu_keys))[0] if rng.random() < 0.45 else None
    if offline_cpu is not None:
        manager.request_cpu_offline(offline_cpu, at_ms=manager.clock_ms + 1.0)
        manager.advance(1.0)

    remaining_accesses = list(old_accesses)
    held_access = None
    if remaining_accesses and rng.random() < 0.65:
        candidates = [
            access for access in remaining_accesses
            if not (fail_closed and (access.cpu_id, access.cpu_generation) == missing_key)
        ]
        if candidates:
            held_access = rng.choice(candidates)
    held_key = (held_access.cpu_id, held_access.cpu_generation) if held_access else None
    held_ack_seen = False
    acked_keys: set[tuple[int, int]] = set()
    keys = sorted(ticket.required_cpu_keys)
    rng.shuffle(keys)
    for position, key in enumerate(keys):
        if missing_key is not None and key == missing_key:
            continue
        if held_access is not None and key == held_key and held_access in remaining_accesses:
            held = make_ack(ticket, key, f"chaos-held-{seed}-{key[0]}", manager.clock_ms + 1.0)
            held_outcome = manager.record_completion(held)
            held_ack_seen = held_ack_seen or held_outcome.reason == "access_not_drained"
            for blocking in list(remaining_accesses):
                if blocking.cpu_id == key[0] and blocking.cpu_generation == key[1]:
                    manager.complete_access(blocking.access_id, at_ms=manager.clock_ms + 2.0)
                    remaining_accesses.remove(blocking)
            manager.advance(1.0)
        else:
            for blocking in list(remaining_accesses):
                if blocking.cpu_id == key[0] and blocking.cpu_generation == key[1]:
                    manager.complete_access(blocking.access_id, at_ms=manager.clock_ms + 1.0)
                    remaining_accesses.remove(blocking)
            if any(access.cpu_id == key[0] for access in remaining_accesses):
                manager.advance(1.0)

        ack = make_ack(ticket, key, f"chaos-ack-{seed}-{key[0]}-{key[1]}-{position}",
                       manager.clock_ms + 1.0)
        outcome = manager.record_completion(ack)
        if not outcome.accepted:
            raise AssertionError(f"chaos {seed}: valid ack rejected: {outcome}")
        acked_keys.add(key)
        manager.advance(rng.uniform(0.1, 2.0))
        if rng.random() < 0.12:
            duplicate = make_ack(ticket, key, f"chaos-dup-{seed}-{key[0]}-{position}",
                                 manager.clock_ms + 1.0)
            manager.record_completion(duplicate)

    for access in list(remaining_accesses):
        manager.complete_access(access.access_id, at_ms=manager.clock_ms + 1.0)
    remaining_accesses.clear()
    if offline_cpu is not None and manager.cpus[offline_cpu].status == CpuStatus.OFFLINE_DRAINING:
        manager.finish_cpu_offline(offline_cpu, at_ms=manager.clock_ms + 1.0)
        if rng.random() < 0.6:
            manager.online_cpu(offline_cpu, at_ms=manager.clock_ms + 2.0)

    normal_ok = True
    normal_access = manager.start_access(
        cpu_id=0 if manager.cpus[0].status == CpuStatus.ONLINE else 1,
        address=0x900000, kind=AccessKind.READ, mapping=normal_mapping,
        at_ms=manager.clock_ms + 1.0,
    )
    normal_result = manager.complete_access(normal_access.access_id, at_ms=manager.clock_ms + 2.0)
    normal_ok = not normal_result.faults

    branch = "published"
    publish_error = ""
    new_mapping = None
    duration_ms = 0.0
    if fail_closed:
        manager.advance(limits.ack_timeout_ms + 20.0)
        current_ticket = manager.find_ticket(ticket.ticket_id)
        if current_ticket is not None and current_ticket.state != InvalidationState.FAILED_CLOSED:
            manager.check_deadlines()
            current_ticket = manager.find_ticket(ticket.ticket_id)
        if current_ticket is None or current_ticket.state != InvalidationState.FAILED_CLOSED:
            raise AssertionError(f"chaos {seed}: missing ack did not fail closed")
        try:
            manager.publish_reuse(
                vm_id="vm-chaos", start=start, end=start + length,
                new_page_size=rng.choice([PAGE_4K, PAGE_2M]),
                new_tenant=f"tenant-new-{seed % 3}", at_ms=manager.clock_ms + 1.0,
            )
        except ProtocolViolation as exc:
            publish_error = str(exc)
        if "refusing reuse" not in publish_error:
            raise AssertionError(f"chaos {seed}: quarantined range was published")
        branch = "quarantined"
    else:
        current_ticket = manager.find_ticket(ticket.ticket_id)
        if current_ticket is None or current_ticket.state != InvalidationState.COMPLETE:
            raise AssertionError(f"chaos {seed}: all acks sent but ticket incomplete")
        new_page_size = rng.choice([PAGE_4K, PAGE_2M])
        new_mapping, outcome = manager.publish_reuse(
            vm_id="vm-chaos", start=start, end=start + length,
            new_page_size=new_page_size,
            new_tenant=f"tenant-new-{seed % 3}",
            new_mapping_epoch=old_mapping.mapping_epoch + 1 + rng.randint(0, 2),
            new_owner_epoch=old_mapping.owner_epoch + 1 + rng.randint(0, 3),
            at_ms=manager.clock_ms + 1.0,
        )
        duration_ms = outcome.duration_ms
        online_cpus = [cpu_id for cpu_id, cpu in manager.cpus.items()
                       if cpu.status == CpuStatus.ONLINE]
        for index in range(rng.randint(1, 4)):
            cpu_id = rng.choice(online_cpus)
            address = start + rng.randrange(length // PAGE_4K) * PAGE_4K
            access = manager.start_access(
                cpu_id=cpu_id, address=address, kind=rng.choice(list(AccessKind)),
                mapping=new_mapping, at_ms=manager.clock_ms + index,
            )
            result = manager.complete_access(access.access_id, at_ms=manager.clock_ms + index + 1)
            if result.faults:
                raise AssertionError(f"chaos {seed}: new access faults {result.faults}")
        if duration_ms > limits.remap_deadline_ms:
            raise AssertionError(f"chaos {seed}: remap duration {duration_ms} exceeds deadline")

    errors = manager.assert_invariants()
    usage = manager.usage()
    ok = not errors and usage.within_limits() and normal_ok and manager.critical_oracle_violations == 0
    return {
        "seed": seed,
        "ok": ok,
        "branch": branch,
        "old_page_size": old_page,
        "stale_rejected": stale_rejected,
        "held_ack_seen": held_ack_seen,
        "acked_keys": sorted(acked_keys),
        "missing_key": missing_key,
        "offline_cpu": offline_cpu,
        "duration_ms": duration_ms,
        "critical_violations": manager.critical_oracle_violations,
        "fault_kinds": [kind.value for kind in manager.fault_counts],
        "usage": usage.as_dict(),
        "errors": errors,
        "publish_error": publish_error,
    }


def run_chaos_suite(case_count: int = 32) -> dict[str, Any]:
    if case_count <= 0:
        raise ValueError("case_count must be positive")
    results = [run_chaos_case(seed=10_000 + index) for index in range(case_count)]
    passed = sum(1 for result in results if result["ok"])
    return {
        "ok": passed == case_count,
        "case_count": case_count,
        "passed_cases": passed,
        "results": results,
    }
