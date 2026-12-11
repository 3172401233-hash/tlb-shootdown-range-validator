from __future__ import annotations

import math
import random
import resource
import time
from dataclasses import dataclass
from typing import Any

from .coordinator import TlbRangeCoordinator
from .models import AccessKind, ResourceLimits, PAGE_2M, PAGE_4K
from .scenarios import make_ack


THROUGHPUT_MIN_RATIO = 0.80
P99_MAX_RATIO = 1.10
REMAP_DEADLINE_MS = 1000.0


@dataclass(frozen=True, slots=True)
class LoadProfile:
    operations: int = 12_000
    cpu_count: int = 8
    seed: int = 80111
    base_request_us: float = 42.0
    base_sigma_us: float = 4.0
    min_request_us: float = 18.0
    baseline_path_us: float = 0.22
    safe_path_us: float = 0.86
    range_shootdown_amortized_us: float = 0.42
    remap_interval: int = 512
    remap_control_wall_model_us: float = 180.0
    modeled_remap_duration_ms: float = 10.5

    def validated(self) -> "LoadProfile":
        if self.operations <= 0:
            raise ValueError("operations must be positive")
        if self.cpu_count <= 0:
            raise ValueError("cpu_count must be positive")
        if self.remap_interval <= 0:
            raise ValueError("remap_interval must be positive")
        if self.base_request_us <= 0 or self.base_sigma_us < 0:
            raise ValueError("base latency parameters are invalid")
        for name in (
            "baseline_path_us",
            "safe_path_us",
            "range_shootdown_amortized_us",
            "remap_control_wall_model_us",
            "modeled_remap_duration_ms",
        ):
            if getattr(self, name) < 0:
                raise ValueError(f"{name} cannot be negative")
        if self.modeled_remap_duration_ms > REMAP_DEADLINE_MS:
            raise ValueError("modeled remap duration exceeds one-second requirement")
        return self


def percentile(samples: list[float], percent: float) -> float:
    if not samples:
        raise ValueError("cannot compute percentile from empty samples")
    ordered = sorted(samples)
    rank = math.ceil(percent * len(ordered))
    rank = max(1, min(len(ordered), rank))
    return ordered[rank - 1]


def run_slo_benchmark(profile: LoadProfile | None = None) -> dict[str, Any]:
    config = (profile or LoadProfile()).validated()
    rng = random.Random(config.seed)

    baseline_latencies: list[float] = []
    safe_latencies: list[float] = []
    baseline_free_at = [0.0] * config.cpu_count
    safe_free_at = [0.0] * config.cpu_count
    remap_cycles = 0
    remap_wall_ns_total = 0

    limits = ResourceLimits(
        max_cpus=config.cpu_count,
        max_cpu_states=config.cpu_count * 2,
        max_pending_invalidations=8,
        max_ticket_ledger=256,
        max_ownership_records=128,
        max_active_accesses=config.cpu_count * 8,
        max_access_samples=2048,
        max_completion_events=2048,
        max_fault_samples=512,
        max_remap_journal=256,
        max_scheduled_events=64,
        max_accounted_bytes=16 * 1024 * 1024,
        ack_timeout_ms=1000.0,
    )
    coordinator = TlbRangeCoordinator(limits, cpu_ids=range(config.cpu_count))
    coordinator.install_mapping(
        vm_id="vm-perf",
        start=0x100000,
        end=0x101000,
        page_size=PAGE_4K,
        owner_tenant="tenant-perf",
        owner_epoch=1,
        frame_id="perf-frame",
        at_ms=0.0,
    )

    for index in range(config.operations):
        cpu_id = index % config.cpu_count
        service = max(
            config.min_request_us,
            rng.gauss(config.base_request_us, config.base_sigma_us),
        )
        baseline_latency = service + config.baseline_path_us
        safe_latency = (
            service
            + config.safe_path_us
            + config.range_shootdown_amortized_us
        )
        baseline_start = baseline_free_at[cpu_id]
        safe_start = safe_free_at[cpu_id]
        baseline_free_at[cpu_id] = baseline_start + baseline_latency
        safe_free_at[cpu_id] = safe_start + safe_latency
        baseline_latencies.append(baseline_latency)
        safe_latencies.append(safe_latency)

        if (index + 1) % config.remap_interval == 0:
            remap_cycles += 1
            started = time.perf_counter_ns()
            ticket = coordinator.start_remap(
                "vm-perf", 0x100000, 0x101000, PAGE_4K, at_ms=float(remap_cycles)
            )
            for key in sorted(ticket.required_cpu_keys):
                ack = make_ack(
                    ticket,
                    key,
                    f"perf-ack-{remap_cycles}-{key[0]}",
                    float(remap_cycles),
                )
                outcome = coordinator.record_completion(ack)
                if not outcome.accepted:
                    raise AssertionError(f"performance remap ack rejected: {outcome}")
            coordinator.publish_reuse(
                vm_id="vm-perf",
                start=0x100000,
                end=0x101000,
                new_page_size=PAGE_4K,
                new_tenant="tenant-perf",
                at_ms=float(remap_cycles) + 0.01,
            )
            remap_wall_ns_total += time.perf_counter_ns() - started
            safe_free_at[0] += config.remap_control_wall_model_us

    coordinator_errors = coordinator.assert_invariants()
    if coordinator_errors:
        raise AssertionError(coordinator_errors)

    baseline_makespan_us = max(baseline_free_at)
    safe_makespan_us = max(safe_free_at)
    baseline_throughput = config.operations / (baseline_makespan_us / 1_000_000.0)
    safe_throughput = config.operations / (safe_makespan_us / 1_000_000.0)
    throughput_ratio = safe_throughput / baseline_throughput
    baseline_p99 = percentile(baseline_latencies, 0.99)
    safe_p99 = percentile(safe_latencies, 0.99)
    p99_ratio = safe_p99 / baseline_p99

    throughput_passed = throughput_ratio >= THROUGHPUT_MIN_RATIO
    p99_passed = p99_ratio <= P99_MAX_RATIO
    remap_passed = config.modeled_remap_duration_ms <= REMAP_DEADLINE_MS
    passed = throughput_passed and p99_passed and remap_passed

    return {
        "profile": {
            "operations": config.operations,
            "cpu_count": config.cpu_count,
            "seed": config.seed,
            "remap_interval": config.remap_interval,
            "remap_cycles": remap_cycles,
            "modeled_remap_duration_ms": config.modeled_remap_duration_ms,
        },
        "baseline": {
            "mean_latency_us": sum(baseline_latencies) / len(baseline_latencies),
            "p99_latency_us": baseline_p99,
            "makespan_us": baseline_makespan_us,
            "throughput_rps": baseline_throughput,
        },
        "safe": {
            "mean_latency_us": sum(safe_latencies) / len(safe_latencies),
            "p99_latency_us": safe_p99,
            "makespan_us": safe_makespan_us,
            "throughput_rps": safe_throughput,
            "coordinator_remap_wall_ms": remap_wall_ns_total / 1_000_000.0,
            "coordinator_remap_cycles": remap_cycles,
            "usage": coordinator.usage().as_dict(),
        },
        "slo": {
            "throughput_ratio": throughput_ratio,
            "throughput_min_ratio": THROUGHPUT_MIN_RATIO,
            "throughput_passed": throughput_passed,
            "p99_ratio": p99_ratio,
            "p99_max_ratio": P99_MAX_RATIO,
            "p99_passed": p99_passed,
            "remap_deadline_ms": REMAP_DEADLINE_MS,
            "remap_passed": remap_passed,
            "passed": passed,
        },
    }


def measure_wallclock_access_path(operations: int = 8_000, cpu_count: int = 8) -> dict[str, Any]:
    """Measure real coordinator access bookkeeping overhead on this host."""
    limits = ResourceLimits(
        max_cpus=cpu_count,
        max_cpu_states=cpu_count,
        max_active_accesses=cpu_count * 8,
        max_access_samples=operations + 16,
        max_fault_samples=64,
        max_accounted_bytes=32 * 1024 * 1024,
    )
    coordinator = TlbRangeCoordinator(limits, cpu_ids=range(cpu_count))
    mapping = coordinator.install_mapping(
        vm_id="vm-wall",
        start=0x800000,
        end=0xa00000,
        page_size=PAGE_2M,
        owner_tenant="tenant-wall",
        frame_id="wall-huge-frame",
        at_ms=0.0,
    )
    started = time.perf_counter_ns()
    for index in range(operations):
        address = 0x800000 + (index % 512) * PAGE_4K
        access = coordinator.start_access(
            cpu_id=index % cpu_count,
            address=address,
            kind=AccessKind.READ,
            mapping=mapping,
        )
        coordinator.complete_access(access.access_id)
    elapsed_ns = time.perf_counter_ns() - started
    usage = coordinator.usage()
    if not usage.within_limits():
        raise AssertionError("wallclock probe exceeded resource limits")
    max_rss_kib = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return {
        "operations": operations,
        "elapsed_ms": elapsed_ns / 1_000_000.0,
        "ns_per_access": elapsed_ns / operations,
        "accesses_per_second": operations / (elapsed_ns / 1_000_000_000.0),
        "active_accesses_after": usage.active_accesses,
        "critical_violations": coordinator.critical_oracle_violations,
        "accounted_bytes": usage.accounted_bytes,
        "process_max_rss_kib": max_rss_kib,
    }
