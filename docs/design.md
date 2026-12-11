# TLB Range Shootdown Validator Design

## 1. Threat model

The validator models a virtual-memory range whose translation changes while
three operations interleave:

- VM live migration transfers or reassigns physical ownership.
- A huge page is split from 2 MiB to 4 KiB pages.
- A CPU goes offline and later comes back online, changing its execution
  generation.

The unsafe implementation correlates shootdown completions by virtual-address
range only. An event from an older request or CPU incarnation can therefore
be counted for the current range. The coordinator publishes the new mapping
before every CPU has flushed its old TLB and drained in-flight accesses. A
late write from another CPU then uses the old translation to reach a physical
frame already assigned to a new tenant. The guest receives no explicit error;
the corruption is observed only by an independent memory oracle.

The project contains both sides of this experiment:

- `LegacyRangeShootdown` is the deliberate range-only negative control.
- `TlbRangeCoordinator` is the safe, fail-closed protocol under test.

## 2. Identity and generations

Every installed translation has an immutable fingerprint:

```text
<vm_id>:[<start>,<end>):map=<mapping_epoch>:ps=<page_size>:owner=<owner_epoch>
```

The fields have distinct meanings:

- `RangeKey(vm_id, start, end)` identifies the virtual range for one VM.
- `mapping_epoch` advances whenever the installed translation generation is
  replaced.
- `page_size` is the geometry of that translation (`4K`, `2M`, or `1G`).
- `owner_epoch` identifies the physical ownership generation, independent of
  the virtual mapping generation.
- `content_epoch` identifies delivered content.
- `(cpu_id, cpu_generation)` identifies a CPU execution incarnation. CPU
  offline drain keeps the current generation; bringing a CPU back online
  increments it.
- `ticket_id` and `sequence` identify one exact invalidation request.

A completion must match all of these fields. Matching only `(vm_id, start,
end)` is rejected by the safe coordinator and preserved only in the legacy
negative control.

## 3. Safe state machine

### 3.1 Initial mapping

`install_mapping` validates page size and endpoint alignment, creates a
`MappingDescriptor`, and creates or assigns bounded `FrameOwnership` records.
A 2 MiB mapping can use one huge-frame id; a 4 KiB split representation stores
512 child frame ids.

### 3.2 Revoke and issue shootdown

`start_remap` requires the current mapping to be runnable and rejects a
second pending ticket for the same range. It:

1. Marks the old mapping `REVOKING`.
2. Captures the exact old fingerprint, page size, and owner epoch.
3. Builds `required_cpu_keys` from CPUs that are online or offline-draining.
4. Creates a pending `InvalidationTicket` with a deadline.

A fully offline and quiescent CPU is not required for a new ticket because its
drain and TLB shutdown were completed during the offline transition. A CPU
that goes offline while a ticket is pending remains represented by the exact
old `(cpu_id, generation)` key already captured.

### 3.3 Completion validation

`record_completion` applies the following order:

1. Store the bounded completion sample.
2. Resolve the ticket from the pending map or bounded ledger.
3. Reject events for unknown, already failed-closed, or unrelated tickets.
4. Compare the complete fingerprint and all generation/geometry fields.
5. Reject a CPU key outside the ticket's required set.
6. Check coordinator-tracked active accesses for the same CPU generation and
   old fingerprint. A positive drain result or an undrained event is held.
7. Record the ack under its exact CPU key. Duplicate acks are idempotent.
8. Complete the ticket only when `missing_cpu_keys` is empty.

The last step is a set equality/coverage condition, not a boolean latch from
the first completion. Thus a completion from CPU 0 cannot mask CPU 1's late
write or a missing CPU 2 ack.

### 3.4 Access drain

`start_access` captures the mapping generation and resolves the physical frame
through the mapping geometry. The access is inserted into the active map and
the CPU's active-access set. `complete_access` removes both trackers, stores a
bounded sample, and runs `inspect_completed_access`.

The oracle compares the access's captured effective owner with the current
`FrameOwnership` and checks whether an older mapping completed after a newer
mapping was published. A cross-tenant write produces
`CROSS_TENANT_WRITE`; an old-generation read or stale geometry produces the
corresponding fault kind.

In the safe primary sequence, the late write completes while the old owner
still owns the frame and before reuse publication. Therefore the oracle has no
critical fault.

### 3.5 Reuse and publication gate

`publish_reuse` is the only path that installs a new runnable mapping for a
reused range. It requires:

- the old mapping state to be `INVALIDATED`;
- the referenced ticket to exist in the ledger and be `COMPLETE`;
- the ticket fingerprint to equal the old mapping fingerprint.

It then advances mapping and owner generations according to the scenario or
caller, assigns new `FrameOwnership` records, scrubs/retires old geometry
state, delivers new content epochs, and publishes the new mapping. A
quarantined range raises `ProtocolViolation`.

This enforces the central ordering:

```text
revoke old translation
  -> exact per-CPU shootdown/drain
  -> ticket complete
  -> retire/reassign old page state
  -> deliver new tenant content
  -> publish new mapping
```

No old-mapping effect may occur after the publication gate because reuse and
publication are unreachable until the barrier is complete.

### 3.6 Failure closure

`check_deadlines` runs on explicit checks and coordinator advances. If a
ticket reaches its deadline with missing CPU keys, `fail_closed_ticket`:

- marks the ticket `FAILED_CLOSED`;
- marks the mapping and its frames `QUARANTINED`;
- records `UNCONFIRMED_REMAP`;
- moves the ticket to the bounded ledger;
- increments the quarantine counter.

A later ack is recorded as `STALE_COMPLETION_MASKED` and does not revive the
range. This satisfies the requirement to explicitly stop affected pages when
invalidation completion cannot be confirmed rather than silently continuing.

## 4. CPU hotplug interleaving

CPU state is modeled as:

```text
ONLINE -> OFFLINE_DRAINING -> OFFLINE -> ONLINE (generation + 1)
```

`request_cpu_offline` moves an online CPU to draining without erasing the
generation captured by an existing ticket. `finish_cpu_offline` refuses while
the CPU has active accesses. `online_cpu` increments the generation and makes
the CPU part of future tickets under a new key.

The primary scenario exercises CPU 2 offline during the pending barrier, its
old-generation ack, drain completion, offline finish, and later online
generation change. Chaos seeds randomly interleave these transitions with
acks and access completion.

## 5. Page-size and ownership isolation

For the primary 2 MiB to 4 KiB transition:

- The invalidation ticket remains bound to `page_size=2M`,
  `mapping_epoch=1`, and `owner_epoch=1`.
- Publication creates a new mapping with `page_size=4K`,
  `mapping_epoch=2`, and caller-supplied `owner_epoch=3`.
- The old huge frame is marked `RETIRED`.
- Exactly `2 MiB / 4 KiB = 512` child frames are created or reassigned.
- Every child has the new tenant, new owner epoch, 4 KiB geometry, and
  scrubbed flag.

Address reuse therefore does not carry the old owner epoch or huge-page state
into the new tenant's mapping. The distinct request, geometry, and owner
generations are asserted directly.

## 6. Independent oracle and negative control

The oracle does not trust coordinator completion counters. It inspects a
completed access against:

- the current physical frame owner and epoch;
- the current mapping epoch, page size, and publication time.

The legacy control runs the same broad interleaving with range-only completion
and immediate publication. Its stale event has ticket
`legacy-shootdown-generation-0`, CPU generation `0`, and fingerprint epoch `0`.
The naive coordinator accepts it by range, publishes `tenant-destination` at
epoch 4 with 4 KiB geometry, and the retained late write is detected as
`CROSS_TENANT_WRITE`. The acceptance suite requires this negative control to
be detected, proving that the oracle and assertions would catch the original
failure.

## 7. Bounded memory

All long-lived state is allocated through bounded containers or explicit rings:

| State | Limit field | Default/full profile bound | Behavior at capacity |
|---|---|---:|---|
| VMs | `max_vms` | 8 | hard error |
| Range mappings | `max_range_records` | 256 | hard error |
| CPUs | `max_cpus` / `max_cpu_states` | 16 / 64 | hard error |
| Pending invalidations | `max_pending_invalidations` | 64 | hard error |
| Ticket ledger | `max_ticket_ledger` | 2048 | ring eviction for history |
| Page ownership | `max_ownership_records` | 4096 | hard error |
| Active accesses | `max_active_accesses` | 4096 | hard error |
| Access samples | `max_access_samples` | 8192 | oldest evicted |
| Completion events | `max_completion_events` | 4096 | oldest evicted |
| Fault samples | `max_fault_samples` | 4096 | oldest evicted |
| Remap journal | `max_remap_journal` | 2048 | oldest evicted |
| Scheduled events | `max_scheduled_events` | 16384 | hard error |
| Accounted bytes | `max_accounted_bytes` | 64 MiB | hard error |

`MemoryAccountant` charges conservative per-record bytes and refunds map/queue
removals. Rings refund the evicted record before inserting the replacement.
The 500-cycle reuse boundary test uses small ring capacities and verifies that
counts remain at caps and the coordinator has no invariants or oracle
violations after repeated reuse. The wall-clock probe also reports
`process_max_rss_kib` as a host-level observation.

## 8. Performance methodology

The SLO model uses deterministic seeded service samples and per-CPU serial
queue makespans:

- Baseline normal request path includes minimal mapping bookkeeping.
- Safe path adds generation/fingerprint validation and amortized range
  shootdown cost.
- Every `remap_interval` requests runs a real coordinator remap cycle with all
  CPU acks; its measured Python wall time is reported separately.
- A conservative control-plane scheduling cost is added to the modeled safe
  makespan.

The full profile uses 12,000 requests across 8 CPUs and 23 remap cycles. Current
observed gates are:

- throughput ratio `safe/baseline ≈ 0.917` (`>= 0.80`);
- P99 ratio `safe/baseline ≈ 1.021` (`<= 1.10`);
- primary logical remap duration `12 ms`;
- conservative modeled remap duration `10.5 ms` (`<= 1000 ms`).

These are simulator/model results plus local Python probe measurements, not
claims about a specific production hypervisor. The thresholds and deterministic
inputs keep the test suite stable on a loaded shared machine.

## 9. Requirement traceability

| Requirement | Implementation | Verification |
|---|---|---|
| Old mapping reads/writes cannot affect new content before delivery | Publication gate after ticket completion and content delivery | `test_late_write_holds_cpu_ack_until_drained`, primary late-write check |
| Old completion cannot mask other CPUs | Exact required CPU-key set and per-key ack map | `test_stale_and_mismatched_completions...`, primary aggregation check, chaos |
| Page-size change cannot carry old state | New geometry/frame ids, old huge frame retired, child frames reassigned/scrubbed | `test_huge_split...`, primary geometry check |
| Address reuse cannot carry old owner | New owner epoch and `FrameOwnership` replacement | Primary epoch isolation and new-tenant access check |
| Unconfirmed completion must stop pages | Deadline quarantine and publish refusal | `test_missing_cpu_ack...`, quarantine scenario, 12/32 chaos quarantine branches |
| Remap under 1 second | Logical timestamps and SLO deadline field | Primary `duration_ms`, chaos max duration, acceptance remap check |
| Throughput at least 80% | Deterministic SLO benchmark | `test_default_slo_gates...`, acceptance throughput check |
| P99 increase at most 10% | Percentile ratio gate | Performance tests and acceptance P99 check |
| Bounded pending ranges/CPU/ownership/fault memory | `ResourceLimits`, `MemoryAccountant`, bounded containers | `test_bounded.py`, boundary checks, 500-cycle plateau |
| Unaffected VMs continue | Separate `vm-normal`/`vm-ok` workloads | Primary and quarantine checks, chaos normal access |
| Guest-visible silent corruption must be caught | Independent oracle and legacy negative control | `test_legacy_range_only_control...`, primary negative-control check |

## 10. Verification entry points

```bash
./run_checks.sh
python3 -m unittest discover -s tests -v
python3 -m tlb_shootdown_range_validator acceptance --strict
python3 -m tlb_shootdown_range_validator chaos --cases 32
```

The strict acceptance report is
`artifacts/tlb-shootdown-range-report.json`.
