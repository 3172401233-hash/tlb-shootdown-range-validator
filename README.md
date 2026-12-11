# tlb-shootdown-range-validator

Generation-fenced TLB range shootdown validator for interleaved VM live
migration, huge-page splitting, CPU offline, and address-range reuse.

The project is a deterministic, Python-standard-library-only executable model
and acceptance suite. It reproduces the dangerous ordering from the task,
implements a fail-closed coordinator that prevents it, and checks the
correctness, isolation, latency, throughput, and bounded-memory claims with
unit tests, seeded chaos cases, and a JSON acceptance report.

This is not a kernel driver or a hypervisor benchmark. It makes the exact
protocol ordering and generation checks executable so that regressions can be
reproduced without real virtualization hardware.

## Problem covered

The unsafe sequence is:

1. A 2 MiB mapping for a migrating VM is split toward 4 KiB pages while the
   address range is later reused by a new tenant.
2. A CPU still has a cached old TLB translation and an in-flight write.
3. A completion event from an older invalidation/mapping generation is matched
   by address range alone and is treated as completion of the current range
   shootdown.
4. The new mapping and new owner start before every CPU generation has
   acknowledged and drained.
5. A late old-generation write reaches a physical frame now owned by the new
   tenant. The guest sees no explicit error because the corruption is silent.

The safe protocol binds every completion to the exact invalidation ticket,
address range, mapping epoch, page size, owner epoch, CPU id, and CPU
generation. A ticket completes only when all required CPU generations have
acked and all matching old accesses have drained. If completion cannot be
confirmed, the affected range and frames are quarantined and reuse is refused.

## Run

```bash
./run_checks.sh
```

This runs compilation, all `unittest` cases, and the strict full acceptance
profile. The report is written to
`artifacts/tlb-shootdown-range-report.json`.

Common commands:

```bash
python3 -m unittest discover -s tests -v
python3 -m tlb_shootdown_range_validator acceptance --strict
python3 -m tlb_shootdown_range_validator acceptance --quick --strict
python3 -m tlb_shootdown_range_validator demo
python3 -m tlb_shootdown_range_validator boundary
python3 -m tlb_shootdown_range_validator chaos --cases 32
python3 -m tlb_shootdown_range_validator benchmark --operations 12000
python3 -m tlb_shootdown_range_validator probe
```

The full acceptance currently reports 57/57 checks passing. The deterministic
SLO profile measures a throughput ratio around `0.917` against baseline and a
P99 ratio around `1.021`; the gates are `>= 0.80` and `<= 1.10`. The primary
logical remap sequence completes in `12 ms`; the conservative modeled worst
case is `10.5 ms`, both below the `1000 ms` limit.

## Layout

- `tlb_shootdown_range_validator/models.py` — ranges, epochs, CPU state,
  tickets, acks, accesses, ownership, faults, and resource limits.
- `tlb_shootdown_range_validator/bounded.py` — hard-cap maps, rings, queues,
  and byte accounting.
- `tlb_shootdown_range_validator/coordinator.py` — safe shootdown state
  machine, generation validation, drain tracking, timeout quarantine, and
  reuse publication gate.
- `tlb_shootdown_range_validator/oracle.py` — independent memory-effect oracle
  that detects cross-owner/cross-generation access.
- `tlb_shootdown_range_validator/legacy.py` — deliberate range-only buggy
  negative control that reproduces the silent cross-tenant write.
- `tlb_shootdown_range_validator/scenarios.py` — primary interleaving
  scenario, boundary checks, and deterministic chaos suite.
- `tlb_shootdown_range_validator/performance.py` — deterministic throughput
  and P99 SLO model plus a real Python coordinator probe.
- `tlb_shootdown_range_validator/acceptance.py` — checks, JSON report, and CLI.
- `tests/` — focused protocol, bounds, scenario, performance, and CLI tests.
- `docs/design.md` — protocol proof, invariant argument, and requirements
  traceability matrix.

## Acceptance guarantees

- Old-generation completion cannot satisfy a current ticket by range equality.
- One CPU ack cannot mask missing or undrained state on another CPU.
- A late write drains while the old owner still owns the frame; reuse happens
  only after the exact barrier completes.
- 2 MiB-to-4 KiB splitting creates 512 bounded frame records, retires the old
  huge-frame state, and assigns/scrubbs new owner-epoch frames.
- Missing, stale, or late acknowledgements cause fail-closed quarantine;
  quarantined ranges cannot be republished.
- An unaffected VM continues normal reads/writes during quarantine and chaos.
- Pending ranges, CPU states, ownership records, active accesses, completion
  events, fault samples, and journals all have count and byte limits.
- 32 deterministic chaos seeds pass, including successful reuse and expected
  quarantine branches.

## Requirements

- Python 3.10 or newer
- No third-party packages
