# AGENTS.md

Zero-dependency Python (>=3.10) deterministic validator for generation-fenced
TLB range shootdown during VM live migration, huge-page splitting, CPU
hotplug, and address/owner reuse. It models protocol ordering and memory
effects; it does not drive a real hypervisor.

## Verification

- `./run_checks.sh` runs compile checks, the full `unittest` suite, and the
  strict full acceptance report at
  `artifacts/tlb-shootdown-range-report.json`.
- `python3 -m unittest discover -s tests -v` runs the focused regression
  suite.
- `python3 -m tlb_shootdown_range_validator acceptance --quick --strict`
  runs the smaller deterministic profile.
- `python3 -m tlb_shootdown_range_validator demo` prints the primary
  interleaving scenario.
- `python3 -m tlb_shootdown_range_validator chaos --cases 32` runs seeded
  chaos cases.

## Invariants to preserve

- A completion is valid only for the exact `(ticket_id, range, mapping_epoch,
  page_size, owner_epoch, cpu_id, cpu_generation)` fingerprint. Range-only
  matching is the deliberate legacy negative control in `legacy.py`.
- A ticket completes only after every required CPU generation has acked and
  every matching old-generation access has drained. One CPU/old event must
  never mask missing acks on other CPUs.
- CPU offline is a generation/drain transition: an offline-draining CPU
  remains in the required set until its accesses and range ack are handled;
  online increments the CPU incarnation generation.
- Page-size changes and address reuse create new geometry/mapping/owner
  generations. Split 2 MiB ranges create bounded 4 KiB frame records; old
  huge-frame state is retired and new frames are reassigned/scrubbed.
- If completion cannot be confirmed by the deadline, the range and its frames
  are quarantined and `publish_reuse` must refuse. Late acks after quarantine
  are recorded but cannot revive the range.
- All long-lived collections use hard entry/byte bounds: pending ranges,
  CPU state, ownership records, active accesses, completion/fault samples,
  ticket/remap journals, and scheduled events. Diagnostic rings may evict
  oldest samples; live protocol maps must raise instead of evicting state.
- The safe acceptance gates are remap duration `<= 1000 ms`, modeled normal
  throughput ratio `>= 0.80`, and P99 ratio `<= 1.10`. Keep thresholds
  achievable with margin on a loaded shared machine; prefer deterministic
  modeled SLOs and medians over flaky single host timings.
- New protocol behavior needs a `unittest` case and, where relevant, a
  deterministic chaos seed or acceptance check. Keep the package stdlib-only.
