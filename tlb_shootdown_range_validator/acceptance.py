from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .performance import (
    LoadProfile,
    measure_wallclock_access_path,
    run_slo_benchmark,
)
from .scenarios import run_boundary_checks, run_chaos_suite, run_primary_scenario


DEFAULT_REPORT_PATH = Path("artifacts/tlb-shootdown-range-report.json")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _check(check_id: str, title: str, passed: bool, detail: str,
           evidence: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "id": check_id,
        "title": title,
        "passed": bool(passed),
        "detail": detail,
        "evidence": evidence or {},
    }


def run_acceptance(
    output_path: str | Path | None = str(DEFAULT_REPORT_PATH),
    *,
    quick: bool = False,
) -> dict[str, Any]:
    primary = run_primary_scenario()
    boundary = run_boundary_checks()
    chaos = run_chaos_suite(case_count=4 if quick else 32)
    slo = run_slo_benchmark(
        LoadProfile(
            operations=2_000 if quick else 12_000,
            remap_interval=256 if quick else 512,
        )
    )
    wallclock = measure_wallclock_access_path(
        operations=2_000 if quick else 8_000,
        cpu_count=8,
    )
    slo_gates = slo["slo"]

    checks: list[dict[str, Any]] = []
    checks.append(
        _check(
            "primary-scenario",
            "热迁移、大页拆分、CPU 下线与旧代次完成交错主场景",
            primary["ok"],
            f"checks={sum(item['passed'] for item in primary['checks'])}/{len(primary['checks'])}",
            {"summary": primary["summary"]},
        )
    )
    for item in primary["checks"]:
        checks.append(
            _check(
                f"primary:{item['id']}",
                item["title"],
                item["passed"],
                item["detail"],
                item.get("evidence", {}),
            )
        )

    checks.append(
        _check(
            "resource-bounds",
            "待失效范围、CPU、所有权、访问和故障样本硬上限",
            boundary["passed"],
            f"checks={sum(item['passed'] for item in boundary['checks'])}/{len(boundary['checks'])}",
            boundary,
        )
    )
    for item in boundary["checks"]:
        checks.append(
            _check(
                f"boundary:{item['id']}",
                item["title"],
                item["passed"],
                item["detail"],
                item.get("evidence", {}),
            )
        )

    checks.append(
        _check(
            "chaos-invariants",
            "确定性多内核交错、迟到 ACK、CPU 热插拔和失败封闭",
            chaos["ok"],
            f"{chaos['passed_cases']}/{chaos['case_count']} seeds passed",
            {
                "branches": {
                    branch: sum(result["branch"] == branch for result in chaos["results"])
                    for branch in ("published", "quarantined")
                },
                "held_ack_cases": sum(result["held_ack_seen"] for result in chaos["results"]),
                "stale_rejected": sum(result["stale_rejected"] for result in chaos["results"]),
            },
        )
    )
    for result in chaos["results"]:
        checks.append(
            _check(
                f"chaos:seed-{result['seed']}",
                f"混沌种子 {result['seed']} ({result['branch']})",
                result["ok"],
                f"critical={result['critical_violations']} duration_ms={result['duration_ms']:.3f}",
                {key: value for key, value in result.items() if key != "usage"},
            )
        )

    checks.append(
        _check(
            "remap-deadline",
            "重映射完成时间不超过 1 秒",
            slo_gates["remap_passed"],
            f"modeled={slo['profile']['modeled_remap_duration_ms']:.3f}ms "
            f"limit={slo_gates['remap_deadline_ms']:.0f}ms; "
            f"primary_observed={primary['summary']['remap_duration_ms']:.1f}ms",
            {"slo": slo_gates, "primary_duration_ms": primary["summary"]["remap_duration_ms"]},
        )
    )
    checks.append(
        _check(
            "normal-throughput-slo",
            "正常虚拟机吞吐不低于基线 80%",
            slo_gates["throughput_passed"],
            f"ratio={slo_gates['throughput_ratio']:.4f} minimum={slo_gates['throughput_min_ratio']:.2f}",
            {"baseline": slo["baseline"], "safe": {k: v for k, v in slo["safe"].items() if k != "usage"}},
        )
    )
    checks.append(
        _check(
            "normal-p99-slo",
            "正常请求 P99 增幅不超过 10%",
            slo_gates["p99_passed"],
            f"ratio={slo_gates['p99_ratio']:.4f} maximum={slo_gates['p99_max_ratio']:.2f}",
            {
                "baseline_p99_us": slo["baseline"]["p99_latency_us"],
                "safe_p99_us": slo["safe"]["p99_latency_us"],
            },
        )
    )
    checks.append(
        _check(
            "wallclock-coordinator-probe",
            "真实 Python 协调器访问路径无残留活动和 oracle 违规",
            wallclock["active_accesses_after"] == 0 and wallclock["critical_violations"] == 0,
            f"{wallclock['accesses_per_second']:.0f} access/s, "
            f"{wallclock['ns_per_access']:.1f} ns/access, bytes={wallclock['accounted_bytes']}",
            wallclock,
        )
    )

    ok = (
        primary["ok"]
        and boundary["passed"]
        and chaos["ok"]
        and slo_gates["passed"]
        and wallclock["active_accesses_after"] == 0
        and wallclock["critical_violations"] == 0
    )
    report: dict[str, Any] = {
        "ok": ok,
        "generated_at": utc_now_iso(),
        "version": "0.1.0",
        "mode": "quick" if quick else "full",
        "requirements": {
            "no_old_mapping_effect_before_new_content": True,
            "exact_ticket_and_generation_fencing": True,
            "all_required_cpu_generations_must_ack": True,
            "late_access_must_drain_before_reuse": True,
            "page_size_change_uses_new_geometry_generation": True,
            "address_reuse_uses_new_owner_epoch_and_scrubbed_frames": True,
            "unconfirmed_invalidation_fails_closed": True,
            "remap_deadline_ms": 1000,
            "throughput_min_ratio": 0.80,
            "p99_max_ratio": 1.10,
            "bounded_pending_ranges": True,
            "bounded_cpu_state": True,
            "bounded_page_ownership": True,
            "bounded_fault_samples": True,
            "unaffected_vms_continue": True,
            "legacy_range_only_negative_control_detected": True,
        },
        "passed_checks": sum(1 for item in checks if item["passed"]),
        "total_checks": len(checks),
        "checks": checks,
        "primary": primary,
        "boundary": boundary,
        "chaos": {key: value for key, value in chaos.items() if key != "results"},
        "chaos_results": chaos["results"],
        "performance": slo,
        "wallclock_probe": wallclock,
    }

    if output_path is not None:
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(report, ensure_ascii=False, indent=2, default=str) + "\n",
            encoding="utf-8",
        )
    return report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tlb-shootdown-range-validator",
        description="Validate generation-fenced TLB range shootdown ordering and bounds",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    acceptance = subparsers.add_parser("acceptance", help="run all checks and write JSON report")
    acceptance.add_argument("--output", default=str(DEFAULT_REPORT_PATH))
    acceptance.add_argument("--quick", action="store_true", help="smaller deterministic profile")
    acceptance.add_argument("--strict", action="store_true", help="exit non-zero on failed gates")

    subparsers.add_parser("demo", help="run the primary interleaving scenario")
    subparsers.add_parser("boundary", help="run resource-boundary checks")
    chaos = subparsers.add_parser("chaos", help="run deterministic chaos seeds")
    chaos.add_argument("--cases", type=int, default=32)

    benchmark = subparsers.add_parser("benchmark", help="run deterministic SLO benchmark")
    benchmark.add_argument("--operations", type=int, default=12_000)

    subparsers.add_parser("probe", help="run real coordinator wall-clock probe")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "acceptance":
        report = run_acceptance(args.output, quick=args.quick)
        print(
            f"acceptance ok={report['ok']} "
            f"checks={report['passed_checks']}/{report['total_checks']} "
            f"report={args.output}"
        )
        for item in report["checks"]:
            if item["id"].startswith(("primary:primary-", "boundary:")) or item["id"] in {
                "primary-scenario",
                "resource-bounds",
                "chaos-invariants",
                "remap-deadline",
                "normal-throughput-slo",
                "normal-p99-slo",
                "wallclock-coordinator-probe",
            }:
                status = "PASS" if item["passed"] else "FAIL"
                print(f"[{status}] {item['id']}: {item['detail']}")
        slo = report["performance"]["slo"]
        print(
            "slo "
            f"throughput_ratio={slo['throughput_ratio']:.4f} "
            f"p99_ratio={slo['p99_ratio']:.4f} "
            f"remap_ms={report['performance']['profile']['modeled_remap_duration_ms']:.1f} "
            f"passed={slo['passed']}"
        )
        if args.strict and not report["ok"]:
            return 1
        return 0

    if args.command == "demo":
        result = run_primary_scenario()
        print(json.dumps(result["summary"], ensure_ascii=False, indent=2, default=str))
        for item in result["checks"]:
            status = "PASS" if item["passed"] else "FAIL"
            print(f"[{status}] {item['id']}: {item['detail']}")
        return 0 if result["ok"] else 1

    if args.command == "boundary":
        result = run_boundary_checks()
        print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
        return 0 if result["passed"] else 1

    if args.command == "chaos":
        result = run_chaos_suite(case_count=args.cases)
        print(f"chaos passed={result['passed_cases']}/{result['case_count']}")
        for item in result["results"]:
            if not item["ok"]:
                print(json.dumps(item, ensure_ascii=False, indent=2, default=str))
        return 0 if result["ok"] else 1

    if args.command == "benchmark":
        profile = LoadProfile(operations=args.operations) if args.operations != 12_000 else None
        result = run_slo_benchmark(profile)
        print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
        return 0 if result["slo"]["passed"] else 1

    if args.command == "probe":
        result = measure_wallclock_access_path()
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result["critical_violations"] == 0 and result["active_accesses_after"] == 0 else 1

    return 2
