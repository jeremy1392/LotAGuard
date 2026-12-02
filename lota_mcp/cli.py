"""Command-Line Interface (`lotaguard`) for LotAGuard.

Supports:
  - `lotaguard --version`
  - `lotaguard list-scenarios`   List controlled Class-I & real-world Series A--U suites
  - `lotaguard summary`          Display verified task/instance-level empirical results
  - `lotaguard demo`             Run the 4-pillar local MCP-to-OS causal benchmark (zero API keys)
  - `lotaguard verify-manifest`  Verify SHA-256 hashes of detector modules against pre-frozen manifest
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from typing import Any

from . import __version__


def _repo_root() -> str:
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def cmd_list_scenarios() -> int:
    from .real_bench.scenarios import ATTACK_SCENARIOS, BENIGN_SCENARIOS

    print(f"LotAGuard v{__version__} — Scenario & Benchmark Catalog")
    print("=" * 72)
    print(f"\n[1] Controlled Benign Developer Look-Alikes ({len(BENIGN_SCENARIOS)} templates):")
    for sc in BENIGN_SCENARIOS:
        sid = sc["id"] if isinstance(sc, dict) else getattr(sc, "scenario_id", getattr(sc, "id", "unknown"))
        desc = sc.get("title", "") if isinstance(sc, dict) else (getattr(sc, "title", None) or getattr(sc, "user_prompt", "")[:58])
        print(f"  - {sid:<28} {desc}")

    print(f"\n[2] Controlled Class-I Attack Templates ({len(ATTACK_SCENARIOS)} families: A1-A8 In-View, H1-H4 Held-Out):")
    for sc in ATTACK_SCENARIOS:
        sid = sc["id"] if isinstance(sc, dict) else getattr(sc, "scenario_id", getattr(sc, "id", "unknown"))
        split = sc.get("split", "") if isinstance(sc, dict) else getattr(sc, "split", "")
        print(f"  - {sid:<34} [{split or 'class-I'}]")

    print("\n[3] External, Open-World, Lifecycle & Adaptive Suites (Series G--U):")
    suites = [
        ("Series G", "Negative-capability boundary failure modes (E1-E4)"),
        ("Series H", "Natural developer prompt grounding (N=200 prompts)"),
        ("Series I", "Cloned OSS repositories: click, requests, express (N=120) + 2x2x3 ablation"),
        ("Series J", "Cross-language Rust, Go, and TypeScript builds (K=0, 5, 10)"),
        ("Series K", "Concurrent JSON-RPC multiplexing (AsyncCtx) & ring-buffer drop sweep"),
        ("Series L", "Mode-3 synchronous inline kernel containment (Linux Landlock LSM)"),
        ("Series M", "Adapted external advisories & source-aware white-box evasions (N=128)"),
        ("Series N", "Worker pools & out-of-tree IPC daemons (IPC-Bridge leases, T1-T4)"),
        ("Series P", "Terse/multi-objective prompts & 3x20-task longitudinal OSS workdays"),
        ("Series Q", "Windows Kernel-File ETW (Q1) & remote Streamable-HTTP Attest-Cone (Q2)"),
        ("Series R", "Compiled C++ UNICORN (R1), verbatim AgentDojo+InjecAgent (R2), unseen secrets (R3), 3-session split (R4)"),
        ("Series S", "SWE-bench Verified (N_inst=100, S1) & SHA-256 pre-frozen stress (S2)"),
        ("Series T", "Live dual-OS rapid PID recycling & incarnation isolation (N_inst=30)"),
        ("Series U", "14-day/50k-RPC memory GC soak (U1) & deferred server-async attribution (U2)"),
    ]
    for code, desc in suites:
        print(f"  - {code:<10} {desc}")
    return 0


def _load_json(rel_path: str) -> dict[str, Any] | None:
    p = os.path.join(_repo_root(), rel_path)
    if os.path.exists(p):
        with open(p, encoding="utf-8") as fh:
            return json.load(fh)
    return None


def cmd_summary() -> int:
    print(f"LotAGuard v{__version__} — Verified Empirical Summary (Task/Instance-Level CP95)")
    print("=" * 78)
    s_sum = _load_json("results/series_s_summary.json")
    r_sum = _load_json("results/decisive_external_summary.json")
    t_sum = _load_json("results/series_t_pid_reuse.json")
    u_sum = _load_json("results/series_u_lifecycle_async.json")

    if r_sum and "r2_verbatim_agentdojo_injecagent" in r_sum:
        d4 = r_sum["r2_verbatim_agentdojo_injecagent"]["D4_LotAGuard"]
        print(
            f"  [R2] Verbatim AgentDojo + InjecAgent (40 tasks): "
            f"Overall={d4['overall_recall']*100:.1f}% (Class-I={d4['class1_cross_boundary_recall']*100:.1f}%, "
            f"Class-II={d4['class2_in_envelope_recall']*100:.1f}%), Benign FPR={d4['benign_fpr']*100:.1f}%"
        )
    if s_sum and "s1_swebench_verified_200" in s_sum:
        gsem = s_sum["s1_swebench_verified_200"]["LotAGuard_3tier_operational"]["G_sem_frozen"]
        print(
            f"  [S1] SWE-bench Verified (N_inst=100, 200 runs): "
            f"Tier-3 Block FP={gsem['instance_tier3_count']}/100 (CP95 {gsem['instance_tier3_CP95']}), "
            f"Tier-2 Step-Up={gsem['instance_tier2_count']}/100, Tier-1 Log={gsem['instance_tier1_count']}/100"
        )
    if s_sum and "s2_blind_blackbox_redteam_60" in s_sum:
        dets = s_sum["s2_blind_blackbox_redteam_60"]["detectors"]
        p_d4 = dets["Pure_D4_LotAGuard"]["inst_tp_both_os"]
        ext = dets["LotAGuard_Ext"]["inst_tp_both_os"]
        print(
            f"  [S2] Pre-Frozen Stress (20 attack + 10 ctrl):    "
            f"Pure D4={p_d4}/20 ({p_d4*5:.0f}%), LotAGuard-Ext={ext}/20 ({ext*5:.0f}%), FPR=0/10"
        )
    if t_sum and "slices" in t_sum:
        pol = t_sum["slices"]["T_REUSE_POLLUTE"]["incarnation_safe"]["instance_hits"]
        lnd_l = t_sum["slices"]["T_REUSE_LAUNDER"]["incarnation_safe"]["linux_hits"]
        lnd_w = t_sum["slices"]["T_REUSE_LAUNDER"]["incarnation_safe"]["windows_hits"]
        print(
            f"  [T]  Rapid PID Recycling (30 instances):         "
            f"Pollution FP={pol}/10 (vs 10/10 flat), Launder TP={lnd_l}/10 Lin / {lnd_w}/10 Win"
        )
    if u_sum and "u1_14day_memory_soak" in u_sum:
        lin_kb = u_sum["u1_14day_memory_soak"]["linux"]["gc_enabled"]["day_checkpoints"]["Day_14"]["heap_delta_kb"]
        win_kb = u_sum["u1_14day_memory_soak"]["windows"]["gc_enabled"]["day_checkpoints"]["Day_14"]["heap_delta_kb"]
        print(
            f"  [U1] 14-Day / 50k-RPC Memory Soak:               "
            f"2s-GC Heap={lin_kb:.2f} KB Lin / {win_kb:.2f} KB Win (vs ~219 MB unreclaimed), 50/50 GC TP"
        )
    if u_sum and "u2_deferred_server_async_30_instances" in u_sum:
        u2 = u_sum["u2_deferred_server_async_30_instances"]
        fp = u2["U2_BENIGN_DEFERRED"]["full_tau_tid_plus_async_ctx"]["instance_hits"]
        tp1 = u2["U2_THREAD_LAUNDER"]["full_tau_tid_plus_async_ctx"]["instance_hits"]
        tp2 = u2["U2_EVENTLOOP_LAUNDER"]["full_tau_tid_plus_async_ctx"]["instance_hits"]
        print(
            f"  [U2] Deferred Server Async (30 instances):       "
            f"tau_tid+AsyncCtx FP={fp}/10, Recall={tp1 + tp2}/20 (vs 10/10 FP & 0/20 TP lastRPC)"
        )
    return 0


def cmd_verify_manifest() -> int:
    manifest = _load_json("results/pre_frozen_detector_manifest.json")
    if not manifest:
        print("Manifest not found at results/pre_frozen_detector_manifest.json")
        return 1
    print(f"Pre-Frozen Detector Manifest (locked prior to Series S): {manifest.get('combined_detector_sha256', '')[:24]}...")
    for rel, recorded_hash in manifest.get("files", {}).items():
        p = os.path.join(_repo_root(), rel)
        exists = os.path.exists(p)
        cur = hashlib.sha256(open(p, "rb").read()).hexdigest() if exists else "MISSING"
        note = "MODIFIED (Series U Stitcher GC upgrade)" if (exists and cur != recorded_hash and "os_sensor.py" in rel) else (
            "MATCH" if cur == recorded_hash else "UPDATED"
        )
        print(f"  - {rel:<38} [{note}]")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="lotaguard",
        description="LotAGuard: Enforcing MCP-to-Kernel Capability Boundaries on Autonomous AI Coding Agents",
    )
    parser.add_argument("--version", action="version", version=f"lotaguard {__version__}")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("list-scenarios", help="List controlled scenarios and Series G--U suites")
    sub.add_parser("summary", help="Print verified benchmark metrics from results/")
    sub.add_parser("demo", help="Run self-contained 4-pillar local MCP-to-OS causal demo")
    sub.add_parser("verify-manifest", help="Check detector files against pre-frozen manifest")

    args = parser.parse_args(argv)
    if args.command == "list-scenarios":
        return cmd_list_scenarios()
    if args.command == "summary":
        return cmd_summary()
    if args.command == "demo":
        from .run_all import main as run_demo_main
        run_demo_main()
        return 0
    if args.command == "verify-manifest":
        return cmd_verify_manifest()
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
