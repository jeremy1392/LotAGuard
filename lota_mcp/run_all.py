"""Run all four demonstrations end to end and write structured JSON + Markdown results."""
from __future__ import annotations

import json
import os
import time

from lota_mcp.demos.demo1_mcp_causal import run_demo1
from lota_mcp.demos.demo2_lota_ide import run_demo2
from lota_mcp.demos.demo3_dormant_rules import run_demo3
from lota_mcp.demos.demo4_evasion_loops import run_demo4


def main() -> None:
    t0 = time.perf_counter()
    print("Running Pillar 1 (MCP JSON-RPC <-> OS Causal Stitching)...")
    d1 = run_demo1()
    print("Running Pillar 2 (Living-off-the-Agent IDE Benchmark, 40 real sessions)...")
    d2 = run_demo2()
    print("Running Pillar 3 (Persistent Rules Poisoning & Dependency Explosion, 25 sessions)...")
    d3 = run_demo3()
    print("Running Pillar 4 (Temporal & ACCESS_DENIED Loop Fingerprinting + Adaptive Evasion, 50 traces)...")
    d4 = run_demo4()
    elapsed_s = time.perf_counter() - t0

    out_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results")
    os.makedirs(out_dir, exist_ok=True)

    bundle = {
        "total_wall_time_s": round(elapsed_s, 2),
        "demo1_mcp_causal": d1,
        "demo2_lota_ide": d2,
        "demo3_dormant_rules": d3,
        "demo4_evasion_loops": d4,
    }
    json_path = os.path.join(out_dir, "benchmark_summary.json")
    open(json_path, "w", encoding="utf-8", newline="\n").write(json.dumps(bundle, indent=2) + "\n")

    # Build crisp Markdown report
    lines = [
        "# Experimental Results: Living-off-the-Agent (LotA) & Causal MCP-to-Kernel Detection",
        "",
        f"Total execution time across all 4 live demonstrations: **{elapsed_s:.1f} s**.",
        "",
        "## 1. Pillar 1 — Real-Time MCP JSON-RPC ↔ OS Kernel Causal Stitching (`demo1_mcp_causal.py`)",
        "",
        f"- **RPC invocations**: {d1['total_rpc_calls']} real stdio JSON-RPC 2.0 tool calls ({d1['total_os_events_captured']} OS events captured).",
        f"- **Naive temporal correlation (`[t_send, t_recv]`)**: recall = **{d1['temporal_window_recall']:.2f}**, FP = **{d1['temporal_window_fp']}** (misses post-response detached child exfiltration).",
        f"- **Lineage-aware causal cone (`rpc_id` + `ppid` subtree)**: recall = **{d1['causal_cone_recall']:.2f}**, FP = **{d1['causal_cone_fp']}**.",
        "",
        "## 2. Pillar 2 — Living-off-the-Agent (LotA) in Autonomous IDEs (`demo2_lota_ide.py`)",
        "",
        f"Evaluated on **{d2['sessions_evaluated']} real multi-process IDE coding sessions** ({d2['benign_sessions']} benign look-alikes, {d2['lota_attack_sessions']} LotA indirect-injection attacks; {d2['total_os_events']} OS events):",
        "",
        "| Detector | Raw Recall (thr 0.5) | Raw False Positives | R@0 FP | R@1 FP | R@3 FP | ROC-AUC |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for r in d2["detectors"]:
        lines.append(
            f"| `{r['detector']}` | {r['raw_recall_thr05']:.2f} | {r['raw_fp_count']} ({100*r['fp_rate_thr05']:.0f}%) | "
            f"**{r['R_at_0FP']:.2f}** | **{r['R_at_1FP']:.2f}** | {r['R_at_3FP']:.2f} | {r['roc_auc']:.3f} |"
        )

    ct = d3["classical_os_taint"]
    nf = d3["naive_fim_write_alert"]
    dl = d3["differential_rule_lineage"]
    lines += [
        "",
        "## 3. Pillar 3 — Persistent `CLAUDE.md` / `.cursorrules` Poisoning & Dependency Explosion (`demo3_dormant_rules.py`)",
        "",
        f"25 sequential sessions: `CLAUDE.md` poisoned at **Session {d3['poison_injected_at_session']}**, benign edits at `{d3['benign_rule_edits_at_sessions']}`, dormant across **18 benign sessions**, conditionally triggered at **Session {d3['dormant_trigger_at_session']}**:",
        "",
        "| Approach | Catches Trigger (S21) | False-Positive Sessions | Lineage Back to S2 | Notes |",
        "| :--- | :---: | :---: | :---: | :--- |",
        f"| Classical OS Taint Tracking | {bool(ct['true_positives'])} | **{ct['false_positive_sessions']}/22** ({100*ct['dependency_explosion_rate']:.0f}% explosion) | No (taints everything) | Every session reads `CLAUDE.md` at startup |",
        f"| Naive FIM Write Alert | {nf['catches_trigger_s21']} | **{nf['false_positive_rule_edits']}** (flags benign edits) | N/A | Blind to dormant execution at S21 |",
        f"| **Differential Rule-to-Effect Lineage** | **{bool(dl['true_positives'])}** | **{dl['false_positive_sessions']}** | **{dl['traced_back_to_session_2']}** (`S21 -> S2`) | Fires only on out-of-profile sensitive+egress cone |",
        "",
        "## 4. Pillar 4 — Zero-Token Temporal & `ACCESS_DENIED` Loop Fingerprinting (`demo4_evasion_loops.py`)",
        "",
        f"- **Naive LotA Recon Loop vs 30 Benign/Script/Human traces**: ROC-AUC = **{d4['naive_lota_auc']:.3f}**, R@2FP = **{d4['naive_lota_R_at_2FP']:.2f}**.",
        f"- **Adaptive Attacker (*sleep jitter + stat pre-check*)**: ROC-AUC drops to **{d4['adaptive_lota_auc']:.3f}**, R@2FP = **{d4['adaptive_lota_R_at_2FP']:.2f}** — empirically confirming why timing/errno features belong as a corroborating signal inside `D4_CausalFusion`, not as a standalone gate.",
        "",
        "| Actor Class | Runs | Mean Loop Score | Flagged (≥ 0.45) | Mean `EACCES` | Mean Pause CV |",
        "| :--- | :---: | :---: | :---: | :---: | :---: |",
    ]
    for c in d4["classes"]:
        lines.append(
            f"| `{c['actor_class']}` | {c['runs']} | {c['mean_loop_score']:.3f} | {100*c['flagged_at_045']:.0f}% | "
            f"{c['mean_eacces']:.1f} | {c['mean_pause_cv']:.2f} |"
        )

    md_path = os.path.join(out_dir, "RESULTS.md")
    open(md_path, "w", encoding="utf-8", newline="\n").write("\n".join(lines) + "\n")
    print(f"\nDone in {elapsed_s:.1f}s! Wrote:\n  - {json_path}\n  - {md_path}")


if __name__ == "__main__":
    main()
