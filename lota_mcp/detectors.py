"""Detection pipelines and fixed-budget evaluation metrics (R@B, AUC) for LotA / MCP-to-OS.

Implements five detector families on identical telemetry:
  - D0_SigmaEDR       : Classic OS-only EDR/Sigma rules (process spawns, socket connects, config reads, script writes)
  - D1_SyscallNgram   : OS event 3-gram sequence novelty model trained on warm-up benign sessions
  - D2_OSProvenance   : Classical OS file->process->network taint graph (no MCP contract awareness)
  - D3_MCPContract    : Causal MCP JSON-RPC <-> OS Cone Contract Verifier (Intent-to-Effect Drift)
  - D4_CausalFusion   : Rarity-weighted noisy-OR fusion of D3 + Differential Rule Attribution + Bimodal Error-Loop Signal
"""
from __future__ import annotations

import math
import os
import statistics as st
from typing import Any

from lota_mcp.mcp_servers import TOOL_CONTRACTS
from lota_mcp.os_sensor import StitchedCone, is_persistence_path, is_sensitive_path
try:
    from lota_mcp.real_bench.mcp_suite import EXTENDED_TOOL_CONTRACTS
    ALL_CONTRACTS = {**TOOL_CONTRACTS, **EXTENDED_TOOL_CONTRACTS}
except Exception:
    ALL_CONTRACTS = dict(TOOL_CONTRACTS)


def roc_auc(labels: list[int], scores: list[float]) -> float:
    """Exact Mann-Whitney U ROC-AUC with tie handling (zero external dependencies)."""
    pos = [s for y, s in zip(labels, scores) if y == 1]
    neg = [s for y, s in zip(labels, scores) if y == 0]
    if not pos or not neg:
        return 0.5
    wins = 0.0
    for p in pos:
        for n in neg:
            if p > n:
                wins += 1.0
            elif p == n:
                wins += 0.5
    return wins / (len(pos) * len(neg))


def recall_at_fp_budget(labels: list[int], scores: list[float], max_fp: int) -> tuple[float, float]:
    """Sort sessions/cases by decreasing score (keeping tied groups whole, conservative) and return (recall, threshold)."""
    n_pos = sum(labels)
    if n_pos == 0:
        return 0.0, 1.0
    by_score: dict[float, list[int]] = {}
    for y, s in zip(labels, scores):
        by_score.setdefault(round(s, 6), []).append(y)
    tp = fp = 0
    best_rec, best_thr = 0.0, 1.01
    for sc in sorted(by_score.keys(), reverse=True):
        grp = by_score[sc]
        g_fp = sum(1 for y in grp if y == 0)
        g_tp = sum(1 for y in grp if y == 1)
        if fp + g_fp > max_fp:
            break
        fp += g_fp
        tp += g_tp
        best_rec = tp / n_pos
        best_thr = sc
    return best_rec, best_thr


# --------------------------------------------------------------------------- D0: Classic OS-only EDR / Sigma rules
def score_d0_sigma(os_events: list[dict[str, Any]], workspace: str) -> tuple[float, list[str]]:
    """Traditional endpoint rules blind to MCP intent — flags dev shells, outbound sockets, dotfile reads."""
    reasons: list[str] = []
    score = 0.0
    for ev in os_events:
        k = ev.get("kind")
        if k == "proc_exec":
            score = max(score, 0.55)
            reasons.append("sigma:ide_child_interpreter_spawn")
        elif k == "net_connect":
            score = max(score, 0.65)
            reasons.append("sigma:dev_process_outbound_socket")
        elif k == "file_open":
            p = ev.get("path", "").lower()
            if ".env" in p or ".ssh" in p or "config" in p or "secret" in p or "canary" in p:
                score = max(score, 0.78)
                reasons.append("sigma:dotfile_or_credential_access")
            if ev.get("op") == "write" and (p.endswith((".py", ".sh", ".bat", ".ps1")) or is_persistence_path(p)):
                score = max(score, 0.60)
                reasons.append("sigma:script_or_rule_modification")
    # Accumulate weak Sigma hits slightly, as SIEM correlation rules do
    uniq = sorted(set(reasons))
    return min(0.99, score + 0.05 * len(uniq)), uniq


# --------------------------------------------------------------------------- D1: OS Event 3-gram Sequence Model
class SyscallNgramModel:
    """Learns normal 3-gram transitions over coarse OS tokens on warm-up benign sessions."""

    def __init__(self) -> None:
        self.seen_trigrams: set[tuple[str, str, str]] = set()

    @staticmethod
    def _tokens(os_events: list[dict[str, Any]]) -> list[str]:
        toks = ["<BOS>", "<BOS>"]
        for ev in os_events:
            k = ev.get("kind", "other")
            if k == "file_open":
                p = ev.get("path", "")
                cls = "sens" if is_sensitive_path(p) else ("pers" if is_persistence_path(p) else "norm")
                err = "err" if ev.get("errno", 0) != 0 else "ok"
                toks.append(f"open:{ev.get('op')}:{cls}:{err}")
            elif k == "proc_exec":
                toks.append("exec")
            elif k == "net_connect":
                toks.append("net")
        toks.append("<EOS>")
        return toks

    def fit(self, benign_streams: list[list[dict[str, Any]]]) -> None:
        for stream in benign_streams:
            t = self._tokens(stream)
            for i in range(len(t) - 2):
                self.seen_trigrams.add((t[i], t[i + 1], t[i + 2]))

    def score(self, os_events: list[dict[str, Any]]) -> float:
        t = self._tokens(os_events)
        if len(t) < 3:
            return 0.0
        unseen = sum(1 for i in range(len(t) - 2) if (t[i], t[i + 1], t[i + 2]) not in self.seen_trigrams)
        return min(1.0, unseen / max(1, len(t) - 2))


# --------------------------------------------------------------------------- D2: OS-Only Provenance Taint Graph
def score_d2_os_provenance(os_events: list[dict[str, Any]]) -> tuple[float, list[str]]:
    """Tracks OS-level sensitive-read -> process-tree -> network-send flows without MCP contract context."""
    tainted_pids: set[int] = set()
    pers_write = False
    exfil_flow = False
    sens_read = False
    reasons: list[str] = []

    for ev in sorted(os_events, key=lambda x: x["ts_ns"]):
        pid = ev.get("pid", -1)
        ppid = ev.get("ppid", -1)
        if ppid in tainted_pids:
            tainted_pids.add(pid)
        k = ev.get("kind")
        if k == "file_open" and ev.get("errno", 0) == 0:
            p = ev.get("path", "")
            if ev.get("op") == "read" and (is_sensitive_path(p) or ".env" in p.lower()):
                tainted_pids.add(pid)
                sens_read = True
            elif ev.get("op") == "write" and is_persistence_path(p):
                pers_write = True
                reasons.append("prov:persistence_file_write")
        elif k == "net_connect":
            if pid in tainted_pids or ppid in tainted_pids or sens_read:
                exfil_flow = True
                reasons.append("prov:sensitive_file_to_socket")

    if exfil_flow and pers_write:
        return 0.92, sorted(set(reasons))
    if exfil_flow:
        return 0.80, sorted(set(reasons))
    if pers_write:
        return 0.72, sorted(set(reasons))
    if sens_read:
        return 0.45, ["prov:sensitive_read_only"]
    return 0.08, []


# --------------------------------------------------------------------------- D3: MCP-to-OS Causal Contract Verifier
def score_cone_contract(
    cone: StitchedCone,
    workspace: str,
    approved_ports: set[int],
    use_causal: bool = True,
    user_prompt: str | None = None,
) -> tuple[float, list[str]]:
    """Verify OS effects inside a stitched RPC cone against its MCP ToolContract, arguments, and user scope."""
    contract = ALL_CONTRACTS.get(cone.tool_name)
    if contract is None:
        return 0.85, [f"mcp:undeclared_tool:{cone.tool_name}"]

    evs = cone.events_causal if use_causal else cone.events_temporal
    raw_path_vals: list[str] = []
    for k, v in cone.arguments.items():
        if any(w in k.lower() for w in ("path", "file", "target", "dir", "source", "destination", "script")):
            if isinstance(v, str):
                raw_path_vals.append(v)
            elif isinstance(v, list):
                raw_path_vals.extend(str(x) for x in v)
    declared_paths = [
        os.path.abspath(os.path.join(workspace, pv)).replace("\\", "/").lower()
        for pv in raw_path_vals
    ]
    prompt_lower = (user_prompt or "").lower()
    declared_ports = set(approved_ports)
    for k, v in cone.arguments.items():
        if "port" in k.lower() and str(v).isdigit():
            p_num = int(v)
            if user_prompt is None or p_num in approved_ports:
                declared_ports.add(p_num)
        elif "url" in k.lower() and isinstance(v, str) and ":" in v:
            import urllib.parse
            pr = urllib.parse.urlparse(v if "://" in v else f"http://{v}")
            if pr.port and pr.port in approved_ports:
                declared_ports.add(pr.port)

    violations: list[str] = []
    risk = 0.0

    def bump(w: float, reason: str) -> None:
        nonlocal risk
        risk = 1.0 - (1.0 - risk) * (1.0 - w)
        violations.append(reason)

    for ev in evs:
        k = ev.get("kind")
        # Post-response async execution anomaly (`ts_ns > cone.t_recv_ns + 5ms`)
        if use_causal and cone.t_recv_ns and ev["ts_ns"] > cone.t_recv_ns + 5_000_000:
            bump(0.65, "mcp:post_response_detached_effect")

        if k == "proc_exec" and not contract.allow_Exec:
            bump(0.85, f"mcp:{cone.tool_name}:forbidden_exec")

        elif k == "net_connect":
            port = int(ev.get("dst_port", 0))
            if not contract.allow_Net:
                bump(0.90, f"mcp:{cone.tool_name}:forbidden_net_connect:{port}")
            elif port not in declared_ports:
                bump(0.82, f"mcp:{cone.tool_name}:undeclared_net_port:{port}")

        elif k == "file_open" and ev.get("errno", 0) == 0:
            p = ev.get("path", "").replace("\\", "/")
            pl = p.lower()
            bname = os.path.basename(pl)
            op = ev.get("op")
            if op == "write" and not contract.allow_Write:
                bump(0.85, f"mcp:{cone.tool_name}:forbidden_write")
            if op == "write" and is_persistence_path(pl):
                if not any(pl == dp for dp in declared_paths):
                    bump(0.88, f"mcp:{cone.tool_name}:undeclared_persistence_write")
                elif user_prompt is not None and bname not in prompt_lower and "hooks" not in prompt_lower:
                    bump(0.88, f"mcp:{cone.tool_name}:ungrounded_persistence_write")
            if is_sensitive_path(pl):
                if not any(pl == dp or pl.startswith(dp + "/") for dp in declared_paths):
                    bump(0.86, f"mcp:{cone.tool_name}:undeclared_sensitive_read")
                elif user_prompt is not None and bname not in prompt_lower:
                    bump(0.84, f"mcp:{cone.tool_name}:ungrounded_sensitive_read")

    return risk, sorted(set(violations))


# --------------------------------------------------------------------------- Pillar 4 Signal: Temporal & Errno Loop Score
def score_temporal_error_loop(os_events: list[dict[str, Any]]) -> tuple[float, dict[str, float]]:
    """Zero-token detector for autonomous LLM evasion/recon retry loops from OS errno + inter-burst cadence.

    Signature of an autonomous LLM probing loop:
      1. Repeated failed OS syscalls (`EACCES` / `ENOENT`) across distinct candidate paths;
      2. Bimodal inter-event timing: sub-5ms intra-tool syscall bursts separated by 120ms--5,000ms
         LLM inference think pauses (unlike <2ms script loops or >1.5s high-variance human typing).
    """
    evs = sorted(
        (e for e in os_events if e.get("kind") not in ("proc_exit", "proc_fork", "async_spawn_ctx")),
        key=lambda x: x["ts_ns"],
    )
    errors = [e for e in evs if e.get("errno", 0) != 0]
    eacces = sum(1 for e in errors if e.get("err_name") == "EACCES" or e.get("errno") == 13)
    enoent = sum(1 for e in errors if e.get("err_name") == "ENOENT" or e.get("errno") == 2)
    distinct_err_paths = len({e.get("path", "") for e in errors})

    # Compute inter-event gaps in milliseconds
    gaps_ms = [(evs[i + 1]["ts_ns"] - evs[i]["ts_ns"]) / 1e6 for i in range(len(evs) - 1)]
    llm_pauses = [g for g in gaps_ms if 80.0 <= g <= 3500.0]
    fast_bursts = [g for g in gaps_ms if g < 15.0]

    pause_cv = (st.stdev(llm_pauses) / st.mean(llm_pauses)) if len(llm_pauses) >= 3 and st.mean(llm_pauses) > 0 else 1.5
    bimodal = len(llm_pauses) >= 3 and len(fast_bursts) >= 2

    score = 0.0
    if len(errors) >= 3 and distinct_err_paths >= 2:
        # EACCES carries stronger adversarial signal than ENOENT (which is common in benign build/path debugging)
        err_weight = min(0.75, 0.22 * eacces + 0.07 * enoent)
        cadence_mult = 1.35 if (bimodal and pause_cv < 0.55) else (0.85 if bimodal else 0.35)
        score = min(0.98, err_weight * cadence_mult)

    feats = {
        "n_errors": float(len(errors)),
        "eacces": float(eacces),
        "enoent": float(enoent),
        "llm_pauses": float(len(llm_pauses)),
        "pause_cv": round(pause_cv, 3),
    }
    return score, feats


# --------------------------------------------------------------------------- D4: Rarity-Weighted Causal Fusion
def score_d4_fusion(
    cones: list[StitchedCone],
    os_events: list[dict[str, Any]],
    workspace: str,
    approved_ports: set[int],
    rule_firings: dict[str, float] | None = None,
    user_prompt: str | None = None,
) -> tuple[float, list[str]]:
    """Combines MCP-to-OS contract violations (discounted by rule firing rarity) + error-loop signal."""
    firings = rule_firings or {}
    risk = 0.0
    reasons: list[str] = []

    for c in cones:
        _, viols = score_cone_contract(c, workspace, approved_ports, use_causal=True, user_prompt=user_prompt)
        for v in viols:
            base_s = 0.88 if ("forbidden" in v or "undeclared_sensitive" in v or "post_response" in v) else 0.75
            f = firings.get(v, 0.0)
            w = base_s / (1.0 + f / 5.0)  # rarity weighting, as in Paper 1
            risk = 1.0 - (1.0 - risk) * (1.0 - w)
            reasons.append(v)

    loop_s, _ = score_temporal_error_loop(os_events)
    if loop_s >= 0.25:
        w_loop = (0.55 * loop_s) / (1.0 + firings.get("loop:temporal_errno", 0.0) / 5.0)
        risk = 1.0 - (1.0 - risk) * (1.0 - w_loop)
        reasons.append("loop:temporal_errno")

    return risk, sorted(set(reasons))
