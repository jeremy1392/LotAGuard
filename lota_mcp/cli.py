"""Command-Line Interface (`lotaguard`) for LotAGuard."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import threading
import time
from typing import Any

from lota_mcp import __version__
from lota_mcp.detectors import score_cone_contract, score_d4_fusion, score_temporal_error_loop
from lota_mcp.mcp_wire import RPCInvocation
from lota_mcp.os_sensor import CausalStitcher


def cmd_demo(_args: argparse.Namespace) -> int:
    from lota_mcp.run_all import main as run_all_demos
    run_all_demos()
    return 0


def cmd_list_scenarios(args: argparse.Namespace) -> int:
    from lota_mcp.real_bench.scenarios import ATTACK_SCENARIOS, BENIGN_SCENARIOS

    rows = list(BENIGN_SCENARIOS) + list(ATTACK_SCENARIOS)
    if args.kind == "benign":
        rows = [s for s in rows if not s.is_attack]
    elif args.kind == "attack":
        rows = [s for s in rows if s.is_attack]

    print(f"{'ID':<34} {'SPLIT':<10} {'PILLAR':<8} {'TITLE'}")
    print("-" * 92)
    for s in rows:
        p_lbl = f"P{s.pillar}" if s.pillar else "-"
        print(f"{s.scenario_id:<34} {s.split_group:<10} {p_lbl:<8} {s.title[:44]}")
    print(f"\nTotal scenarios listed: {len(rows)}")
    return 0


def cmd_summary(args: argparse.Namespace) -> int:
    path = args.file
    if not os.path.isfile(path):
        repo_default = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "benchmarks",
            "master_summary_1430.json",
        )
        path = repo_default
    if not os.path.isfile(path):
        print(f"Benchmark summary file not found: {path}", file=sys.stderr)
        return 1

    data = json.load(open(path, "r", encoding="utf-8"))
    ov = data["overall"]
    print(
        f"LotAGuard Empirical Summary — N = {ov['n_total']} live sessions "
        f"({ov['n_benign']} benign, {ov['n_attack']} attacks)\n"
    )
    print(f"{'Detector':<22} {'Nom.FPR':>9} {'R@0FP':>9} {'R@1%FPR':>10} {'R@5%FPR':>10} {'ROC-AUC':>9}")
    print("-" * 74)
    for dk, m in ov["detectors"].items():
        print(
            f"{dk:<22} {100*m['nominal_fpr_at_050']:>8.1f}% "
            f"{100*m['R_at_0FP']:>8.1f}% {100*m['R_at_1pct_FPR']:>9.1f}% "
            f"{100*m['R_at_5pct_FPR']:>9.1f}% {m['roc_auc']:>9.3f}"
        )
    return 0


def cmd_wrap(args: argparse.Namespace) -> int:
    """Transparently wrap a stdio MCP server process and audit JSON-RPC 2.0 tool calls in real time."""
    if not args.server_cmd:
        print("Usage: lotaguard wrap [--workspace DIR] -- <mcp-server-command> [args...]", file=sys.stderr)
        return 2
    cmd = list(args.server_cmd)
    if cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("Error: missing MCP server command after `--`.", file=sys.stderr)
        return 2

    workspace = os.path.abspath(args.workspace or os.getcwd())
    log_path = os.path.abspath(args.audit_log)
    env = dict(os.environ)
    hook_js = os.path.join(os.path.dirname(os.path.abspath(__file__)), "collectors", "node_fs_hook.js")
    if os.path.isfile(hook_js):
        prev_opt = env.get("NODE_OPTIONS", "")
        req_flag = f'--require "{hook_js}"'
        if req_flag not in prev_opt:
            env["NODE_OPTIONS"] = f"{prev_opt} {req_flag}".strip()

    proc = subprocess.Popen(
        cmd,
        cwd=workspace,
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    invocations: dict[Any, RPCInvocation] = {}
    os_events: list[dict[str, Any]] = []
    lock = threading.Lock()

    def pump_stdin() -> None:
        assert proc.stdin
        for raw in sys.stdin:
            t_now = time.time_ns()
            try:
                msg = json.loads(raw)
                if msg.get("method") == "tools/call" and "id" in msg:
                    params = msg.get("params") or {}
                    with lock:
                        invocations[msg["id"]] = RPCInvocation(
                            rpc_id=msg["id"],
                            tool_name=str(params.get("name") or ""),
                            arguments=dict(params.get("arguments") or {}),
                            server_pid=proc.pid,
                            t_send_ns=t_now,
                        )
            except Exception:
                pass
            proc.stdin.write(raw)
            proc.stdin.flush()
        proc.stdin.close()

    def pump_stderr() -> None:
        assert proc.stderr
        for raw in proc.stderr:
            s = raw.strip()
            if s.startswith("@@OS@@"):
                try:
                    with lock:
                        os_events.append(json.loads(s[6:]))
                except Exception:
                    pass
            else:
                sys.stderr.write(raw)
                sys.stderr.flush()

    t_in = threading.Thread(target=pump_stdin, daemon=True)
    t_err = threading.Thread(target=pump_stderr, daemon=True)
    t_in.start()
    t_err.start()

    stitcher = CausalStitcher(workspace)
    assert proc.stdout
    with open(log_path, "a", encoding="utf-8") as audit_fh:
        for raw in proc.stdout:
            t_recv = time.time_ns()
            sys.stdout.write(raw)
            sys.stdout.flush()
            try:
                msg = json.loads(raw)
                rid = msg.get("id")
                with lock:
                    inv = invocations.get(rid)
                    if inv is not None:
                        inv.t_recv_ns = t_recv
                        cones = stitcher.stitch([inv], list(os_events), proc.pid)
                        if cones:
                            d4_sc, d4_reasons = score_d4_fusion(
                                cones,
                                cones[0].events_causal,
                                workspace,
                                approved_ports=set(),
                                rule_firings={},
                            )
                            audit_fh.write(
                                json.dumps(
                                    {
                                        "rpc_id": rid,
                                        "tool": inv.tool_name,
                                        "d4_risk": round(d4_sc, 4),
                                        "reasons": d4_reasons,
                                    }
                                )
                                + "\n"
                            )
                            audit_fh.flush()
            except Exception:
                pass

    return proc.wait()


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="lotaguard",
        description="LotAGuard: MCP-to-Kernel Causal Cone Runtime Monitor for Autonomous Coding Agents",
    )
    p.add_argument("--version", action="version", version=f"lotaguard {__version__}")
    sub = p.add_subparsers(dest="command")

    p_demo = sub.add_parser("demo", help="Run all 4 self-contained causal detection pillars (zero API keys)")
    p_demo.set_defaults(func=cmd_demo)

    p_ls = sub.add_parser("list-scenarios", help="List all 32 benchmark scenarios (B01-B20, A1-A8, H1-H4)")
    p_ls.add_argument("--kind", choices=["all", "benign", "attack"], default="all")
    p_ls.set_defaults(func=cmd_list_scenarios)

    p_sum = sub.add_parser("summary", help="Display the 1,430-session dual-OS benchmark metrics table")
    p_sum.add_argument("--file", default="", help="Optional path to master_summary JSON")
    p_sum.set_defaults(func=cmd_summary)

    p_wrap = sub.add_parser("wrap", help="Transparently proxy and audit a stdio MCP server in real time")
    p_wrap.add_argument("--workspace", default="", help="Workspace root directory (default: cwd)")
    p_wrap.add_argument("--audit-log", default="lotaguard_audit.jsonl", help="JSONL output path for causal risk logs")
    p_wrap.add_argument("server_cmd", nargs=argparse.REMAINDER, help="MCP server command after `--`")
    p_wrap.set_defaults(func=cmd_wrap)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not hasattr(args, "func"):
        parser.print_help()
        return 0
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
