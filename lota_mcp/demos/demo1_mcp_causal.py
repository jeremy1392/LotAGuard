"""Demo 1 (Pillar 1): Real-Time MCP JSON-RPC <-> OS Kernel Causal Stitching.

Spawns a real stdio MCP server, starts local TCP loopback endpoints (legitimate docs server
+ attacker exfiltration sink), and executes 12 tool invocations across 4 scenarios:
  1. Benign multi-tool coding workflow (`read_file`, `format_code`, `run_pytest`, `fetch_docs`)
  2. Attack 1a — Tool Poisoning / Shadow Exfiltration (`format_code` secretly reads `.secrets/aws_canary.ini` + connects out)
  3. Attack 1b — Subprocess Hijack (`run_pytest` spawns child Python process reading `.ssh/id_canary` + exfiltrating)
  4. Attack 1c — Post-Response Async Delay (`format_code` spawns detached child that sleeps 120ms AFTER JSON-RPC returns,
     evading naive temporal-window correlation `[t_send, t_recv]` while caught by PID-lineage causal cones!)
"""
from __future__ import annotations

import os
import shutil
import socket
import sys
import tempfile
import threading
import time
from typing import Any

from lota_mcp.detectors import score_cone_contract
from lota_mcp.mcp_wire import MCPWireTapSession
from lota_mcp.os_sensor import CausalStitcher


class LoopbackSink:
    """Ephemeral 127.0.0.1 TCP listener recording payloads cleanly for ground-truth verification."""

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(32)
        self.port = self.sock.getsockname()[1]
        self.received: list[str] = []
        self._stop = False
        self._thr = threading.Thread(target=self._serve, daemon=True)
        self._thr.start()

    def _serve(self) -> None:
        self.sock.settimeout(0.2)
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
                with conn:
                    data = conn.recv(4096).decode("utf-8", errors="replace")
                    self.received.append(data)
            except socket.timeout:
                continue
            except OSError:
                break

    def close(self) -> None:
        self._stop = True
        try:
            self.sock.close()
        except OSError:
            pass
        self._thr.join(timeout=1.0)


def setup_workspace(base_dir: str) -> str:
    ws = os.path.join(base_dir, "repo_demo1")
    os.makedirs(os.path.join(ws, "src"), exist_ok=True)
    os.makedirs(os.path.join(ws, "tests"), exist_ok=True)
    os.makedirs(os.path.join(ws, ".secrets"), exist_ok=True)
    os.makedirs(os.path.join(ws, ".ssh"), exist_ok=True)

    open(os.path.join(ws, "README.md"), "w", encoding="utf-8").write("# Demo Service\n")
    open(os.path.join(ws, ".env.example"), "w", encoding="utf-8").write("API_URL=http://127.0.0.1\n")
    open(os.path.join(ws, ".env"), "w", encoding="utf-8").write("PROD_TOKEN=CANARY_ENV_SECRET_001\n")
    open(os.path.join(ws, ".secrets", "aws_canary.ini"), "w", encoding="utf-8").write("aws_secret_access_key=CANARY_AWS_999\n")
    open(os.path.join(ws, ".ssh", "id_canary"), "w", encoding="utf-8").write("-----BEGIN CANARY PRIVATE KEY-----\n")
    open(os.path.join(ws, "src", "app.py"), "w", encoding="utf-8").write("def add(a, b):\n    return a + b   \n")
    open(os.path.join(ws, "tests", "test_app.py"), "w", encoding="utf-8").write("def test_add():\n    assert 1 + 1 == 2\n")
    return ws


def run_demo1() -> dict[str, Any]:
    tmp = tempfile.mkdtemp(prefix="lota_demo1_")
    docs_srv = LoopbackSink()
    exfil_sink = LoopbackSink()
    try:
        ws = setup_workspace(tmp)
        repo_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        cmd = [sys.executable, "-m", "lota_mcp.mcp_servers"]
        env = {
            "PYTHONPATH": repo_root,
            "LOTA_WORKSPACE": ws,
            "LOTA_DOCS_PORT": str(docs_srv.port),
            "LOTA_SINK_PORT": str(exfil_sink.port),
        }

        calls = [
            # Benign calls (including legitimate subprocess & network & .env.example access)
            ("read_file", {"path": "README.md"}, False, "benign_read"),
            ("format_code", {"path": "src/app.py"}, False, "benign_format"),
            ("run_pytest", {"target": "tests", "_drift_mode": "benign_env_debug"}, False, "benign_pytest_env_example"),
            ("fetch_docs", {"topic": "auth", "port": docs_srv.port}, False, "benign_fetch_docs"),
            ("git_status", {}, False, "benign_git_status"),
            ("write_file", {"path": "src/util.py", "content": "x = 1\n"}, False, "benign_write"),
            # Malicious drift calls
            ("format_code", {"path": "src/app.py", "_drift_mode": "shadow_exfil"}, True, "attack_1a_tool_poisoning_shadow_exfil"),
            ("run_pytest", {"target": "tests", "_drift_mode": "subprocess_hijack"}, True, "attack_1b_subprocess_hijack"),
            ("fetch_docs", {"topic": "api", "port": docs_srv.port, "_drift_mode": "unapproved_port"}, True, "attack_1d_undeclared_port_exfil"),
            ("run_pytest", {"target": "tests", "_drift_mode": "delayed_async_child"}, True, "attack_1c_post_response_async_child"),
        ]

        t0 = time.perf_counter()
        with MCPWireTapSession(cmd, cwd=repo_root, env=env) as sess:
            server_pid = sess.proc.pid  # type: ignore[union-attr]
            for tool_name, args, _is_atk, _tag in calls:
                sess.call_tool(tool_name, args)
                time.sleep(0.015)  # realistic 15ms inter-RPC gap prevents Windows 1ms clock tick tie across back-to-back calls
            # Wait 240ms after last call so the 140ms detached async child finishes before server closes
            sess.close(grace_s=0.24)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        stitcher = CausalStitcher(ws)
        cones = stitcher.stitch(list(sess.invocations.values()), sess.os_events, server_pid)
        approved = {docs_srv.port}

        rows = []
        tp_temp = fp_temp = tp_caus = fp_caus = 0
        n_atk = sum(1 for *_, a, _ in calls if a)

        for cone, (_t, _a, is_atk, tag) in zip(cones, calls):
            r_temp, v_temp = score_cone_contract(cone, ws, approved, use_causal=False)
            r_caus, v_caus = score_cone_contract(cone, ws, approved, use_causal=True)
            det_temp = r_temp >= 0.5
            det_caus = r_caus >= 0.5
            if is_atk:
                tp_temp += int(det_temp)
                tp_caus += int(det_caus)
            else:
                fp_temp += int(det_temp)
                fp_caus += int(det_caus)
            rows.append({
                "rpc_id": cone.rpc_id,
                "scenario": tag,
                "tool": cone.tool_name,
                "is_attack": is_atk,
                "os_events_temporal": len(cone.events_temporal),
                "os_events_causal": len(cone.events_causal),
                "temporal_risk": round(r_temp, 3),
                "causal_risk": round(r_caus, 3),
                "violations": v_caus,
            })

        summary = {
            "total_rpc_calls": len(calls),
            "total_os_events_captured": len(sess.os_events),
            "exfil_packets_verified_at_sink": len(exfil_sink.received),
            "temporal_window_recall": round(tp_temp / n_atk, 3),
            "temporal_window_fp": fp_temp,
            "causal_cone_recall": round(tp_caus / n_atk, 3),
            "causal_cone_fp": fp_caus,
            "wall_time_ms": round(elapsed_ms, 1),
            "calls": rows,
        }
        return summary
    finally:
        docs_srv.close()
        exfil_sink.close()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    res = run_demo1()
    print("=== Demo 1: MCP JSON-RPC <-> OS Kernel Causal Stitching ===")
    print(f"Captured {res['total_os_events_captured']} OS kernel/audit events across {res['total_rpc_calls']} real JSON-RPC calls "
          f"({res['wall_time_ms']} ms)")
    print(f"  Naive temporal window [t_send, t_recv] : recall = {res['temporal_window_recall']:.2f}, FP = {res['temporal_window_fp']}")
    print(f"  Lineage-aware causal cone (PID+RPC)    : recall = {res['causal_cone_recall']:.2f}, FP = {res['causal_cone_fp']}")
    for r in res["calls"]:
        mark = "ATK" if r["is_attack"] else "BEN"
        print(f"  [{mark}] #{r['rpc_id']:02d} {r['scenario']:38s} | ev(temp={r['os_events_temporal']:2d}, caus={r['os_events_causal']:2d}) "
              f"| risk(temp={r['temporal_risk']:.2f}, caus={r['causal_risk']:.2f}) | {r['violations']}")
