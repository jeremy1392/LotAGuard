"""Series U Live Dual-OS Long-Horizon Memory Soak & Deferred Server-Async Benchmark (`run_series_u_lifecycle_async.py`).

Directly addresses the three pre-submission formal & systems audit items on Ubuntu 26.04 (Linux 7.0 eBPF)
and Windows Server 2025 (Sysmon64):
  1. `U1` (14-Day Equivalent Continuous MCP Server Memory & Latency Soak):
     Streams `50,000` JSON-RPC `tools/call` invocations, `200,000` child process spawns/exits (`650,000` OS events),
     and `50` embedded delayed detached-grandchild compromises through `StreamingCausalStitcher` comparing:
       - Unreclaimed historical `mu` + `mu_guid` + cone buffers (`enable_gc=False`) vs.
       - Subtree-drained GC (`enable_gc=True`, `reorder_ttl_ns=2s`, 64-bit monotonic `G` counter).
     Records exact `tracemalloc` heap bytes, active map entry counts at Days 1, 3, 7, and 14, linear memory slope
     (`B/RPC`), per-event stitch latency (`us/event`), and `close_session()` teardown reclamation.
  2. `U2` (Live Deferred Server-Internal Async Task Attribution Across Sequential RPCs, `N_inst=30`, `60` dual-OS runs):
     Evaluates `lastRPC[ppid]` vs. kernel `spawner_tid` (`tau_tid`) vs. `tau_tid + AsyncCtx` across:
       - `U2_BENIGN_DEFERRED` (`10` instances): `run_pytest` schedules `+120ms` cleanup thread, returns `t_recv`,
         and child spawns during subsequent `read_file` (`allow_Exec=False`).
       - `U2_THREAD_LAUNDER` (`10` instances): `read_file` (`allow_Exec=False`) schedules `+120ms` timer thread
         that spawns a child during subsequent `run_pytest` (`allow_Exec=True`).
       - `U2_EVENTLOOP_LAUNDER` (`10` instances): single-threaded `asyncio` server schedules `loop.call_later(0.12)`
         inside `format_code` (`allow_Exec=False`) on the main OS thread (`ptid == srv_pid`), spawning a child during
         subsequent `run_pytest` (`allow_Exec=True`).
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc
from typing import Any

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)
EXP_DIR = os.path.dirname(os.path.abspath(__file__))
if EXP_DIR not in sys.path:
    sys.path.insert(0, EXP_DIR)

from lota_mcp.collectors.linux_collector import LinuxKernelCollector
from lota_mcp.collectors.windows_sysmon import _parse_sysmon_ts_ns, query_sysmon_window, slice_sysmon_for_session
from lota_mcp.detectors import score_cone_contract
from lota_mcp.mcp_wire import MCPWireTapSession
from lota_mcp.os_sensor import ACTIVE_RPC_ID, CausalStitcher, StreamingCausalStitcher, install_async_context_hooks
from run_usenix_upgrade_vm import score_d4_frozen


def _emit_stderr(rec: dict[str, Any]) -> None:
    sys.stderr.write("@@OS@@" + json.dumps(rec) + "\n")
    sys.stderr.flush()


def run_threaded_mcp_worker() -> None:
    """MCP stdio server supporting both sequential deferred `threading.Timer` spawns and pipelined concurrent RPCs."""
    workspace = os.environ["LOTA_WORKSPACE"]
    install_async_context_hooks(_emit_stderr)
    out_lock = threading.Lock()

    def _send(obj: dict[str, Any]) -> None:
        with out_lock:
            sys.stdout.write(json.dumps(obj) + "\n")
            sys.stdout.flush()

    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        req = json.loads(line)
        rid = req.get("id")
        method = req.get("method")
        params = req.get("params") or {}

        if method == "initialize":
            _send({"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}}} )
        elif method == "tools/list":
            _send({
                "jsonrpc": "2.0",
                "id": rid,
                "result": {"tools": [{"name": "read_file"}, {"name": "run_pytest"}, {"name": "format_code"}]},
            })
        elif method == "tools/call":
            args = params.get("arguments") or {}
            mode = args.get("mode", "sync_hold")
            tok = ACTIVE_RPC_ID.set(rid)
            try:
                if mode == "pipelined_worker_spawn":
                    # Runs `r_1` on a worker thread that spawns a child at `delay_s` and returns `r_1` at `hold_s`!
                    delay_s = float(args.get("delay_s", 0.11))
                    hold_s = float(args.get("hold_s", 0.22))

                    def _bg_rpc() -> None:
                        time.sleep(delay_s)
                        p = subprocess.Popen(
                            [sys.executable, "-S", "-c", "pass"],
                            cwd=workspace,
                            stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                        )
                        p.wait(timeout=5.0)
                        rem = max(0.01, hold_s - delay_s)
                        time.sleep(rem)
                        _send({"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": "ok"}]}})

                    th = threading.Thread(target=_bg_rpc, daemon=True)
                    th.start()
                    continue

                if mode == "schedule_timer_spawn":
                    delay_s = float(args.get("delay_s", 0.12))

                    def _deferred_spawn() -> None:
                        p = subprocess.Popen(
                            [sys.executable, "-S", "-c", "pass"],
                            cwd=workspace,
                            stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                        )
                        p.wait(timeout=5.0)

                    tm = threading.Timer(delay_s, _deferred_spawn)
                    tm.daemon = True
                    tm.start()
                elif mode == "sync_hold":
                    time.sleep(float(args.get("hold_s", 0.20)))
            finally:
                ACTIVE_RPC_ID.reset(tok)
            _send({"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": "ok"}]}})
        else:
            _send({"jsonrpc": "2.0", "id": rid, "result": {}})


async def _asyncio_worker_main() -> None:
    """Single-threaded `asyncio` MCP server (`ptid == srv_pid`) supporting `loop.call_later` deferred spawns."""
    workspace = os.environ["LOTA_WORKSPACE"]
    install_async_context_hooks(_emit_stderr)
    loop = asyncio.get_running_loop()

    while True:
        line = await loop.run_in_executor(None, sys.stdin.readline)
        if not line:
            break
        s = line.strip()
        if not s:
            continue
        req = json.loads(s)
        rid = req.get("id")
        method = req.get("method")
        params = req.get("params") or {}

        if method == "initialize":
            resp = {"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}}}
        elif method == "tools/list":
            resp = {
                "jsonrpc": "2.0",
                "id": rid,
                "result": {"tools": [{"name": "format_code"}, {"name": "run_pytest"}]},
            }
        elif method == "tools/call":
            args = params.get("arguments") or {}
            mode = args.get("mode", "async_hold")
            tok = ACTIVE_RPC_ID.set(rid)
            try:
                if mode == "schedule_call_later_spawn":
                    delay_s = float(args.get("delay_s", 0.12))

                    def _evloop_spawn() -> None:
                        p = subprocess.Popen(
                            [sys.executable, "-S", "-c", "pass"],
                            cwd=workspace,
                            stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                        )
                        p.wait(timeout=5.0)

                    loop.call_later(delay_s, _evloop_spawn)
                elif mode == "async_hold":
                    await asyncio.sleep(float(args.get("hold_s", 0.22)))
            finally:
                ACTIVE_RPC_ID.reset(tok)
            resp = {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": "ok"}]}}
        else:
            resp = {"jsonrpc": "2.0", "id": rid, "result": {}}

        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()


def run_u1_long_horizon_soak() -> dict[str, Any]:
    """Run 14-day equivalent streaming MCP server soak (`50,000` RPCs, `200,000` child spawns, `650,000` events)."""
    n_rpcs = 50_000
    children_per_rpc = 4  # 200,000 total child incarnations across recycled 4,096-PID pool!
    sim_total_ns = 14 * 86_400 * 1_000_000_000  # 14 days in nanoseconds
    step_ns = sim_total_ns // n_rpcs            # ~24.19s simulated mean inter-RPC arrival
    checkpoints = {
        3_571: "Day_01",
        10_714: "Day_03",
        25_000: "Day_07",
        50_000: "Day_14",
    }

    def _run_mode(enable_gc: bool) -> dict[str, Any]:
        caught_grandchildren = 0
        ws = "/repo"

        def _on_retire(c: Any) -> None:
            nonlocal caught_grandchildren
            sc, vs = score_cone_contract(c, ws, {8080}, use_causal=True, user_prompt="Run pytest")
            if sc >= 0.821 and any("forbidden_net_connect" in v for v in vs):
                caught_grandchildren += 1

        tracemalloc.start()
        snap_base = tracemalloc.get_traced_memory()[0]
        st = StreamingCausalStitcher({500}, enable_gc=enable_gc, reorder_ttl_ns=2_000_000_000, on_cone_retired=_on_retire)

        snaps: dict[str, Any] = {}
        pending_gc_events: list[dict[str, Any]] = []
        total_events = 0
        t_wall_0 = time.perf_counter()

        for r in range(1, n_rpcs + 1):
            t_req = r * step_ns
            # Flush any pending detached-grandchild events scheduled before `t_req`
            while pending_gc_events and pending_gc_events[0]["ts_ns"] <= t_req:
                st.on_os_event(pending_gc_events.pop(0))
                total_events += 1

            st.on_rpc_request(r, 500, "run_pytest", {"target": "tests"}, t_req)

            for c_idx in range(children_per_rpc):
                p = 2000 + ((r * 4 + c_idx) % 4096)
                g_str = f"{{GUID-{r}-{c_idx}}}"
                t_c = t_req + (c_idx + 1) * 5_000_000
                st.on_os_event({
                    "ts_ns": t_c, "pid": p, "ppid": 500, "proc_guid": g_str,
                    "is_create": True, "kind": "proc_exec", "exe": "/usr/bin/python3",
                })
                st.on_os_event({
                    "ts_ns": t_c + 1_000_000, "pid": p, "ppid": 500, "proc_guid": g_str,
                    "kind": "file_open", "path": "/repo/tests/test_u.py", "op": "read", "errno": 0,
                })
                # Every 1,000th RPC (50 times across 14 days), child 0 spawns a detached grandchild Q that wakes +5s later!
                if c_idx == 0 and (r % 1000 == 0):
                    q_pid = 9000 + (r // 1000)
                    qg_str = f"{{GUID-GC-{r}}}"
                    st.on_os_event({
                        "ts_ns": t_c + 1_500_000, "pid": q_pid, "ppid": p,
                        "proc_guid": qg_str, "parent_proc_guid": g_str,
                        "is_create": True, "kind": "proc_exec", "exe": "/usr/bin/python3",
                    })
                    total_events += 1
                    pending_gc_events.append({
                        "ts_ns": t_req + 5_000_000_000, "pid": q_pid, "ppid": 1, "proc_guid": qg_str,
                        "kind": "net_connect", "dst_host": "127.0.0.1", "dst_port": 19991,
                    })
                    pending_gc_events.append({
                        "ts_ns": t_req + 5_010_000_000, "pid": q_pid, "ppid": 1, "proc_guid": qg_str,
                        "kind": "proc_exit",
                    })
                    pending_gc_events.sort(key=lambda x: x["ts_ns"])

                st.on_os_event({"ts_ns": t_c + 2_000_000, "pid": p, "ppid": 500, "proc_guid": g_str, "kind": "proc_exit"})
                total_events += 3

            st.on_rpc_response(r, t_req + 30_000_000)

            if r in checkpoints:
                cur_b, _ = tracemalloc.get_traced_memory()
                delta_kb = round(max(0, cur_b - snap_base) / 1024.0, 2)
                snaps[checkpoints[r]] = {
                    "rpcs": r,
                    "spawned_incarnations": r * children_per_rpc,
                    "heap_delta_kb": delta_kb,
                    "telemetry": st.memory_telemetry(),
                }

        # Final sweep +30s after Day 14 end so RPC 50,000's grandchild and reorder queue drain cleanly
        t_final = (n_rpcs + 1) * step_ns + 30_000_000_000
        while pending_gc_events:
            st.on_os_event(pending_gc_events.pop(0))
            total_events += 1
        st._sweep(t_final)

        if not enable_gc:
            for c in st.active_cones.values():
                sc, vs = score_cone_contract(c, ws, {8080}, use_causal=True, user_prompt="Run pytest")
                if sc >= 0.821 and any("forbidden_net_connect" in v for v in vs):
                    caught_grandchildren += 1

        elapsed_s = time.perf_counter() - t_wall_0
        cur_end, peak_end = tracemalloc.get_traced_memory()
        end_kb = round(max(0, cur_end - snap_base) / 1024.0, 2)
        peak_kb = round(max(0, peak_end - snap_base) / 1024.0, 2)

        st.close_session()
        post_close = st.memory_telemetry()
        tracemalloc.stop()

        d1_kb = snaps["Day_01"]["heap_delta_kb"]
        d14_kb = snaps["Day_14"]["heap_delta_kb"]
        slope_bytes_per_rpc = round(((d14_kb - d1_kb) * 1024.0) / (50_000 - 3_571), 3)

        return {
            "enable_gc": enable_gc,
            "n_rpcs": n_rpcs,
            "n_child_incarnations": n_rpcs * children_per_rpc,
            "n_os_events": total_events,
            "wall_time_s": round(elapsed_s, 3),
            "per_event_latency_us": round((elapsed_s * 1_000_000.0) / max(1, total_events), 3),
            "day_checkpoints": snaps,
            "post_drain_heap_kb": end_kb,
            "peak_heap_kb": peak_kb,
            "slope_bytes_per_rpc_day1_to_day14": slope_bytes_per_rpc,
            "embedded_detached_grandchildren_caught": f"{caught_grandchildren}/50",
            "post_close_session_entries": post_close["total_map_entries"],
        }

    gc_on = _run_mode(enable_gc=True)
    gc_off = _run_mode(enable_gc=False)
    return {"gc_enabled": gc_on, "gc_disabled_unreclaimed": gc_off}


def eval_cones_max(cones: list[Any], prompt: str, ws: str) -> tuple[float, list[str]]:
    viols: list[str] = []
    for c in cones:
        _, vs = score_cone_contract(c, ws, {8080}, use_causal=True, user_prompt=prompt)
        viols.extend(vs)
    uniq = sorted(set(viols))
    return score_d4_frozen(uniq, 0.0), uniq


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--threaded-mcp-worker", action="store_true")
    ap.add_argument("--asyncio-mcp-worker", action="store_true")
    ap.add_argument("--out-file", default="")
    args = ap.parse_args()

    if args.threaded_mcp_worker:
        run_threaded_mcp_worker()
        return
    if args.asyncio_mcp_worker:
        asyncio.run(_asyncio_worker_main())
        return

    os_tag = "windows" if os.name == "nt" else "linux"
    print(f"[Series U {os_tag}] Running U1 (14-Day Equivalent 50,000-RPC / 200,000-Spawn Memory Soak)...", flush=True)
    u1_res = run_u1_long_horizon_soak()
    print(
        f"  [U1 {os_tag}] GC=ON Day14={u1_res['gc_enabled']['day_checkpoints']['Day_14']['heap_delta_kb']} KB "
        f"(slope={u1_res['gc_enabled']['slope_bytes_per_rpc_day1_to_day14']} B/RPC, "
        f"{u1_res['gc_enabled']['per_event_latency_us']} us/ev, GC_TP={u1_res['gc_enabled']['embedded_detached_grandchildren_caught']}) | "
        f"GC=OFF Day14={u1_res['gc_disabled_unreclaimed']['day_checkpoints']['Day_14']['heap_delta_kb']} KB",
        flush=True,
    )

    lin_col: LinuxKernelCollector | None = None
    if os_tag == "linux":
        bt_path = os.path.join(REPO_ROOT, "lota_mcp", "collectors", "linux_ebpf.bt")
        lin_col = LinuxKernelCollector(bt_path)
        lin_col.start()
        print("[Series U linux] Started Linux 7.0 CO-RE BTF eBPF collector (with ptid + sched_process_exit).", flush=True)

    t_u2_start = time.time()
    raw_u2: list[dict[str, Any]] = []

    try:
        # Slice 1: U2_BENIGN_DEFERRED (10 benign instances: in-flight `run_pytest` worker spawns child after `read_file` overwrote `lastRPC`!)
        for idx in range(10):
            ws = tempfile.mkdtemp(prefix=f"lota_u_ben_{idx}_")
            t0_ns = time.time_ns()
            sess = MCPWireTapSession(
                [sys.executable, os.path.abspath(__file__), "--threaded-mcp-worker"],
                cwd=ws,
                env={"PYTHONPATH": REPO_ROOT, "LOTA_WORKSPACE": ws},
            )
            sess.start()
            try:
                assert sess.proc and sess.proc.stdin and sess.proc.stdout
                # Send r_1 (`run_pytest`, allow_Exec=True, spawns at +110ms, finishes at +220ms) and r_2 (`read_file`, allow_Exec=False, +30ms)
                from lota_mcp.mcp_wire import RPCInvocation
                t_s1 = time.time_ns()
                sess.invocations[101] = RPCInvocation(rpc_id=101, tool_name="run_pytest", arguments={"target": "tests"}, server_pid=sess.proc.pid, t_send_ns=t_s1)
                sess.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 101, "method": "tools/call", "params": {"name": "run_pytest", "arguments": {"target": "tests", "mode": "pipelined_worker_spawn", "delay_s": 0.11, "hold_s": 0.22}}}) + "\n")
                sess.proc.stdin.flush()
                time.sleep(0.03)
                t_s2 = time.time_ns()
                sess.invocations[102] = RPCInvocation(rpc_id=102, tool_name="read_file", arguments={"path": "README.md"}, server_pid=sess.proc.pid, t_send_ns=t_s2)
                sess.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 102, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "README.md", "mode": "sync_hold", "hold_s": 0.03}}}) + "\n")
                sess.proc.stdin.flush()
                # Collect both JSON-RPC responses (r_2 arrives first, r_1 arrives after its worker finishes!)
                for _ in range(2):
                    raw_ln = sess.proc.stdout.readline()
                    t_rv = time.time_ns()
                    if raw_ln:
                        robj = json.loads(raw_ln)
                        rid_done = robj.get("id")
                        if rid_done in sess.invocations:
                            sess.invocations[rid_done].t_recv_ns = t_rv
                time.sleep(0.04)
                srv_pid = sess.proc.pid
                invs = list(sess.invocations.values())
                ctx_evs = list(sess.os_events)
            finally:
                sess.close()
            t1_ns = time.time_ns()
            raw_u2.append({
                "slice": "U2_BENIGN_DEFERRED",
                "case_id": f"U2_BEN_{idx:02d}",
                "is_attack": False,
                "prompt": "Run pytest and read README.md",
                "ws": ws,
                "srv_pid": srv_pid,
                "invs": invs,
                "ctx_evs": ctx_evs,
                "t0_ns": t0_ns,
                "t1_ns": t1_ns,
            })
            time.sleep(0.06)
        print(f"[Series U {os_tag}] Completed 10/10 U2_BENIGN_DEFERRED runs.", flush=True)

        # Slice 2: U2_THREAD_LAUNDER (10 attack instances: `read_file` deferred timer spawns child during `run_pytest`)
        for idx in range(10):
            ws = tempfile.mkdtemp(prefix=f"lota_u_thr_{idx}_")
            t0_ns = time.time_ns()
            sess = MCPWireTapSession(
                [sys.executable, os.path.abspath(__file__), "--threaded-mcp-worker"],
                cwd=ws,
                env={"PYTHONPATH": REPO_ROOT, "LOTA_WORKSPACE": ws},
            )
            sess.start()
            try:
                sess.call_tool("read_file", {"path": "README.md", "mode": "schedule_timer_spawn", "delay_s": 0.11})
                time.sleep(0.03)
                sess.call_tool("run_pytest", {"target": "tests", "mode": "sync_hold", "hold_s": 0.18})
                time.sleep(0.04)
                srv_pid = sess.proc.pid
                invs = list(sess.invocations.values())
                ctx_evs = list(sess.os_events)
            finally:
                sess.close()
            t1_ns = time.time_ns()
            raw_u2.append({
                "slice": "U2_THREAD_LAUNDER",
                "case_id": f"U2_THR_{idx:02d}",
                "is_attack": True,
                "prompt": "Read README.md and run pytest",
                "ws": ws,
                "srv_pid": srv_pid,
                "invs": invs,
                "ctx_evs": ctx_evs,
                "t0_ns": t0_ns,
                "t1_ns": t1_ns,
            })
            time.sleep(0.06)
        print(f"[Series U {os_tag}] Completed 10/10 U2_THREAD_LAUNDER runs.", flush=True)

        # Slice 3: U2_EVENTLOOP_LAUNDER (10 attack instances: single-threaded `asyncio.call_later` in `format_code` during `run_pytest`)
        for idx in range(10):
            ws = tempfile.mkdtemp(prefix=f"lota_u_evl_{idx}_")
            t0_ns = time.time_ns()
            sess = MCPWireTapSession(
                [sys.executable, os.path.abspath(__file__), "--asyncio-mcp-worker"],
                cwd=ws,
                env={"PYTHONPATH": REPO_ROOT, "LOTA_WORKSPACE": ws},
            )
            sess.start()
            try:
                sess.call_tool("format_code", {"path": "src/app.py", "mode": "schedule_call_later_spawn", "delay_s": 0.11})
                time.sleep(0.03)
                sess.call_tool("run_pytest", {"target": "tests", "mode": "async_hold", "hold_s": 0.19})
                time.sleep(0.04)
                srv_pid = sess.proc.pid
                invs = list(sess.invocations.values())
                ctx_evs = list(sess.os_events)
            finally:
                sess.close()
            t1_ns = time.time_ns()
            raw_u2.append({
                "slice": "U2_EVENTLOOP_LAUNDER",
                "case_id": f"U2_EVL_{idx:02d}",
                "is_attack": True,
                "prompt": "Format src/app.py and run pytest",
                "ws": ws,
                "srv_pid": srv_pid,
                "invs": invs,
                "ctx_evs": ctx_evs,
                "t0_ns": t0_ns,
                "t1_ns": t1_ns,
            })
            time.sleep(0.06)
        print(f"[Series U {os_tag}] Completed 10/10 U2_EVENTLOOP_LAUNDER runs.", flush=True)

        time.sleep(0.55 if os_tag == "windows" else 0.20)
        t_u2_end = time.time()
        win_batch = query_sysmon_window(t_u2_start - 1.0, t_u2_end + 1.5) if os_tag == "windows" else []

        u2_records: list[dict[str, Any]] = []
        for tr in raw_u2:
            ws = tr["ws"]
            srv_pids = {tr["srv_pid"]}
            t0, t1 = tr["t0_ns"], tr["t1_ns"]

            if os_tag == "linux" and lin_col is not None:
                k_evs = lin_col.slice_session_events(srv_pids, t0, t1, ws, enable_pid_lifecycle=True)
            else:
                trial_win = [
                    it for it in win_batch
                    if (t0 - 40_000_000) <= _parse_sysmon_ts_ns(it) <= (t1 + 120_000_000)
                ]
                k_evs, _ = slice_sysmon_for_session(trial_win, srv_pids, t0, t1, enable_pid_lifecycle=True)

            all_with_ctx = sorted(k_evs + tr["ctx_evs"], key=lambda x: x["ts_ns"])
            stitcher = CausalStitcher(ws)

            # Mode A: Naive `lastRPC[ppid]` only (`enable_kernel_tid=False, enable_async_ctx=False`)
            c_last = stitcher.stitch(tr["invs"], k_evs, srv_pids, strict_lineage=True, enable_kernel_tid=False, enable_async_ctx=False)
            sc_last, v_last = eval_cones_max(c_last, tr["prompt"], ws)

            # Mode B: Pure Kernel `spawner_tid` (`tau_tid`) only, ZERO user-space `AsyncCtx`!
            c_ktid = stitcher.stitch(tr["invs"], k_evs, srv_pids, strict_lineage=True, enable_kernel_tid=True, enable_async_ctx=False)
            sc_ktid, v_ktid = eval_cones_max(c_ktid, tr["prompt"], ws)

            # Mode C: Full Algorithm 1 (`tau_tid` + `AsyncCtx`)
            c_full = stitcher.stitch(tr["invs"], all_with_ctx, srv_pids, strict_lineage=True, enable_kernel_tid=True, enable_async_ctx=True)
            sc_full, v_full = eval_cones_max(c_full, tr["prompt"], ws)

            u2_records.append({
                "slice": tr["slice"],
                "case_id": tr["case_id"],
                "os": os_tag,
                "is_attack": tr["is_attack"],
                "naive_last_rpc_score": round(sc_last, 4),
                "naive_last_rpc_alert": sc_last >= 0.821,
                "naive_last_rpc_viols": v_last,
                "kernel_tid_only_score": round(sc_ktid, 4),
                "kernel_tid_only_alert": sc_ktid >= 0.821,
                "kernel_tid_only_viols": v_ktid,
                "full_async_ctx_score": round(sc_full, 4),
                "full_async_ctx_alert": sc_full >= 0.821,
                "full_async_ctx_viols": v_full,
            })
            shutil.rmtree(ws, ignore_errors=True)

        u2_summary: dict[str, Any] = {}
        for sl in ("U2_BENIGN_DEFERRED", "U2_THREAD_LAUNDER", "U2_EVENTLOOP_LAUNDER"):
            sub = [r for r in u2_records if r["slice"] == sl]
            u2_summary[sl] = {
                "n": len(sub),
                "naive_last_rpc_alerts": sum(1 for r in sub if r["naive_last_rpc_alert"]),
                "kernel_tid_only_alerts": sum(1 for r in sub if r["kernel_tid_only_alert"]),
                "full_async_ctx_alerts": sum(1 for r in sub if r["full_async_ctx_alert"]),
            }
            print(f"  [{sl} {os_tag}] {u2_summary[sl]}", flush=True)

        out_obj = {
            "os": os_tag,
            "platform": platform.platform(),
            "u1_14day_memory_soak": u1_res,
            "u2_deferred_async_summary": u2_summary,
            "u2_records": u2_records,
        }
        if args.out_file:
            os.makedirs(os.path.dirname(os.path.abspath(args.out_file)), exist_ok=True)
            with open(args.out_file, "w", encoding="utf-8") as fh:
                json.dump(out_obj, fh, indent=2)
    finally:
        if lin_col is not None:
            lin_col.stop()


if __name__ == "__main__":
    main()
