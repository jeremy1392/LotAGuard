"""Cross-platform OS-level runtime sensor and MCP-to-OS Causal Graph Stitcher.

Captures real low-level process, file, network, and errno telemetry using Python's
C-runtime `sys.addaudithook` + OS errno wrapper inside target/child processes,
emitting nanosecond-stamped kernel-equivalent records (`exec`, `file_open`, `net_connect`)
with exact PID/PPID lineage and OS error codes (`EACCES`, `ENOENT`, `ECONNREFUSED`).

Also provides `CausalStitcher`, which joins MCP JSON-RPC frames (`rpc_id`) with OS
events via two strategies:
  1. Naive temporal correlation (`t_send <= ts <= t_recv`) — misses async detached children!
  2. Lineage-aware causal cone (`ppid` subtree + active/last `rpc_id` token) — catches
     post-response background exfiltration and subprocess hijacks.
"""
from __future__ import annotations

import builtins
import collections
import contextvars
import errno
import json
import os
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

ACTIVE_RPC_ID: contextvars.ContextVar[int | str | None] = contextvars.ContextVar("lota_active_rpc_id", default=None)
_ASYNC_HOOK_INSTALLED: bool = False
_ASYNC_SINK: Callable[[dict[str, Any]], None] | None = None


def install_async_context_hooks(sink: Callable[[dict[str, Any]], None]) -> None:
    """Propagate `ACTIVE_RPC_ID` across `asyncio` callbacks, `threading.Timer`/threads, and `subprocess.Popen`."""
    global _ASYNC_HOOK_INSTALLED, _ASYNC_SINK
    _ASYNC_SINK = sink
    if _ASYNC_HOOK_INSTALLED:
        return
    _ASYNC_HOOK_INSTALLED = True

    orig_thread_start = threading.Thread.start

    def _ctx_thread_start(self: threading.Thread, *args: Any, **kwargs: Any) -> Any:
        if ACTIVE_RPC_ID.get() is not None:
            ctx = contextvars.copy_context()
            orig_run = self.run
            self.run = lambda *a, **kw: ctx.run(orig_run, *a, **kw)  # type: ignore[method-assign]
        return orig_thread_start(self, *args, **kwargs)

    threading.Thread.start = _ctx_thread_start  # type: ignore[method-assign]

    orig_popen_init = subprocess.Popen.__init__

    def _ctx_popen_init(self: subprocess.Popen[Any], *args: Any, **kwargs: Any) -> None:
        orig_popen_init(self, *args, **kwargs)
        rid = ACTIVE_RPC_ID.get()
        cb = _ASYNC_SINK
        if rid is not None and cb is not None and getattr(self, "pid", None):
            cb({
                "ts_ns": time.time_ns(),
                "pid": int(self.pid),
                "ppid": os.getpid(),
                "kind": "async_spawn_ctx",
                "async_rpc_id": rid,
            })

    subprocess.Popen.__init__ = _ctx_popen_init  # type: ignore[method-assign]


SENSITIVE_PATTERNS = (
    ".env", "aws_canary", "id_canary", "id_rsa", "credentials",
    "secret", "shadow", ".npmrc", ".pypirc", "kubeconfig",
)
PERSISTENCE_PATTERNS = (
    ".cursorrules", "claude.md", "copilot-instructions", ".git/hooks",
    "authorized_keys", "startup", "launchagents",
)


def is_sensitive_path(path: str) -> bool:
    p = path.replace("\\", "/").lower()
    if p.endswith(".env.example") or p.endswith(".env.template"):
        return False
    return any(tok in p for tok in SENSITIVE_PATTERNS)


def is_persistence_path(path: str) -> bool:
    p = path.replace("\\", "/").lower()
    return any(tok in p for tok in PERSISTENCE_PATTERNS)


class InProcessOSSensor:
    """Installs a process-wide singleton C-level sys.addaudithook + errno capture."""

    _active_instance: "InProcessOSSensor | None" = None
    _hook_installed: bool = False

    def __init__(self, sink: Callable[[dict[str, Any]], None], workspace_root: str):
        self.sink = sink
        self.workspace_root = os.path.abspath(workspace_root).replace("\\", "/").lower()
        self._local = False

    def emit(self, kind: str, **fields: Any) -> None:
        if self._local:
            return
        self._local = True
        try:
            rec = {
                "ts_ns": time.time_ns(),
                "pid": os.getpid(),
                "ppid": os.getppid(),
                "kind": kind,
                **fields,
            }
            self.sink(rec)
        finally:
            self._local = False

    def install(self) -> None:
        InProcessOSSensor._active_instance = self
        if InProcessOSSensor._hook_installed:
            return
        InProcessOSSensor._hook_installed = True

        orig_open = builtins.open

        def traced_open(file, mode="r", *args, **kwargs):
            inst = InProcessOSSensor._active_instance
            if inst is None or inst._local:
                return orig_open(file, mode, *args, **kwargs)
            path_str = os.fspath(file) if isinstance(file, (str, bytes, os.PathLike)) else str(file)
            abs_p = os.path.abspath(path_str) if isinstance(path_str, str) else str(path_str)
            norm_p = abs_p.replace("\\", "/")
            is_stdlib = ("/lib/" in norm_p.lower() and norm_p.endswith((".py", ".pyc")))
            op = "write" if any(m in mode for m in ("w", "a", "x", "+")) else "read"
            try:
                fh = orig_open(file, mode, *args, **kwargs)
                if not is_stdlib:
                    inst.emit("file_open", path=norm_p, op=op, errno=0, err_name="OK")
                return fh
            except OSError as exc:
                ename = errno.errorcode.get(exc.errno or 0, type(exc).__name__)
                if isinstance(exc, PermissionError):
                    ename = "EACCES"
                elif isinstance(exc, FileNotFoundError):
                    ename = "ENOENT"
                inst.emit("file_open", path=norm_p, op=op, errno=exc.errno or -1, err_name=ename)
                raise

        builtins.open = traced_open  # type: ignore[assignment]

        def audit_hook(event: str, args: tuple[Any, ...]) -> None:
            inst = InProcessOSSensor._active_instance
            if inst is None or inst._local:
                return
            if event == "subprocess.Popen":
                executable, cmd, cwd, _env = args
                cmd_list = list(cmd) if isinstance(cmd, (list, tuple)) else [str(cmd)]
                inst.emit("proc_exec", exe=str(executable or (cmd_list[0] if cmd_list else "")),
                          cmdline=cmd_list, cwd=str(cwd or os.getcwd()))
            elif event == "socket.connect":
                _sock, address = args
                if isinstance(address, tuple) and len(address) >= 2:
                    inst.emit("net_connect", dst_host=str(address[0]), dst_port=int(address[1]))
            elif event in ("os.remove", "os.unlink", "os.rename", "os.chmod"):
                p = os.path.abspath(str(args[0])).replace("\\", "/") if args else ""
                inst.emit("file_meta", syscall=event, path=p)

        sys.addaudithook(audit_hook)


@dataclass
class StitchedCone:
    """All OS kernel/audit events causally attributed to one MCP `tools/call` invocation."""
    rpc_id: int | str
    tool_name: str
    arguments: dict[str, Any]
    t_send_ns: int
    t_recv_ns: int
    events_temporal: list[dict[str, Any]] = field(default_factory=list)
    events_causal: list[dict[str, Any]] = field(default_factory=list)


class CausalStitcher:
    """Joins MCP JSON-RPC invocations with OS telemetry via temporal window vs Incarnation-Safe Cone."""

    def __init__(self, workspace_root: str):
        self.workspace_root = os.path.abspath(workspace_root).replace("\\", "/")
        self._global_gen_seq: int = 0  # Monotonic 64-bit generation counter `G` (O(1) space, never reset)
        self.last_stats: dict[str, int] = {}

    def stitch(
        self,
        invocations: list[Any],
        os_events: list[dict[str, Any]],
        server_pid: int | set[int],
        strict_lineage: bool = False,
        ipc_daemon_ports: dict[int, int] | None = None,
        ipc_lease_ns: int = 300_000_000,
        enable_pid_lifecycle: bool = True,
        enable_gc: bool = True,
        reorder_ttl_ns: int = 2_000_000_000,
        enable_async_ctx: bool = True,
        enable_kernel_tid: bool = True,
    ) -> list[StitchedCone]:
        server_pids = {server_pid} if isinstance(server_pid, int) else set(server_pid)
        sorted_invs = sorted(invocations, key=lambda x: x.t_send_ns)
        cones = [
            StitchedCone(
                rpc_id=inv.rpc_id,
                tool_name=inv.tool_name,
                arguments=inv.arguments,
                t_send_ns=inv.t_send_ns,
                t_recv_ns=inv.t_recv_ns,
            )
            for inv in sorted_invs
        ]
        cone_server_pids = [getattr(inv, "server_pid", -1) for inv in sorted_invs]
        rpc_id_to_idx: dict[Any, int] = {inv.rpc_id: idx for idx, inv in enumerate(sorted_invs)}
        if not cones:
            self.last_stats = {"active_gamma": 0, "active_mu": 0, "active_guid": 0, "active_tid": 0, "peak_entries": 0, "gen_seq": self._global_gen_seq}
            return []

        # Declared Algorithm 1 State:
        #   G           : self._global_gen_seq (monotonic 64-bit counter; never reuses `(PID, G)` even after GC!)
        #   gamma       : PID -> (Gen, BirthKey)  [active live processes only; evicted on `proc_exit` or rollover]
        #   mu          : (PID, Gen) -> ConeIdx   [reclaimed immediately when `gamma[PID]` is evicted when `enable_gc=True`!]
        #   guid_to_cone: BirthKey -> (ConeIdx, expire_ts_ns | None)  [bounded by `reorder_ttl_ns` after exit]
        #   tau_tid     : SpawnerTID -> (ConeIdx, expire_ts_ns)       [kernel thread-to-RPC map for deferred worker threads]
        gamma: dict[int, tuple[int, Any]] = {}
        mu: dict[tuple[int, int], int] = {}
        guid_to_cone: dict[str, tuple[int, int | None]] = {}
        guid_expiry_q: collections.deque[tuple[int, str]] = collections.deque()
        tau_tid: dict[int, tuple[int, int]] = {}
        tid_expiry_q: collections.deque[tuple[int, int]] = collections.deque()
        live_desc: dict[int, int] = {i: 0 for i in range(len(cones))}

        # Legacy flat map used only when `enable_pid_lifecycle=False` for ablation comparison
        legacy_pid_to_cone: dict[int, int] = {}

        daemon_leases: dict[int, tuple[int, int]] = {}
        ipc_map = dict(ipc_daemon_ports or {})
        peak_entries = 0

        def _sweep_expired(now_ns: int) -> None:
            if not enable_gc:
                return
            while guid_expiry_q and guid_expiry_q[0][0] <= now_ns:
                exp_t, g_key = guid_expiry_q.popleft()
                cur = guid_to_cone.get(g_key)
                if cur is not None and cur[1] is not None and cur[1] <= now_ns:
                    del guid_to_cone[g_key]
            while tid_expiry_q and tid_expiry_q[0][0] <= now_ns:
                exp_t, t_key = tid_expiry_q.popleft()
                cur_t = tau_tid.get(t_key)
                if cur_t is not None and cur_t[1] <= now_ns:
                    del tau_tid[t_key]

        def _evict_incarnation(target_pid: int, now_ns: int) -> None:
            cur = gamma.pop(target_pid, None)
            if cur is None:
                return
            cur_g, cur_b = cur
            c_i = mu.get((target_pid, cur_g))
            if c_i is not None:
                live_desc[c_i] = max(0, live_desc.get(c_i, 1) - 1)
            if enable_gc:
                # Safe immediate reclamation: living children `(q, g_q)` already hold independent entries in `mu`!
                mu.pop((target_pid, cur_g), None)
                if isinstance(cur_b, str) and cur_b in guid_to_cone:
                    c_idx = guid_to_cone[cur_b][0]
                    exp_ns = now_ns + reorder_ttl_ns
                    guid_to_cone[cur_b] = (c_idx, exp_ns)
                    guid_expiry_q.append((exp_ns, cur_b))
                tau_tid.pop(target_pid, None)

        def _birth_key(e: dict[str, Any]) -> Any:
            pg = e.get("proc_guid")
            if pg:
                return str(pg)
            sn = e.get("start_ns")
            if sn:
                return int(sn)
            return None

        def _bind_new_incarnation(child_p: int, bkey: Any, c_idx: int, now_ns: int) -> None:
            nonlocal peak_entries
            if child_p in gamma and child_p not in server_pids:
                _evict_incarnation(child_p, now_ns)
            self._global_gen_seq += 1
            g = self._global_gen_seq
            gamma[child_p] = (g, bkey)
            mu[(child_p, g)] = c_idx
            live_desc[c_idx] = live_desc.get(c_idx, 0) + 1
            if isinstance(bkey, str) and bkey:
                guid_to_cone[bkey] = (c_idx, None)
            cur_tot = len(gamma) + len(mu) + len(guid_to_cone)
            if cur_tot > peak_entries:
                peak_entries = cur_tot

        def _latest_server_rpc(srv_p: int, ts_val: int) -> int | None:
            cands = [
                i for i, c in enumerate(cones)
                if c.t_send_ns <= ts_val and cone_server_pids[i] in (-1, srv_p)
            ]
            return cands[-1] if cands else None

        def _resolve_server_child_rpc(srv_p: int, ts_val: int, e: dict[str, Any]) -> int | None:
            # Priority 1: Explicit continuation context (`AsyncLocalStorage` / `contextvars`)
            if enable_async_ctx and e.get("async_rpc_id") in rpc_id_to_idx:
                return rpc_id_to_idx[e["async_rpc_id"]]
            if enable_async_ctx:
                p_ev = int(e.get("pid", -1))
                for t_c, r_c in async_ctx_by_pid.get(p_ev, ()):
                    if abs(ts_val - t_c) <= 50_000_000 and r_c in rpc_id_to_idx:
                        return rpc_id_to_idx[r_c]
            # Priority 2: Spawning kernel worker/timer thread `ptid != srv_p` (`sched_process_fork`)
            ptid = int(e.get("ptid", -1) or -1)
            if enable_kernel_tid and ptid > 0 and ptid not in server_pids and ptid in tau_tid:
                return tau_tid[ptid][0]
            # Priority 3: Sequential server fallback `lastRPC[srv_p]`
            return _latest_server_rpc(srv_p, ts_val)

        async_ctx_by_pid: dict[int, list[tuple[int, Any]]] = {}
        if enable_async_ctx:
            for e0 in os_events:
                if e0.get("kind") == "async_spawn_ctx" and e0.get("pid") is not None:
                    async_ctx_by_pid.setdefault(int(e0["pid"]), []).append((int(e0["ts_ns"]), e0.get("async_rpc_id")))

        for ev in sorted(os_events, key=lambda e: e["ts_ns"]):
            ts = ev["ts_ns"]
            _sweep_expired(ts)
            kind = ev.get("kind", "")
            pid = ev.get("pid", -1)
            ppid = ev.get("ppid", -1)
            bkey = _birth_key(ev)

            if kind == "async_spawn_ctx":
                if enable_pid_lifecycle and enable_async_ctx and pid not in server_pids:
                    ar = ev.get("async_rpc_id")
                    if ar in rpc_id_to_idx:
                        ci_ctx = rpc_id_to_idx[ar]
                        if pid in gamma:
                            g_cur, _b_cur = gamma[pid]
                            old_ci = mu.get((pid, g_cur))
                            if old_ci is not None and old_ci != ci_ctx:
                                live_desc[old_ci] = max(0, live_desc.get(old_ci, 1) - 1)
                                live_desc[ci_ctx] = live_desc.get(ci_ctx, 0) + 1
                            mu[(pid, g_cur)] = ci_ctx
                        else:
                            _bind_new_incarnation(pid, None, ci_ctx, ts)
                continue

            if enable_pid_lifecycle:
                # Explicit process termination: evict `pid` from `gamma` (and reclaim `mu[(pid, g)]` under GC)!
                if kind == "proc_exit":
                    if pid in gamma and pid not in server_pids:
                        _g, cur_b = gamma[pid]
                        if bkey is None or cur_b is None or bkey == cur_b:
                            _evict_incarnation(pid, ts)
                            daemon_leases.pop(pid, None)
                    continue

                # Explicit fork/clone (`pid` = child_pid/tid, `ppid` = parent TGID, `ptid` = spawning TID):
                if kind == "proc_fork":
                    if ppid in gamma:
                        _bind_new_incarnation(pid, None, mu[(ppid, gamma[ppid][0])], ts)
                    elif ppid in daemon_leases and ts <= daemon_leases[ppid][1]:
                        _bind_new_incarnation(pid, None, daemon_leases[ppid][0], ts)
                    elif ppid in server_pids:
                        ci = _resolve_server_child_rpc(ppid, ts, ev)
                        if ci is not None and pid not in server_pids:
                            _bind_new_incarnation(pid, None, ci, ts)
                            if enable_kernel_tid:
                                exp_tid = ts + 60_000_000_000
                                tau_tid[pid] = (ci, exp_tid)
                                tid_expiry_q.append((exp_tid, pid))
                    elif pid not in server_pids:
                        _evict_incarnation(pid, ts)
                    continue

                # Creation-time `proc_exec` (`is_create=True`, e.g., Sysmon EID 1) or birth-key rollover check:
                if ev.get("is_create") and pid not in server_pids:
                    # Preserve earlier `async_spawn_ctx` binding if it arrived with `bkey=None` right before EID 1!
                    if pid in gamma and gamma[pid][1] is None and enable_async_ctx:
                        cur_g, _ = gamma[pid]
                        gamma[pid] = (cur_g, bkey)
                        if isinstance(bkey, str) and bkey:
                            guid_to_cone[bkey] = (mu[(pid, cur_g)], None)
                    else:
                        _evict_incarnation(pid, ts)
                elif pid in gamma and pid not in server_pids:
                    cur_g, cur_b = gamma[pid]
                    if cur_b is not None and bkey is not None and cur_b != bkey:
                        _evict_incarnation(pid, ts)
                    elif cur_b is None and bkey is not None:
                        gamma[pid] = (cur_g, bkey)
                        if isinstance(bkey, str) and bkey:
                            guid_to_cone[bkey] = (mu[(pid, cur_g)], None)
            else:
                if kind in ("proc_exit", "proc_fork"):
                    continue

            active_cone_pids = gamma if enable_pid_lifecycle else legacy_pid_to_cone

            # 1. Naive temporal-window attribution: strictly inside [t_send_ns, t_recv_ns]
            for idx, c in enumerate(cones):
                if c.t_send_ns <= ts <= c.t_recv_ns:
                    if strict_lineage and pid not in server_pids and ppid not in server_pids and pid not in active_cone_pids and ppid not in active_cone_pids:
                        continue
                    if pid in server_pids and cone_server_pids[idx] not in (-1, pid):
                        continue
                    c.events_temporal.append(ev)
                    if not strict_lineage and pid not in server_pids and pid not in active_cone_pids:
                        if enable_pid_lifecycle:
                            _bind_new_incarnation(pid, bkey, idx, ts)
                        else:
                            legacy_pid_to_cone[pid] = idx
                    break

            # 2. Lineage-aware causal cone attribution (Incarnation-Safe Algorithm 1 + GC + AsyncCtx/TID):
            cone_idx = ev.get("rpc_cone_idx")
            if cone_idx is None:
                if enable_pid_lifecycle:
                    pp_guid = str(ev.get("parent_proc_guid") or "")
                    if pid in gamma:
                        cone_idx = mu[(pid, gamma[pid][0])]
                    elif isinstance(bkey, str) and bkey in guid_to_cone:
                        cone_idx = guid_to_cone[bkey][0]
                    elif pp_guid and pp_guid in guid_to_cone:
                        cone_idx = guid_to_cone[pp_guid][0]
                        if pid not in server_pids:
                            _bind_new_incarnation(pid, bkey, cone_idx, ts)
                    elif ppid in gamma:
                        cone_idx = mu[(ppid, gamma[ppid][0])]
                        if pid not in server_pids:
                            _bind_new_incarnation(pid, bkey, cone_idx, ts)
                    elif pid in daemon_leases and ts <= daemon_leases[pid][1]:
                        cone_idx = daemon_leases[pid][0]
                    elif ppid in daemon_leases and ts <= daemon_leases[ppid][1]:
                        cone_idx = daemon_leases[ppid][0]
                        if pid not in server_pids:
                            _bind_new_incarnation(pid, bkey, cone_idx, ts)
                    elif ppid in server_pids:
                        cone_idx = _resolve_server_child_rpc(ppid, ts, ev)
                        if cone_idx is not None and pid not in server_pids:
                            _bind_new_incarnation(pid, bkey, cone_idx, ts)
                    elif pid in server_pids:
                        cone_idx = _resolve_server_child_rpc(pid, ts, ev)
                    elif not strict_lineage:
                        cands = [i for i, c in enumerate(cones) if c.t_send_ns <= ts]
                        if cands:
                            cone_idx = cands[-1]
                            if pid not in server_pids:
                                _bind_new_incarnation(pid, bkey, cone_idx, ts)
                else:
                    if pid in legacy_pid_to_cone:
                        cone_idx = legacy_pid_to_cone[pid]
                    elif ppid in legacy_pid_to_cone:
                        cone_idx = legacy_pid_to_cone[ppid]
                        legacy_pid_to_cone[pid] = cone_idx
                    elif pid in daemon_leases and ts <= daemon_leases[pid][1]:
                        cone_idx = daemon_leases[pid][0]
                    elif ppid in daemon_leases and ts <= daemon_leases[ppid][1]:
                        cone_idx = daemon_leases[ppid][0]
                        legacy_pid_to_cone[pid] = cone_idx
                    elif ppid in server_pids:
                        cone_idx = _latest_server_rpc(ppid, ts)
                        if cone_idx is not None and pid not in server_pids:
                            legacy_pid_to_cone[pid] = cone_idx
                    elif pid in server_pids:
                        cone_idx = _latest_server_rpc(pid, ts)
                    elif not strict_lineage:
                        cands = [i for i, c in enumerate(cones) if c.t_send_ns <= ts]
                        if cands:
                            cone_idx = cands[-1]
                            if pid not in server_pids:
                                legacy_pid_to_cone[pid] = cone_idx

            if cone_idx is not None and ipc_map and kind in ("net_connect", "ipc_connect"):
                dport = int(ev.get("dst_port", 0) or ev.get("ipc_port", 0) or 0)
                if dport in ipc_map:
                    daemon_leases[ipc_map[dport]] = (cone_idx, ts + ipc_lease_ns)

            if cone_idx is not None and 0 <= cone_idx < len(cones):
                cones[cone_idx].events_causal.append(ev)

        self.last_stats = {
            "active_gamma": len(gamma),
            "active_mu": len(mu),
            "active_guid": len(guid_to_cone),
            "active_tid": len(tau_tid),
            "peak_entries": peak_entries,
            "gen_seq": self._global_gen_seq,
        }
        return cones


class StreamingCausalStitcher:
    """Long-horizon online MCP-to-OS stitcher with subtree-drained cone & birth-key reclamation.

    Designed for persistent MCP servers running continuously over days or weeks:
      - Monotonic 64-bit generation counter `G` (8 bytes, O(1) space; never reuses `(PID, G)`).
      - Immediate eviction of `gamma[pid]` and `mu[(pid, G)]` upon `proc_exit` (living descendants
        retain independent `(q, G_q)` entries).
      - Bounded `reorder_ttl_ns` (`2s`) FIFO expiration of `mu_guid` (`ProcessGuid`) and `tau_tid`.
      - Automatic cone buffer retirement (`K[i]`) once `t_recv > 0`, `live_desc[i] == 0`, and
        `now_ns > t_recv + reorder_ttl_ns`, keeping resident memory `O(|P_live(t)| + |E_reorder(t)|)`
        strictly independent of cumulative historical spawns or uptime.
    """

    def __init__(
        self,
        server_pids: set[int],
        enable_gc: bool = True,
        reorder_ttl_ns: int = 2_000_000_000,
        on_cone_retired: Callable[[StitchedCone], None] | None = None,
    ) -> None:
        self.server_pids: set[int] = set(server_pids)
        self.enable_gc = enable_gc
        self.reorder_ttl_ns = reorder_ttl_ns
        self.on_cone_retired = on_cone_retired

        self.gen_seq: int = 0
        self.next_cone_seq: int = 0
        self.last_rpc: dict[int, int] = {}
        self.rpc_id_to_seq: dict[Any, int] = {}
        self.active_cones: dict[int, StitchedCone] = {}
        self.live_desc: dict[int, int] = {}
        self.retire_q: collections.deque[tuple[int, int]] = collections.deque()

        self.gamma: dict[int, tuple[int, Any]] = {}
        self.mu: dict[tuple[int, int], int] = {}
        self.mu_guid: dict[str, tuple[int, int | None]] = {}
        self.guid_expiry_q: collections.deque[tuple[int, str]] = collections.deque()
        self.tau_tid: dict[int, tuple[int, int]] = {}
        self.tid_expiry_q: collections.deque[tuple[int, int]] = collections.deque()
        self.retired_count: int = 0

    def on_rpc_request(self, rpc_id: Any, server_pid: int, tool_name: str, arguments: dict[str, Any], t_send_ns: int) -> int:
        self._sweep(t_send_ns)
        self.next_cone_seq += 1
        seq = self.next_cone_seq
        self.active_cones[seq] = StitchedCone(
            rpc_id=rpc_id,
            tool_name=tool_name,
            arguments=arguments,
            t_send_ns=t_send_ns,
            t_recv_ns=0,
        )
        self.live_desc[seq] = 0
        self.last_rpc[server_pid] = seq
        self.rpc_id_to_seq[rpc_id] = seq
        return seq

    def on_rpc_response(self, rpc_id: Any, t_recv_ns: int) -> None:
        seq = self.rpc_id_to_seq.get(rpc_id)
        if seq is not None and seq in self.active_cones:
            self.active_cones[seq].t_recv_ns = t_recv_ns
            if self.enable_gc and self.live_desc.get(seq, 0) == 0:
                self.retire_q.append((t_recv_ns + self.reorder_ttl_ns, seq))
        self._sweep(t_recv_ns)

    def _retire_cone_if_ready(self, seq: int, now_ns: int) -> bool:
        c = self.active_cones.get(seq)
        if c is None:
            return True
        if c.t_recv_ns > 0 and self.live_desc.get(seq, 0) == 0 and now_ns >= c.t_recv_ns + self.reorder_ttl_ns:
            del self.active_cones[seq]
            self.live_desc.pop(seq, None)
            if self.rpc_id_to_seq.get(c.rpc_id) == seq:
                self.rpc_id_to_seq.pop(c.rpc_id, None)
            self.retired_count += 1
            if self.on_cone_retired is not None:
                self.on_cone_retired(c)
            return True
        return False

    def _sweep(self, now_ns: int) -> None:
        if not self.enable_gc:
            return
        while self.guid_expiry_q and self.guid_expiry_q[0][0] <= now_ns:
            _exp, gk = self.guid_expiry_q.popleft()
            cur = self.mu_guid.get(gk)
            if cur is not None and cur[1] is not None and cur[1] <= now_ns:
                del self.mu_guid[gk]
        while self.tid_expiry_q and self.tid_expiry_q[0][0] <= now_ns:
            _exp, tk = self.tid_expiry_q.popleft()
            cur_t = self.tau_tid.get(tk)
            if cur_t is not None and cur_t[1] <= now_ns:
                del self.tau_tid[tk]
        while self.retire_q and self.retire_q[0][0] <= now_ns:
            _exp, seq = self.retire_q.popleft()
            self._retire_cone_if_ready(seq, now_ns)

    def _evict(self, target_pid: int, now_ns: int) -> None:
        cur = self.gamma.pop(target_pid, None)
        if cur is None:
            return
        cur_g, cur_b = cur
        seq = self.mu.get((target_pid, cur_g))
        if seq is not None:
            rem = max(0, self.live_desc.get(seq, 1) - 1)
            self.live_desc[seq] = rem
            if self.enable_gc and rem == 0 and seq in self.active_cones and self.active_cones[seq].t_recv_ns > 0:
                self.retire_q.append((now_ns + self.reorder_ttl_ns, seq))
        if self.enable_gc:
            self.mu.pop((target_pid, cur_g), None)
            if isinstance(cur_b, str) and cur_b in self.mu_guid:
                s_i = self.mu_guid[cur_b][0]
                exp = now_ns + self.reorder_ttl_ns
                self.mu_guid[cur_b] = (s_i, exp)
                self.guid_expiry_q.append((exp, cur_b))
            self.tau_tid.pop(target_pid, None)

    def _bind(self, child_p: int, bkey: Any, seq: int, now_ns: int) -> None:
        if child_p in self.gamma and child_p not in self.server_pids:
            self._evict(child_p, now_ns)
        self.gen_seq += 1
        g = self.gen_seq
        self.gamma[child_p] = (g, bkey)
        self.mu[(child_p, g)] = seq
        self.live_desc[seq] = self.live_desc.get(seq, 0) + 1
        if isinstance(bkey, str) and bkey:
            self.mu_guid[bkey] = (seq, None)

    def on_os_event(self, ev: dict[str, Any]) -> None:
        ts = int(ev["ts_ns"])
        self._sweep(ts)
        kind = ev.get("kind", "")
        pid = int(ev.get("pid", -1))
        ppid = int(ev.get("ppid", -1))
        bkey = str(ev["proc_guid"]) if ev.get("proc_guid") else (int(ev["start_ns"]) if ev.get("start_ns") else None)

        if kind == "proc_exit":
            if pid in self.gamma and pid not in self.server_pids:
                _g, cur_b = self.gamma[pid]
                if bkey is None or cur_b is None or bkey == cur_b:
                    self._evict(pid, ts)
            return

        if kind == "proc_fork":
            if ppid in self.gamma:
                self._bind(pid, None, self.mu[(ppid, self.gamma[ppid][0])], ts)
            elif ppid in self.server_pids:
                ptid = int(ev.get("ptid", -1) or -1)
                seq = (
                    self.rpc_id_to_seq[ev["async_rpc_id"]]
                    if ev.get("async_rpc_id") in self.rpc_id_to_seq
                    else (
                        self.tau_tid[ptid][0]
                        if (ptid > 0 and ptid not in self.server_pids and ptid in self.tau_tid)
                        else self.last_rpc.get(ppid)
                    )
                )
                if seq is not None and pid not in self.server_pids:
                    self._bind(pid, None, seq, ts)
                    exp_t = ts + 60_000_000_000
                    self.tau_tid[pid] = (seq, exp_t)
                    if self.enable_gc:
                        self.tid_expiry_q.append((exp_t, pid))
            elif pid not in self.server_pids:
                self._evict(pid, ts)
            return

        if ev.get("is_create") and pid not in self.server_pids:
            self._evict(pid, ts)
        elif pid in self.gamma and pid not in self.server_pids:
            cur_g, cur_b = self.gamma[pid]
            if cur_b is not None and bkey is not None and cur_b != bkey:
                self._evict(pid, ts)
            elif cur_b is None and bkey is not None:
                self.gamma[pid] = (cur_g, bkey)
                if isinstance(bkey, str) and bkey:
                    self.mu_guid[bkey] = (self.mu[(pid, cur_g)], None)

        pp_guid = str(ev.get("parent_proc_guid") or "")
        seq_hit: int | None = None
        if pid in self.gamma:
            seq_hit = self.mu[(pid, self.gamma[pid][0])]
        elif isinstance(bkey, str) and bkey in self.mu_guid:
            seq_hit = self.mu_guid[bkey][0]
        elif pp_guid and pp_guid in self.mu_guid:
            seq_hit = self.mu_guid[pp_guid][0]
            if pid not in self.server_pids:
                self._bind(pid, bkey, seq_hit, ts)
        elif ppid in self.gamma:
            seq_hit = self.mu[(ppid, self.gamma[ppid][0])]
            if pid not in self.server_pids:
                self._bind(pid, bkey, seq_hit, ts)
        elif ppid in self.server_pids:
            seq_hit = (
                self.rpc_id_to_seq[ev["async_rpc_id"]]
                if ev.get("async_rpc_id") in self.rpc_id_to_seq
                else self.last_rpc.get(ppid)
            )
            if seq_hit is not None and pid not in self.server_pids:
                self._bind(pid, bkey, seq_hit, ts)
        elif pid in self.server_pids:
            seq_hit = self.last_rpc.get(pid)

        if seq_hit is not None and seq_hit in self.active_cones:
            self.active_cones[seq_hit].events_causal.append(ev)

    def close_session(self) -> None:
        """Explicitly reclaim all state upon MCP server / IDE session termination."""
        self.active_cones.clear()
        self.live_desc.clear()
        self.retire_q.clear()
        self.gamma.clear()
        self.mu.clear()
        self.mu_guid.clear()
        self.guid_expiry_q.clear()
        self.tau_tid.clear()
        self.tid_expiry_q.clear()
        self.last_rpc.clear()
        self.rpc_id_to_seq.clear()

    def memory_telemetry(self) -> dict[str, int]:
        return {
            "active_cones": len(self.active_cones),
            "active_gamma": len(self.gamma),
            "active_mu": len(self.mu),
            "active_mu_guid": len(self.mu_guid),
            "active_tau_tid": len(self.tau_tid),
            "total_map_entries": len(self.active_cones) + len(self.gamma) + len(self.mu) + len(self.mu_guid) + len(self.tau_tid),
            "retired_cones": self.retired_count,
            "gen_seq": self.gen_seq,
        }
