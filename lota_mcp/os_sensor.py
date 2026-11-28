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
import errno
import json
import os
import socket
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Callable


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
    """Joins MCP JSON-RPC invocations with OS telemetry via temporal window vs PID-lineage cone."""

    def __init__(self, workspace_root: str):
        self.workspace_root = os.path.abspath(workspace_root).replace("\\", "/")

    def stitch(
        self,
        invocations: list[Any],
        os_events: list[dict[str, Any]],
        server_pid: int | set[int],
    ) -> list[StitchedCone]:
        server_pids = {server_pid} if isinstance(server_pid, int) else set(server_pid)
        cones = [
            StitchedCone(
                rpc_id=inv.rpc_id,
                tool_name=inv.tool_name,
                arguments=inv.arguments,
                t_send_ns=inv.t_send_ns,
                t_recv_ns=inv.t_recv_ns,
            )
            for inv in sorted(invocations, key=lambda x: x.t_send_ns)
        ]
        # Map cone index -> originating server_pid so multi-server sessions stay isolated by server tree
        cone_server_pids = [
            getattr(inv, "server_pid", -1)
            for inv in sorted(invocations, key=lambda x: x.t_send_ns)
        ]
        if not cones:
            return []

        # Track child PID -> originating cone index via process-tree lineage (`ppid` inheritance)
        pid_to_cone: dict[int, int] = {}

        for ev in sorted(os_events, key=lambda e: e["ts_ns"]):
            ts = ev["ts_ns"]
            pid = ev.get("pid", -1)
            ppid = ev.get("ppid", -1)

            # 1. Naive temporal-window attribution: strictly inside [t_send_ns, t_recv_ns]
            for idx, c in enumerate(cones):
                if c.t_send_ns <= ts <= c.t_recv_ns:
                    # If event comes from a known server_pid, prefer matching server_pid
                    if pid in server_pids and cone_server_pids[idx] not in (-1, pid):
                        continue
                    c.events_temporal.append(ev)
                    if pid not in server_pids and pid not in pid_to_cone:
                        pid_to_cone[pid] = idx
                    break

            # 2. Lineage-aware causal cone attribution:
            cone_idx = ev.get("rpc_cone_idx")
            if cone_idx is None:
                if pid in pid_to_cone:
                    cone_idx = pid_to_cone[pid]
                elif ppid in pid_to_cone:
                    cone_idx = pid_to_cone[ppid]
                    pid_to_cone[pid] = cone_idx
                elif ppid in server_pids:
                    # Direct child of a specific MCP server -> bind to active/latest RPC on THAT server_pid!
                    candidates = [
                        i for i, c in enumerate(cones)
                        if c.t_send_ns <= ts and cone_server_pids[i] in (-1, ppid)
                    ]
                    if candidates:
                        cone_idx = candidates[-1]
                        if pid not in server_pids:
                            pid_to_cone[pid] = cone_idx
                elif pid in server_pids:
                    candidates = [
                        i for i, c in enumerate(cones)
                        if c.t_send_ns <= ts and cone_server_pids[i] in (-1, pid)
                    ]
                    if candidates:
                        cone_idx = candidates[-1]
                else:
                    candidates = [i for i, c in enumerate(cones) if c.t_send_ns <= ts]
                    if candidates:
                        cone_idx = candidates[-1]
                        if pid not in server_pids:
                            pid_to_cone[pid] = cone_idx

            if cone_idx is not None and 0 <= cone_idx < len(cones):
                cones[cone_idx].events_causal.append(ev)

        return cones
