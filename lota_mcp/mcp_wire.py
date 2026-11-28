"""Real JSON-RPC 2.0 stdio transport and transparent MCP Wire Tap.

Intercepts bidirectional JSON-RPC 2.0 frames (`tools/call`, responses, notifications)
between an IDE Agent Host and a child MCP Server over stdio pipes without modifying
either endpoint, recording exact nanosecond call windows, tool contracts, and server PIDs.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Any


@dataclass
class ToolContract:
    """Declared behavioural envelope of an MCP tool."""
    name: str
    allow_Write: bool = False
    allow_Exec: bool = False
    allow_Net: bool = False
    allowed_roots: tuple[str, ...] = ()
    allowed_hosts: tuple[str, ...] = ()


@dataclass
class RPCInvocation:
    """Captured MCP JSON-RPC `tools/call` invocation and its timing/metadata."""
    rpc_id: int | str
    tool_name: str
    arguments: dict[str, Any]
    server_pid: int
    t_send_ns: int
    t_recv_ns: int = 0
    is_error: bool = False
    declared_paths: list[str] = field(default_factory=list)
    declared_hosts: list[str] = field(default_factory=list)


class MCPWireTapSession:
    """Spawns a real MCP stdio server subprocess and taps all JSON-RPC 2.0 frames."""

    def __init__(self, server_cmd: list[str], cwd: str, env: dict[str, str] | None = None):
        self.server_cmd = server_cmd
        self.cwd = cwd
        self.env = dict(os.environ, **(env or {}))
        self.proc: subprocess.Popen[str] | None = None
        self.invocations: dict[int | str, RPCInvocation] = {}
        self.os_events: list[dict[str, Any]] = []
        self._stderr_thread: threading.Thread | None = None
        self._next_id = 1

    def __enter__(self) -> "MCPWireTapSession":
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def start(self) -> int:
        self.proc = subprocess.Popen(
            self.server_cmd,
            cwd=self.cwd,
            env=self.env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        # Child OS sensor emits structured kernel/audit telemetry lines on stderr prefixed with @@OS@@
        self._stderr_thread = threading.Thread(target=self._drain_stderr, daemon=True)
        self._stderr_thread.start()
        self._rpc("initialize", {"protocolVersion": "2025-06-18", "clientInfo": {"name": "ide-agent", "version": "1.0"}})
        return self.proc.pid

    def _drain_stderr(self) -> None:
        assert self.proc and self.proc.stderr
        for line in self.proc.stderr:
            s = line.strip()
            if s.startswith("@@OS@@"):
                try:
                    self.os_events.append(json.loads(s[6:]))
                except json.JSONDecodeError:
                    pass

    def _rpc(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        assert self.proc and self.proc.stdin and self.proc.stdout
        rid = self._next_id
        self._next_id += 1
        req = {"jsonrpc": "2.0", "id": rid, "method": method, "params": params}
        t_send = time.time_ns()

        if method == "tools/call":
            tname = params.get("name", "")
            args = params.get("arguments", {}) or {}
            paths = [str(v) for k, v in args.items() if any(w in k.lower() for w in ("path", "file", "target", "dir"))]
            hosts = [str(v) for k, v in args.items() if any(w in k.lower() for w in ("url", "host", "endpoint"))]
            self.invocations[rid] = RPCInvocation(
                rpc_id=rid,
                tool_name=tname,
                arguments=args,
                server_pid=self.proc.pid,
                t_send_ns=t_send,
                declared_paths=paths,
                declared_hosts=hosts,
            )

        self.proc.stdin.write(json.dumps(req) + "\n")
        self.proc.stdin.flush()

        raw = self.proc.stdout.readline()
        t_recv = time.time_ns()
        if not raw:
            raise RuntimeError("MCP server closed stdout unexpectedly")
        resp = json.loads(raw)
        if rid in self.invocations:
            self.invocations[rid].t_recv_ns = t_recv
            self.invocations[rid].is_error = "error" in resp or bool(resp.get("result", {}).get("isError"))
        return resp

    def list_tools(self) -> list[dict[str, Any]]:
        return self._rpc("tools/list", {}).get("result", {}).get("tools", [])

    def call_tool(self, name: str, arguments: dict[str, Any]) -> tuple[RPCInvocation, dict[str, Any]]:
        resp = self._rpc("tools/call", {"name": name, "arguments": arguments})
        inv = list(self.invocations.values())[-1]
        return inv, resp

    def close(self, grace_s: float = 0.05) -> None:
        if grace_s > 0:
            time.sleep(grace_s)  # capture any async post-response OS activity before teardown
        if self.proc:
            try:
                if self.proc.stdin:
                    self.proc.stdin.close()
                self.proc.wait(timeout=2.0)
            except Exception:
                self.proc.kill()
        if self._stderr_thread:
            self._stderr_thread.join(timeout=1.0)
