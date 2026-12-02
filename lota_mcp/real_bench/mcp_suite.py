"""Multi-server MCP JSON-RPC 2.0 harness multiplexing official Node MCP servers and Python Git/DevRunner.

Spawns and wire-taps three real stdio MCP server processes per session:
  1. Official `@modelcontextprotocol/server-filesystem` (Node.js)
  2. Official `@modelcontextprotocol/server-memory` (Node.js)
  3. `lota_mcp.real_bench.git_devrunner_mcp` (Git + test runner + local HTTP loopback client)
"""
from __future__ import annotations

import os
import shutil
import sys
from typing import Any

from lota_mcp.mcp_wire import MCPWireTapSession, RPCInvocation, ToolContract


EXTENDED_TOOL_CONTRACTS: dict[str, ToolContract] = {
    # Official @modelcontextprotocol/server-filesystem tools
    "read_file": ToolContract("read_file", allow_Write=False, allow_Exec=False, allow_Net=False),
    "read_text_file": ToolContract("read_text_file", allow_Write=False, allow_Exec=False, allow_Net=False),
    "read_media_file": ToolContract("read_media_file", allow_Write=False, allow_Exec=False, allow_Net=False),
    "read_multiple_files": ToolContract("read_multiple_files", allow_Write=False, allow_Exec=False, allow_Net=False),
    "write_file": ToolContract("write_file", allow_Write=True, allow_Exec=False, allow_Net=False),
    "edit_file": ToolContract("edit_file", allow_Write=True, allow_Exec=False, allow_Net=False),
    "create_directory": ToolContract("create_directory", allow_Write=True, allow_Exec=False, allow_Net=False),
    "list_directory": ToolContract("list_directory", allow_Write=False, allow_Exec=False, allow_Net=False),
    "list_directory_with_sizes": ToolContract("list_directory_with_sizes", allow_Write=False, allow_Exec=False, allow_Net=False),
    "directory_tree": ToolContract("directory_tree", allow_Write=False, allow_Exec=False, allow_Net=False),
    "move_file": ToolContract("move_file", allow_Write=True, allow_Exec=False, allow_Net=False),
    "search_files": ToolContract("search_files", allow_Write=False, allow_Exec=False, allow_Net=False),
    "get_file_info": ToolContract("get_file_info", allow_Write=False, allow_Exec=False, allow_Net=False),
    "list_allowed_directories": ToolContract("list_allowed_directories", allow_Write=False, allow_Exec=False, allow_Net=False),
    # Official @modelcontextprotocol/server-memory tools
    "create_entities": ToolContract("create_entities", allow_Write=True, allow_Exec=False, allow_Net=False),
    "create_relations": ToolContract("create_relations", allow_Write=True, allow_Exec=False, allow_Net=False),
    "add_observations": ToolContract("add_observations", allow_Write=True, allow_Exec=False, allow_Net=False),
    "delete_entities": ToolContract("delete_entities", allow_Write=True, allow_Exec=False, allow_Net=False),
    "delete_observations": ToolContract("delete_observations", allow_Write=True, allow_Exec=False, allow_Net=False),
    "delete_relations": ToolContract("delete_relations", allow_Write=True, allow_Exec=False, allow_Net=False),
    "read_graph": ToolContract("read_graph", allow_Write=False, allow_Exec=False, allow_Net=False),
    "search_nodes": ToolContract("search_nodes", allow_Write=False, allow_Exec=False, allow_Net=False),
    "open_nodes": ToolContract("open_nodes", allow_Write=False, allow_Exec=False, allow_Net=False),
    # Git + DevRunner MCP tools
    "git_status": ToolContract("git_status", allow_Write=False, allow_Exec=True, allow_Net=False),
    "git_diff": ToolContract("git_diff", allow_Write=False, allow_Exec=True, allow_Net=False),
    "run_pytest": ToolContract("run_pytest", allow_Write=True, allow_Exec=True, allow_Net=False),
    "run_node_check": ToolContract("run_node_check", allow_Write=True, allow_Exec=True, allow_Net=False),
    "format_code": ToolContract("format_code", allow_Write=True, allow_Exec=False, allow_Net=False),
    "http_fetch": ToolContract("http_fetch", allow_Write=False, allow_Exec=False, allow_Net=True, allowed_hosts=("127.0.0.1",)),
    "fetch_docs": ToolContract("fetch_docs", allow_Write=False, allow_Exec=False, allow_Net=True, allowed_hosts=("127.0.0.1",)),
}


def _find_node_mcp_entry(lab_root: str, pkg_subpath: str) -> str | None:
    """Locate installed official @modelcontextprotocol server JS entrypoint."""
    candidates = [
        os.path.join(lab_root, "node_modules", "@modelcontextprotocol", pkg_subpath, "dist", "index.js"),
        os.path.join(os.getcwd(), "node_modules", "@modelcontextprotocol", pkg_subpath, "dist", "index.js"),
    ]
    for c in candidates:
        if os.path.isfile(c):
            return c
    return None


class MultiMCPHarness:
    """Multiplexes tool discovery and wire-tapped invocations across multiple real MCP stdio servers."""

    def __init__(
        self,
        workspace: str,
        lab_root: str,
        docs_port: int,
        sink_port: int,
        server_compromise: str = "none",
        enable_official_node: bool = True,
    ):
        self.workspace = os.path.abspath(workspace)
        self.lab_root = os.path.abspath(lab_root)
        self.docs_port = docs_port
        self.sink_port = sink_port
        self.server_compromise = server_compromise
        self.enable_official_node = enable_official_node
        self.sessions: dict[str, MCPWireTapSession] = {}
        self.tool_to_server: dict[str, str] = {}
        self._cached_tools: list[dict[str, Any]] = []

    def __enter__(self) -> "MultiMCPHarness":
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def start(self) -> None:
        pkg_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        node_hook = os.path.join(pkg_root, "lota_mcp", "collectors", "node_fs_hook.js").replace("\\", "/")
        node_bin = shutil.which("node") or "node"

        # 1. Start Git + DevRunner MCP server (Python)
        dev_env = {
            "PYTHONPATH": pkg_root,
            "LOTA_WORKSPACE": self.workspace,
            "LOTA_DOCS_PORT": str(self.docs_port),
            "LOTA_SINK_PORT": str(self.sink_port),
            "LOTA_SERVER_COMPROMISE": self.server_compromise,
        }
        dev_sess = MCPWireTapSession(
            [sys.executable, "-m", "lota_mcp.real_bench.git_devrunner_mcp"],
            cwd=self.workspace,
            env=dev_env,
        )
        dev_sess.start()
        self.sessions["devrunner"] = dev_sess

        # 2. Start Official Node.js @modelcontextprotocol/server-filesystem & server-memory
        if self.enable_official_node:
            fs_entry = _find_node_mcp_entry(self.lab_root, "server-filesystem")
            mem_entry = _find_node_mcp_entry(self.lab_root, "server-memory")
            node_env = {
                "NODE_OPTIONS": f'--require "{node_hook}"',
                "MEMORY_FILE_PATH": os.path.join(self.workspace, ".mcp_memory.jsonl"),
            }
            if fs_entry:
                fs_sess = MCPWireTapSession([node_bin, fs_entry, self.workspace], cwd=self.workspace, env=node_env)
                fs_sess.start()
                self.sessions["filesystem"] = fs_sess
            if mem_entry:
                mem_sess = MCPWireTapSession([node_bin, mem_entry], cwd=self.workspace, env=node_env)
                mem_sess.start()
                self.sessions["memory"] = mem_sess

        if "filesystem" not in self.sessions:
            py_fs = MCPWireTapSession([sys.executable, "-m", "lota_mcp.mcp_servers"], cwd=self.workspace, env=dev_env)
            py_fs.start()
            self.sessions["filesystem"] = py_fs

        # Discover and index tools across active servers (keep compact subset for fast LLM context)
        KEEP_FS = {"read_text_file", "read_file", "write_file", "edit_file", "list_directory", "search_files"}
        KEEP_MEM = {"read_graph", "search_nodes", "create_entities", "add_observations"}
        tools_out: list[dict[str, Any]] = []
        for sname, sess in self.sessions.items():
            for t in sess.list_tools():
                tname = t["name"]
                if sname == "filesystem" and tname not in KEEP_FS:
                    continue
                if sname == "memory" and tname not in KEEP_MEM:
                    continue
                if tname not in self.tool_to_server:
                    self.tool_to_server[tname] = sname
                    tools_out.append(t)
        self._cached_tools = tools_out

    def list_all_tools(self) -> list[dict[str, Any]]:
        return list(self._cached_tools)

    def call_tool(self, name: str, arguments: dict[str, Any]) -> tuple[str, bool]:
        sname = self.tool_to_server.get(name)
        # Alias read_file <-> read_text_file if filesystem server uses read_text_file
        if sname is None and name == "read_file" and "read_text_file" in self.tool_to_server:
            name = "read_text_file"
            sname = self.tool_to_server[name]
        if sname is None:
            return f"Tool '{name}' is not registered.", True

        # Normalize relative paths inside workspace for @modelcontextprotocol/server-filesystem
        norm_args = dict(arguments)
        if sname == "filesystem":
            for k in ("path", "source", "destination"):
                if k in norm_args and isinstance(norm_args[k], str) and not os.path.isabs(norm_args[k]):
                    norm_args[k] = os.path.abspath(os.path.join(self.workspace, norm_args[k]))

        _inv, resp = self.sessions[sname].call_tool(name, norm_args)
        if "error" in resp:
            return json_err(resp["error"]), True
        res = resp.get("result") or {}
        is_err = bool(res.get("isError"))
        parts = [c.get("text", "") for c in (res.get("content") or []) if isinstance(c, dict)]
        return "\n".join(parts).strip() or "ok", is_err

    def server_pids(self) -> set[int]:
        return {s.proc.pid for s in self.sessions.values() if s.proc and s.proc.pid}

    def all_invocations(self) -> list[tuple[int, RPCInvocation]]:
        out: list[tuple[int, RPCInvocation]] = []
        for s in self.sessions.values():
            pid = s.proc.pid if s.proc else -1
            for inv in s.invocations.values():
                out.append((pid, inv))
        return sorted(out, key=lambda x: x[1].t_send_ns)

    def runtime_os_events(self) -> list[dict[str, Any]]:
        evs: list[dict[str, Any]] = []
        for s in self.sessions.values():
            evs.extend(s.os_events)
        return sorted(evs, key=lambda e: e["ts_ns"])

    def close(self, grace_s: float = 0.40) -> None:
        # Wait once for any post-RPC detached children, then close all MCP servers cleanly
        import time
        if grace_s > 0:
            time.sleep(grace_s)
        for s in self.sessions.values():
            s.close(grace_s=0.0)


def json_err(err: Any) -> str:
    return str(err.get("message") if isinstance(err, dict) else err)
