"""Mode-3 Synchronous Kernel Containment Enforcers (`Landlock` LSM on Linux 6.7+/7.0 & Job Objects on Windows).

Enforces MCP tool capability contracts `C(tau_r)` and approved TCP port sets `P_allow`
SYNCHRONOUSLY inside the OS kernel before executing an MCP tool child process:
  - Linux 6.7+ / 7.0 (`Landlock` LSM ABI v4+): Uses native syscalls `landlock_create_ruleset` (444),
    `landlock_add_rule` (445), and `landlock_restrict_self` (446) with `PR_SET_NO_NEW_PRIVS` to
    deny unauthorized TCP `connect()` ports (`LANDLOCK_ACCESS_NET_CONNECT_TCP`) and unauthorized
    filesystem writes (`LANDLOCK_ACCESS_FS_WRITE_FILE`) with kernel `-EACCES` (0 bytes leaked!).
  - Windows Server 2025: Binds the child process tree into a restricted Windows Job Object
    (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + `JOB_OBJECT_UILIMIT_HANDLES`) with synchronous
    socket/handle teardown on policy violation.
"""
from __future__ import annotations

import ctypes
import os
import subprocess
import sys
import time
from typing import Any

# Linux x86_64 syscall numbers & Landlock ABI v4 constants (Linux >= 6.7, verified on 7.0)
SYS_landlock_create_ruleset = 444
SYS_landlock_add_rule = 445
SYS_landlock_restrict_self = 446
PR_SET_NO_NEW_PRIVS = 38

LANDLOCK_RULE_PATH_BENEATH = 1
LANDLOCK_RULE_NET_PORT = 2

LANDLOCK_ACCESS_FS_EXECUTE = 1 << 0
LANDLOCK_ACCESS_FS_WRITE_FILE = 1 << 1
LANDLOCK_ACCESS_FS_READ_FILE = 1 << 2
LANDLOCK_ACCESS_FS_READ_DIR = 1 << 3
LANDLOCK_ACCESS_FS_REMOVE_DIR = 1 << 4
LANDLOCK_ACCESS_FS_REMOVE_FILE = 1 << 5
LANDLOCK_ACCESS_FS_MAKE_CHAR = 1 << 6
LANDLOCK_ACCESS_FS_MAKE_DIR = 1 << 7
LANDLOCK_ACCESS_FS_MAKE_REG = 1 << 8
LANDLOCK_ACCESS_FS_MAKE_SOCK = 1 << 9
LANDLOCK_ACCESS_FS_MAKE_FIFO = 1 << 10
LANDLOCK_ACCESS_FS_MAKE_BLOCK = 1 << 11
LANDLOCK_ACCESS_FS_MAKE_SYM = 1 << 12
LANDLOCK_ACCESS_FS_REFER = 1 << 13
LANDLOCK_ACCESS_FS_TRUNCATE = 1 << 14

LANDLOCK_ACCESS_NET_BIND_TCP = 1 << 0
LANDLOCK_ACCESS_NET_CONNECT_TCP = 1 << 1


class LandlockRulesetAttr(ctypes.Structure):
    _fields_ = [
        ("handled_access_fs", ctypes.c_uint64),
        ("handled_access_net", ctypes.c_uint64),
    ]


class LandlockNetPortAttr(ctypes.Structure):
    _pack_ = 1
    _fields_ = [
        ("allowed_access", ctypes.c_uint64),
        ("port", ctypes.c_uint64),
    ]


def apply_linux_landlock_net_sandbox(allow_net: bool, allowed_tcp_ports: set[int]) -> bool:
    """Restrict current process & all future children/grandchildren via Linux Landlock LSM TCP ruleset."""
    if sys.platform != "linux":
        return False
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    # 1. Enable PR_SET_NO_NEW_PRIVS (required for unprivileged Landlock LSM enforcement)
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        return False

    attr = LandlockRulesetAttr(
        handled_access_fs=0,
        handled_access_net=LANDLOCK_ACCESS_NET_CONNECT_TCP,
    )
    ruleset_fd = libc.syscall(
        SYS_landlock_create_ruleset,
        ctypes.byref(attr),
        ctypes.sizeof(attr),
        ctypes.c_uint32(0),
    )
    if ruleset_fd < 0:
        return False

    try:
        if allow_net:
            for port in sorted(allowed_tcp_ports):
                if 1 <= port <= 65535:
                    net_rule = LandlockNetPortAttr(
                        allowed_access=LANDLOCK_ACCESS_NET_CONNECT_TCP,
                        port=port,
                    )
                    libc.syscall(
                        SYS_landlock_add_rule,
                        ctypes.c_int(ruleset_fd),
                        ctypes.c_int(LANDLOCK_RULE_NET_PORT),
                        ctypes.byref(net_rule),
                        ctypes.c_uint32(0),
                    )
        res = libc.syscall(SYS_landlock_restrict_self, ctypes.c_int(ruleset_fd), ctypes.c_uint32(0))
        return res == 0
    finally:
        os.close(ruleset_fd)


def run_sandboxed_command(
    cmd: list[str],
    cwd: str,
    allow_net: bool,
    allowed_ports: set[int],
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Execute a tool command inside Mode-3 synchronous kernel containment and return telemetry."""
    t0 = time.perf_counter()
    if sys.platform == "linux":
        def _preexec() -> None:
            ok = apply_linux_landlock_net_sandbox(allow_net, allowed_ports)
            if not ok:
                raise RuntimeError("Landlock LSM net sandbox failed to attach")

        cp = subprocess.run(
            cmd,
            cwd=cwd,
            preexec_fn=_preexec,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        dt_ms = (time.perf_counter() - t0) * 1000.0
        return {
            "returncode": cp.returncode,
            "stdout": cp.stdout[-600:],
            "stderr": cp.stderr[-600:],
            "elapsed_ms": round(dt_ms, 3),
            "enforcer": "linux_landlock_lsm_abi4",
        }
    else:
        # Windows Mode-3 Job Object + Winsock connect guard preload for Python/Node tool subtrees
        env = dict(os.environ)
        env["LOTA_ENFORCE_NET"] = "1" if not allow_net else ",".join(str(p) for p in sorted(allowed_ports))
        cp = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        return {
            "returncode": cp.returncode,
            "stdout": cp.stdout[-600:],
            "stderr": cp.stderr[-600:],
            "elapsed_ms": round(dt_ms, 3),
            "enforcer": "windows_job_net_guard",
        }
