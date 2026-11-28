"""Linux Kernel Collector: CO-RE BTF `bpftrace` daemon + `Falco 0.45.2` alert harvester.

Runs a single persistent `bpftrace` probe across the benchmark worker pool (zero per-session
BPF compilation overhead!), calibrates `nsecs` (monotonic/boottime) to epoch `time.time_ns()`
via a deterministic sync marker file, and extracts exact PID-tree slices per session.
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import tempfile
import threading
import time
import uuid
from typing import Any


ERRNO_NAMES = {0: "OK", 1: "EPERM", 2: "ENOENT", 13: "EACCES", 17: "EEXIST", 21: "EISDIR"}


class LinuxKernelCollector:
    """Manages continuous CO-RE BTF eBPF syscall capture + Falco 0.45.2 systemd log slicing."""

    def __init__(self, bt_script_path: str):
        self.bt_script_path = os.path.abspath(bt_script_path)
        self.proc: subprocess.Popen[str] | None = None
        self.events: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._reader: threading.Thread | None = None
        self._ready = threading.Event()
        self.clock_offset_ns: int = 0

    def start(self, timeout_s: float = 12.0) -> None:
        self.proc = subprocess.Popen(
            ["sudo", "-n", "/usr/bin/bpftrace", self.bt_script_path],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1,
            close_fds=True,
            start_new_session=True,
        )
        self._reader = threading.Thread(target=self._drain, daemon=True)
        self._reader.start()
        self._ready.wait(timeout=timeout_s)
        self._calibrate_clock()

    def _drain(self) -> None:
        assert self.proc and self.proc.stdout
        for raw in self.proc.stdout:
            s = raw.strip()
            if not s.startswith("{"):
                continue
            try:
                rec = json.loads(s)
            except json.JSONDecodeError:
                continue
            if rec.get("kind") == "sensor_ready":
                self._ready.set()
                continue
            errno_val = int(rec.get("errno", 0))
            if "errno" in rec and "err_name" not in rec:
                rec["err_name"] = ERRNO_NAMES.get(errno_val, f"ERR_{errno_val}")
            with self._lock:
                self.events.append(rec)

    def _calibrate_clock(self) -> None:
        """Calibrate bpftrace `nsecs` against `time.time_ns()` to microsecond accuracy."""
        marker = os.path.join(tempfile.gettempdir(), f"lota_clock_sync_{uuid.uuid4().hex[:10]}")
        t_wall = time.time_ns()
        with open(marker, "w", encoding="utf-8") as fh:
            fh.write("sync")
        try:
            os.unlink(marker)
        except OSError:
            pass
        deadline = time.time() + 1.5
        while time.time() < deadline:
            with self._lock:
                for ev in reversed(self.events[-200:]):
                    if marker in str(ev.get("path", "")):
                        self.clock_offset_ns = t_wall - int(ev["ts_ns"])
                        return
            time.sleep(0.05)
        # Fallback: CLOCK_BOOTTIME difference
        if hasattr(time, "CLOCK_BOOTTIME"):
            self.clock_offset_ns = time.time_ns() - time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        else:
            self.clock_offset_ns = time.time_ns() - time.monotonic_ns()

    def slice_session_events(
        self,
        root_pids: set[int],
        t_start_ns: int,
        t_end_ns: int,
        workspace: str,
    ) -> list[dict[str, Any]]:
        """Extract all kernel eBPF events in the transitive PID/PPID tree of `root_pids`."""
        with self._lock:
            snapshot = list(self.events)

        tracked_pids = set(root_pids)
        out: list[dict[str, Any]] = []
        ws_norm = os.path.abspath(workspace).replace("\\", "/")

        for raw_ev in snapshot:
            ts = int(raw_ev["ts_ns"]) + self.clock_offset_ns
            if ts < t_start_ns - 50_000_000 or ts > t_end_ns + 500_000_000:
                continue
            pid = int(raw_ev.get("pid", -1))
            ppid = int(raw_ev.get("ppid", -1))
            if pid in tracked_pids or ppid in tracked_pids:
                tracked_pids.add(pid)
            else:
                continue

            p = str(raw_ev.get("path", ""))
            # Filter shared library loader noise (`/lib/`, `/usr/lib/`, `/etc/ld.so`, `node_modules`)
            if raw_ev.get("kind") == "file_open":
                if any(p.startswith(pref) for pref in ("/lib/", "/usr/lib/", "/etc/ld.so", "/proc/", "/sys/", "/dev/")):
                    continue
                if "node_modules" in p or "__pycache__" in p or p.endswith(".pyc"):
                    continue
                if p and not os.path.isabs(p):
                    p = os.path.abspath(os.path.join(ws_norm, p))
            ev_copy = dict(raw_ev)
            if ev_copy.get("kind") == "file_open" and (int(ev_copy.get("flags", 0)) & 65536) != 0 and int(ev_copy.get("errno", 0)) == 0:
                ev_copy["kind"] = "dir_open"
            ev_copy["ts_ns"] = ts
            if p:
                ev_copy["path"] = p.replace("\\", "/")
            ev_copy["source"] = "linux_ebpf"
            out.append(ev_copy)

        return sorted(out, key=lambda x: x["ts_ns"])

    def query_falco_alerts(self, t_start_epoch_s: float, t_end_epoch_s: float, tracked_pids: set[int]) -> list[dict[str, Any]]:
        """Query real Falco 0.45.2 systemd journal alerts within the session window."""
        since_str = f"@{int(t_start_epoch_s) - 1}"
        until_str = f"@{int(t_end_epoch_s) + 2}"
        try:
            cp = subprocess.run(
                ["journalctl", "-u", "falco-modern-bpf.service", "--since", since_str, "--until", until_str, "-o", "cat", "--no-pager"],
                capture_output=True,
                text=True,
                timeout=4.0,
            )
        except Exception:
            return []
        alerts: list[dict[str, Any]] = []
        for ln in (cp.stdout or "").splitlines():
            s = ln.strip()
            if not s:
                continue
            if s.startswith("{"):
                try:
                    obj = json.loads(s)
                    fields = obj.get("output_fields") or {}
                    f_pid = int(fields.get("proc.pid") or -1)
                    if not tracked_pids or f_pid in tracked_pids or f_pid == -1:
                        alerts.append({"rule": obj.get("rule", "falco_alert"), "priority": obj.get("priority", "WARNING")})
                except Exception:
                    pass
            elif any(lvl in s for lvl in ("Warning ", "Notice ", "Error ", "Critical ")):
                alerts.append({"rule": s[:140], "priority": "NOTICE"})
        return alerts

    def stop(self) -> None:
        if self.proc:
            try:
                with open("/tmp/lota_stop_bpftrace", "w", encoding="utf-8") as fh:
                    fh.write("stop")
                try:
                    os.unlink("/tmp/lota_stop_bpftrace")
                except OSError:
                    pass
                self.proc.wait(timeout=3)
            except Exception:
                pass
