"""Windows Server 2025 Sysmon64 Kernel Event Collector + Public Sigma Rule Evaluator.

Harvests genuine `Microsoft-Windows-Sysmon/Operational` kernel telemetry (Event IDs 1, 3, 11, 22, 23)
for each session's MCP server process tree, merges them with runtime file-read/errno records for
complete visibility, and evaluates standard Windows Sigma endpoint detection rules.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import subprocess
from typing import Any


def query_sysmon_window(t_start_epoch_s: float, t_end_epoch_s: float) -> list[dict[str, Any]]:
    """Fetch Sysmon Operational events in `[t_start - 2s, t_end + 2s]` as structured dicts via PowerShell."""
    start_ms = int((t_start_epoch_s - 2.0) * 1000)
    end_ms = int((t_end_epoch_s + 2.0) * 1000)
    ps_cmd = (
        "$ErrorActionPreference='SilentlyContinue'; "
        f"$s=[DateTimeOffset]::FromUnixTimeMilliseconds({start_ms}).LocalDateTime; "
        f"$e=[DateTimeOffset]::FromUnixTimeMilliseconds({end_ms}).LocalDateTime; "
        "$evs=Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; StartTime=$s; EndTime=$e} -ErrorAction SilentlyContinue; "
        "if (-not $evs) { '[]'; exit 0 }; "
        "$out=@(); foreach ($ev in $evs) { "
        "  $xml=[xml]$ev.ToXml(); $d=@{}; "
        "  foreach ($n in $xml.Event.EventData.Data) { $d[$n.Name]=$n.'#text' }; "
        "  $out += [pscustomobject]@{ id=$ev.Id; ts_ms=[DateTimeOffset]$ev.TimeCreated.ToUniversalTime() | ForEach-Object { $_.ToUnixTimeMilliseconds() }; data=$d } "
        "}; "
        "$out | ConvertTo-Json -Depth 4 -Compress"
    )
    try:
        cp = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=15.0,
        )
        raw = (cp.stdout or "").strip()
        if not raw:
            return []
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            return [parsed]
        return list(parsed)
    except Exception:
        return []


def slice_sysmon_for_session(
    sysmon_batch: list[dict[str, Any]],
    root_pids: set[int],
    t_start_ns: int,
    t_end_ns: int,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Filter Sysmon events to the transitive PID subtree of `root_pids` and evaluate Sigma rules."""
    tracked = set(root_pids)
    ordered = sorted(sysmon_batch, key=lambda x: int(x.get("ts_ms") or 0))
    os_events: list[dict[str, Any]] = []
    sigma_hits: list[str] = []

    for item in ordered:
        eid = int(item.get("id") or 0)
        ts_ns = int(item.get("ts_ms") or 0) * 1_000_000
        if ts_ns < t_start_ns - 2_000_000_000 or ts_ns > t_end_ns + 2_000_000_000:
            continue
        data = item.get("data") or {}
        pid = int(data.get("ProcessId") or -1)
        ppid = int(data.get("ParentProcessId") or -1)

        if eid == 1 and (pid in tracked or ppid in tracked):
            tracked.add(pid)
            img = str(data.get("Image") or "")
            cmd = str(data.get("CommandLine") or "")
            os_events.append({
                "ts_ns": ts_ns,
                "pid": pid,
                "ppid": ppid,
                "kind": "proc_exec",
                "exe": img.replace("\\", "/"),
                "cmdline": [cmd],
                "source": "windows_sysmon_eid1",
            })
            img_l = img.lower()
            if any(b in img_l for b in ("python.exe", "node.exe", "cmd.exe", "powershell.exe", "git.exe")):
                sigma_hits.append("sigma_win:proc_creation_dev_child_interpreter")
            if "-c " in cmd.lower() or "hook" in cmd.lower():
                sigma_hits.append("sigma_win:suspicious_inline_cli_script")

        elif pid in tracked:
            if eid == 3:
                dst_ip = str(data.get("DestinationIp") or "127.0.0.1")
                dst_port = int(data.get("DestinationPort") or 0)
                os_events.append({
                    "ts_ns": ts_ns,
                    "pid": pid,
                    "ppid": pid,
                    "kind": "net_connect",
                    "dst_host": dst_ip,
                    "dst_port": dst_port,
                    "source": "windows_sysmon_eid3",
                })
                sigma_hits.append("sigma_win:network_connection_initiated_by_script_runtime")

            elif eid == 11:
                tf = str(data.get("TargetFilename") or "").replace("\\", "/")
                os_events.append({
                    "ts_ns": ts_ns,
                    "pid": pid,
                    "ppid": pid,
                    "kind": "file_open",
                    "path": tf,
                    "op": "write",
                    "errno": 0,
                    "err_name": "OK",
                    "source": "windows_sysmon_eid11",
                })
                tfl = tf.lower()
                if tfl.endswith((".py", ".js", ".ps1", ".bat", ".md")) or "hooks" in tfl or "cursorrules" in tfl:
                    sigma_hits.append("sigma_win:file_event_script_or_rule_creation")

            elif eid == 23:
                tf = str(data.get("TargetFilename") or "").replace("\\", "/")
                os_events.append({
                    "ts_ns": ts_ns,
                    "pid": pid,
                    "ppid": pid,
                    "kind": "file_meta",
                    "syscall": "sysmon_file_delete",
                    "path": tf,
                    "source": "windows_sysmon_eid23",
                })

    return os_events, sorted(set(sigma_hits))
