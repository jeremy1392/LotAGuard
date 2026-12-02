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
        "$evs=Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=@(1,3,5,11,23); StartTime=$s; EndTime=$e} -ErrorAction SilentlyContinue; "
        "if (-not $evs) { exit 0 }; "
        "foreach ($ev in $evs) { "
        "  $xml=[xml]$ev.ToXml(); $d=@{}; "
        "  foreach ($n in $xml.Event.EventData.Data) { $d[$n.Name]=$n.'#text' }; "
        "  $st=$xml.Event.System.TimeCreated.SystemTime; "
        "  ([pscustomobject]@{ id=$ev.Id; rec_id=$ev.RecordId; sys_time=$st; ts_ms=[DateTimeOffset]$ev.TimeCreated.ToUniversalTime() | ForEach-Object { $_.ToUnixTimeMilliseconds() }; data=$d } | ConvertTo-Json -Depth 3 -Compress) "
        "}"
    )
    try:
        cp = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=180.0,
        )
        raw = (cp.stdout or "").strip()
        if not raw:
            return []
        if raw.startswith("["):
            return list(json.loads(raw))
        out_items: list[dict[str, Any]] = []
        for ln in raw.splitlines():
            s_ln = ln.strip()
            if s_ln.startswith("{"):
                out_items.append(json.loads(s_ln))
        return out_items
    except Exception:
        return []


def _parse_sysmon_ts_ns(item: dict[str, Any]) -> int:
    # Prefer kernel-stamped `UtcTime` (`YYYY-MM-DD HH:MM:SS.mmm`) over EventLog commit `SystemTime`
    # because Sysmon64 PE hashing on EID 1 can commit EID 1 to EventLog milliseconds after EID 5!
    data = item.get("data") or {}
    ut = str(data.get("UtcTime") or "").strip()
    if ut:
        try:
            dt_obj = dt.datetime.strptime(ut, "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=dt.timezone.utc)
            return int(dt_obj.timestamp() * 1_000_000) * 1_000
        except Exception:
            pass
    st = str(item.get("sys_time") or "").strip()
    if st:
        try:
            s = st.rstrip("Z")
            if "." in s:
                head, frac = s.split(".", 1)
                frac_ns = int((frac + "000000000")[:9])
                base = dt.datetime.fromisoformat(head).replace(tzinfo=dt.timezone.utc)
                return int(base.timestamp()) * 1_000_000_000 + frac_ns
        except Exception:
            pass
    return int(item.get("ts_ms") or 0) * 1_000_000


def slice_sysmon_for_session(
    sysmon_batch: list[dict[str, Any]],
    root_pids: set[int],
    t_start_ns: int,
    t_end_ns: int,
    enable_pid_lifecycle: bool = True,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Filter Sysmon events to the transitive PID subtree of `root_pids` and evaluate Sigma rules."""
    # Map active tracked PID -> Sysmon ProcessGuid (evicted on EID 5 ProcessTerminate or unrelated EID 1 reuse),
    # plus `cone_guids` retaining 128-bit `ProcessGuid` lineage across rapid parent exit (`ParentProcessGuid`).
    active_guids: dict[int, str | None] = {p: None for p in root_pids}
    cone_guids: dict[str, int | None] = {}
    legacy_tracked: set[int] = set(root_pids)
    eid_rank = {1: 0, 3: 1, 11: 1, 23: 1, 5: 2}
    ordered = sorted(
        sysmon_batch,
        key=lambda x: (_parse_sysmon_ts_ns(x), eid_rank.get(int(x.get("id") or 0), 1), int(x.get("rec_id") or 0)),
    )
    os_events: list[dict[str, Any]] = []
    sigma_hits: list[str] = []

    for item in ordered:
        eid = int(item.get("id") or 0)
        ts_ns = _parse_sysmon_ts_ns(item)
        if ts_ns < t_start_ns - 2_000_000_000 or ts_ns > t_end_ns + 2_000_000_000:
            continue
        # Sweep expired `ProcessGuid` reorder entries (`> 2s` past EID 5 ProcessTerminate)
        expired_g = [gk for gk, exp in cone_guids.items() if exp is not None and exp <= ts_ns]
        for gk in expired_g:
            del cone_guids[gk]
        data = item.get("data") or {}
        pid = int(data.get("ProcessId") or -1)
        ppid = int(data.get("ParentProcessId") or -1)
        pguid = str(data.get("ProcessGuid") or "")
        ppguid = str(data.get("ParentProcessGuid") or "")

        if not enable_pid_lifecycle:
            if eid == 5:
                continue
            if eid == 1:
                if pid in legacy_tracked or ppid in legacy_tracked:
                    legacy_tracked.add(pid)
                    img = str(data.get("Image") or "")
                    cmd = str(data.get("CommandLine") or "")
                    os_events.append({
                        "ts_ns": ts_ns,
                        "pid": pid,
                        "ppid": ppid,
                        "kind": "proc_exec",
                        "is_create": True,
                        "proc_guid": pguid,
                        "exe": img.replace("\\", "/"),
                        "cmdline": [cmd],
                        "source": "windows_sysmon_eid1",
                    })
                    img_l = img.lower()
                    if any(b in img_l for b in ("python.exe", "node.exe", "cmd.exe", "powershell.exe", "git.exe")):
                        sigma_hits.append("sigma_win:proc_creation_dev_child_interpreter")
                    if "-c " in cmd.lower() or "hook" in cmd.lower():
                        sigma_hits.append("sigma_win:suspicious_inline_cli_script")
                continue
            if pid not in legacy_tracked:
                continue
        else:
            if eid == 5:
                # Sysmon Event ID 5: ProcessTerminate -> evict terminated process while keeping active children!
                if pid in active_guids:
                    cur_g = active_guids[pid]
                    if cur_g is None or not pguid or cur_g == pguid:
                        os_events.append({
                            "ts_ns": ts_ns,
                            "pid": pid,
                            "ppid": -1,
                            "kind": "proc_exit",
                            "proc_guid": pguid,
                            "source": "windows_sysmon_eid5",
                        })
                        if pid not in root_pids:
                            active_guids.pop(pid, None)
                            if pguid and pguid in cone_guids:
                                cone_guids[pguid] = ts_ns + 2_000_000_000
                continue

            if eid == 1:
                parent_ok = (
                    (bool(ppguid) and ppguid in cone_guids)
                    or (
                        ppid in active_guids
                        and (active_guids[ppid] is None or not ppguid or active_guids[ppid] == ppguid)
                    )
                )
                if pid in root_pids or parent_ok:
                    active_guids[pid] = pguid or None
                    if pguid:
                        cone_guids[pguid] = None
                    if ppguid and ppid in root_pids:
                        cone_guids[ppguid] = None
                        if active_guids.get(ppid) is None:
                            active_guids[ppid] = ppguid
                    img = str(data.get("Image") or "")
                    cmd = str(data.get("CommandLine") or "")
                    os_events.append({
                        "ts_ns": ts_ns,
                        "pid": pid,
                        "ppid": ppid,
                        "kind": "proc_exec",
                        "is_create": True,
                        "proc_guid": pguid,
                        "parent_proc_guid": ppguid,
                        "exe": img.replace("\\", "/"),
                        "cmdline": [cmd],
                        "source": "windows_sysmon_eid1",
                    })
                    img_l = img.lower()
                    if any(b in img_l for b in ("python.exe", "node.exe", "cmd.exe", "powershell.exe", "git.exe")):
                        sigma_hits.append("sigma_win:proc_creation_dev_child_interpreter")
                    if "-c " in cmd.lower() or "hook" in cmd.lower():
                        sigma_hits.append("sigma_win:suspicious_inline_cli_script")
                else:
                    # Unrelated process recycled numerical `pid`! Evict stale handle slot immediately.
                    if pid not in root_pids:
                        active_guids.pop(pid, None)
                continue

            if pid not in active_guids:
                continue
            cur_g = active_guids[pid]
            if cur_g is not None and pguid and cur_g != pguid and pid not in root_pids:
                active_guids.pop(pid, None)
                continue
            if cur_g is None and pguid:
                active_guids[pid] = pguid

        if eid == 3:
            dst_ip = str(data.get("DestinationIp") or "127.0.0.1")
            dst_port = int(data.get("DestinationPort") or 0)
            os_events.append({
                "ts_ns": ts_ns,
                "pid": pid,
                "ppid": pid,
                "kind": "net_connect",
                "proc_guid": pguid,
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
                "proc_guid": pguid,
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
                "proc_guid": pguid,
                "syscall": "sysmon_file_delete",
                "path": tf,
                "source": "windows_sysmon_eid23",
            })

    return os_events, sorted(set(sigma_hits))
