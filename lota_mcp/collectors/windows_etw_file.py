"""Windows Mode-3 Kernel-Native File Read & NTSTATUS Collector (`Microsoft-Windows-Kernel-File` ETW).

Eliminates Mode-1 reliance on user-space CRT / V8 (`NODE_OPTIONS`) preload shims for read-only
`file_open` telemetry and failed-open error codes (`STATUS_ACCESS_DENIED` -> `EACCES`,
`STATUS_OBJECT_NAME_NOT_FOUND` -> `ENOENT`) on Windows Server 2025.

Uses built-in Windows Event Tracing (`logman.exe` + `tracerpt.exe`) over the kernel provider
`Microsoft-Windows-Kernel-File` (`{EDD08927-9CC4-4E65-B970-C2560FB5C289}`), capturing kernel
`IRP_MJ_CREATE` (`EventID 12` / `30`) and `NameCreate` (`EventID 10`) events directly from `ntoskrnl`
even when child processes strip environment variables or execute native uninstrumented binaries.
"""
from __future__ import annotations

import ctypes
import datetime as dt
import os
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from typing import Any

KERNEL_FILE_GUID = "{EDD08927-9CC4-4E65-B970-C2560FB5C289}"
# Keywords: KERNEL_FILE_KEYWORD_FILENAME (0x10) | FILEIO (0x20) | CREATE (0x80) | CREATE_NEW_FILE (0x1000)
KERNEL_FILE_KEYWORDS = "0x10b0"

NTSTATUS_TO_ERRNO: dict[int, tuple[int, str]] = {
    0x00000000: (0, "OK"),
    0xC0000022: (13, "EACCES"),   # STATUS_ACCESS_DENIED
    0xC0000034: (2, "ENOENT"),    # STATUS_OBJECT_NAME_NOT_FOUND
    0xC000003A: (2, "ENOENT"),    # STATUS_OBJECT_PATH_NOT_FOUND
    0xC0000043: (13, "EACCES"),   # STATUS_SHARING_VIOLATION
}


def build_dos_device_map() -> dict[str, str]:
    """Map NT kernel device prefixes (`\\Device\\HarddiskVolumeX`) to DOS drive letters (`C:`)."""
    mapping: dict[str, str] = {}
    if os.name != "nt":
        return mapping
    buf = ctypes.create_unicode_buffer(1024)
    kernel32 = ctypes.windll.kernel32
    for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
        drive = f"{letter}:"
        chars = kernel32.QueryDosDeviceW(drive, buf, 1024)
        if chars > 0 and buf.value:
            mapping[buf.value.lower()] = drive
    return mapping


def normalize_nt_path(raw_path: str, dev_map: dict[str, str]) -> str:
    """Convert NT kernel object path to forward-slash normalized filesystem path."""
    p = (raw_path or "").strip()
    if not p:
        return ""
    pl = p.lower()
    for dev_prefix, drive in dev_map.items():
        if pl.startswith(dev_prefix + "\\") or pl == dev_prefix:
            p = drive + p[len(dev_prefix):]
            break
    if p.startswith("\\??\\"):
        p = p[4:]
    return p.replace("\\", "/")


class WindowsKernelFileETWCollector:
    """Bounded-session `Microsoft-Windows-Kernel-File` ETW collector for Windows Server."""

    def __init__(self, session_name: str = "LotaGuardKernelFile") -> None:
        self.session_name = session_name
        self.tmp_dir = tempfile.mkdtemp(prefix="lota_etw_")
        self.etl_path = os.path.join(self.tmp_dir, "kernel_file.etl")
        self.xml_path = os.path.join(self.tmp_dir, "kernel_file.xml")
        self.dev_map = build_dos_device_map()
        self.active = False

    def start(self) -> bool:
        """Start real-time kernel ETW session writing to `self.etl_path`."""
        if os.name != "nt":
            return False
        subprocess.run(
            ["logman.exe", "stop", self.session_name, "-ets"],
            capture_output=True,
            check=False,
        )
        cp = subprocess.run(
            [
                "logman.exe", "start", self.session_name,
                "-p", KERNEL_FILE_GUID, KERNEL_FILE_KEYWORDS, "0xff",
                "-o", self.etl_path,
                "-bs", "256", "-nb", "16", "64",
                "-ets",
            ],
            capture_output=True,
            text=True,
            timeout=15.0,
        )
        self.active = cp.returncode == 0
        return self.active

    def stop_and_collect(self, tracked_pids: set[int] | None = None, path_filter: str = "") -> list[dict[str, Any]]:
        """Stop the ETW session, decode via `tracerpt.exe`, and extract normalized `file_open` events."""
        if os.name != "nt" or not self.active:
            return []
        subprocess.run(
            ["logman.exe", "stop", self.session_name, "-ets"],
            capture_output=True,
            timeout=15.0,
            check=False,
        )
        self.active = False
        if not os.path.exists(self.etl_path):
            return []

        subprocess.run(
            ["tracerpt.exe", self.etl_path, "-o", self.xml_path, "-of", "XML", "-y"],
            capture_output=True,
            text=True,
            timeout=30.0,
            check=False,
        )
        if not os.path.exists(self.xml_path):
            return []

        return parse_kernel_file_xml(self.xml_path, self.dev_map, tracked_pids, path_filter)


def parse_kernel_file_xml(
    xml_path: str,
    dev_map: dict[str, str],
    tracked_pids: set[int] | None = None,
    path_filter: str = "",
) -> list[dict[str, Any]]:
    """Stream-parse `tracerpt` XML output for `Microsoft-Windows-Kernel-File` Create/Open events."""
    events: list[dict[str, Any]] = []
    pf_low = path_filter.replace("\\", "/").lower() if path_filter else ""
    file_obj_map: dict[str, str] = {}

    try:
        for _, elem in ET.iterparse(xml_path, events=("end",)):
            tag = elem.tag.split("}")[-1]
            if tag != "Event":
                continue
            sys_el = None
            data_map: dict[str, str] = {}
            for child in elem:
                ctag = child.tag.split("}")[-1]
                if ctag == "System":
                    sys_el = child
                elif ctag == "EventData":
                    for d in child:
                        if d.tag.split("}")[-1] == "Data":
                            k = d.attrib.get("Name", "")
                            data_map[k] = (d.text or "").strip()

            if sys_el is None:
                elem.clear()
                continue

            eid = 0
            pid = -1
            ts_ns = 0
            for sc in sys_el:
                stag = sc.tag.split("}")[-1]
                if stag == "EventID" and sc.text:
                    try:
                        eid = int(sc.text.strip())
                    except ValueError:
                        eid = 0
                elif stag == "Execution":
                    p_raw = sc.attrib.get("ProcessID", "-1").strip()
                    try:
                        pid = int(p_raw, 0)
                    except ValueError:
                        pid = -1
                elif stag == "TimeCreated":
                    st_str = sc.attrib.get("SystemTime", "")
                    if st_str:
                        try:
                            iso = st_str.replace("Z", "+00:00")
                            if "." in iso:
                                head, tail = iso.split(".", 1)
                                frac, tz = (tail.split("+", 1)[0], "+" + tail.split("+", 1)[1]) if "+" in tail else (tail, "")
                                iso = f"{head}.{frac[:6]}{tz}"
                            ts_ns = int(dt.datetime.fromisoformat(iso).timestamp() * 1e9)
                        except Exception:
                            ts_ns = 0

            fobj = data_map.get("FileObject") or data_map.get("FileKey") or ""
            raw_fn = data_map.get("OpenPath") or data_map.get("FileName") or ""
            norm_fn = normalize_nt_path(raw_fn, dev_map) if raw_fn else file_obj_map.get(fobj, "")
            if fobj and norm_fn:
                file_obj_map[fobj] = norm_fn

            # EventID 10/32 = NameCreate; 12 = Create (open/create); 15 = Read; 16 = Write; 30 = CreateNewFile
            if eid in (10, 12, 15, 16, 30, 32) and norm_fn:
                if (tracked_pids is None or pid in tracked_pids) and (not pf_low or pf_low in norm_fn.lower()):
                    st_raw = data_map.get("Status") or data_map.get("NtStatus") or "0x0"
                    try:
                        nt_code = int(st_raw, 16) if st_raw.lower().startswith("0x") else int(st_raw)
                    except ValueError:
                        nt_code = 0
                    err_no, err_name = NTSTATUS_TO_ERRNO.get(nt_code & 0xFFFFFFFF, (0 if nt_code == 0 else 5, "OK" if nt_code == 0 else "EIO"))
                    disp_raw = data_map.get("CreateDisposition") or ""
                    op = "write" if eid in (16, 30) or disp_raw in ("0", "2", "3", "4", "5") else "read"
                    # FILE_OPEN is CreateDisposition == 1 (read/existing open unless write EventID 16 follows)
                    if eid == 12 and disp_raw in ("1", "0x1", "0x00000001", ""):
                        op = "read"
                    events.append({
                        "ts_ns": ts_ns,
                        "pid": pid,
                        "ppid": pid,
                        "kind": "file_open",
                        "path": norm_fn,
                        "op": op,
                        "errno": err_no,
                        "err_name": err_name,
                        "source": "windows_etw_kernel_file",
                    })
            elem.clear()
    except Exception:
        pass
    return events
