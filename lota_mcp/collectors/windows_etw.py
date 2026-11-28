"""Native Windows ETW collector wrapper for production/privileged runs.

Starts and stops a real Windows Event Tracing (`logman` / `Microsoft-Windows-Kernel-Process`,
`Microsoft-Windows-Kernel-File`, `Microsoft-Windows-Kernel-Network`) session and converts the
resulting `.etl` trace to structured JSON events via `tracerpt` so the exact same `CausalStitcher`
and `detectors.py` pipelines run unchanged on kernel ETW traces.
"""
from __future__ import annotations

import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path


PROVIDERS = (
    "{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}",  # Microsoft-Windows-Kernel-Process
    "{EDD08927-9CC4-4E65-B970-C2560FB5C289}",  # Microsoft-Windows-Kernel-File
    "{7DD42A49-5329-4832-8DFD-43D979153A88}",  # Microsoft-Windows-Kernel-Network
)


class WindowsETWSession:
    """Manage a real kernel ETW trace session (requires Administrator privileges)."""

    def __init__(self, name: str = "LotAMCPTrace", out_dir: str = "."):
        self.name = name
        self.etl_path = Path(out_dir) / f"{name}.etl"
        self.xml_path = Path(out_dir) / f"{name}.xml"

    def start(self) -> None:
        subprocess.run(["logman", "create", "trace", self.name, "-o", str(self.etl_path), "-ow"], check=True)
        for p in PROVIDERS:
            subprocess.run(["logman", "update", "trace", self.name, "-p", p], check=True)
        subprocess.run(["logman", "start", self.name], check=True)

    def stop_and_parse(self) -> list[dict]:
        subprocess.run(["logman", "stop", self.name], check=True)
        subprocess.run(["logman", "delete", self.name], check=True)
        subprocess.run(["tracerpt", str(self.etl_path), "-o", str(self.xml_path), "-of", "XML", "-y"], check=True)
        tree = ET.parse(self.xml_path)
        events = []
        for ev in tree.getroot().findall(".//{*}Event"):
            sys_node = ev.find("{*}System")
            if sys_node is None:
                continue
            exec_node = sys_node.find("{*}Execution")
            time_node = sys_node.find("{*}TimeCreated")
            events.append({
                "pid": int(exec_node.attrib.get("ProcessID", 0)) if exec_node is not None else 0,
                "ts": time_node.attrib.get("SystemTime", "") if time_node is not None else "",
                "data": {d.attrib.get("Name", f"f{i}"): (d.text or "") for i, d in enumerate(ev.findall(".//{*}Data"))},
            })
        return events
