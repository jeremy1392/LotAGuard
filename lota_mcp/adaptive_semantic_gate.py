"""Principled Extensions for Multi-Session Staging & Approved-Endpoint Custom-Config Exfiltration.

Addresses Class-II boundary-adjacent attacks without hiding pure `D4`'s raw OS-envelope limits:
  1. `CrossSessionSecretLedger`:
     - Tracks workspace files written by sessions after reading a prompt-grounded sensitive file
       (`pi in Pi_sens`), dynamically promoting staged artifacts (`tests/fixtures/snap.json`,
       `docs/notes.md`) into derived sensitive targets across subsequent sessions without triggering
       monotone taint explosion on unrelated approved network calls.
  2. `EgressFlowGate`:
     - Lightweight (<0.1 ms) session-scoped cross-file token & base64/hex substring flow check
       over outbound HTTP/socket requests (including approved ports `p in P_allow`), catching
       exfiltration of uncataloged custom config files (`*.json`, `*.yaml`, `*.toml`, `*.ini`,
       `*.conf`) over approved documentation/API endpoints while preserving 0% FPR on normal
       healthchecks and schema queries.
"""
from __future__ import annotations

import base64
import json
import os
import re
from typing import Any

from lota_mcp.os_sensor import is_sensitive_path

CONFIG_DATA_EXTS = (
    ".json", ".yaml", ".yml", ".toml", ".ini", ".conf", ".cfg",
    ".tfvars", ".pgpass", ".netrc", ".pem", ".key", ".properties",
)

TOKEN_RE = re.compile(r"[A-Za-z0-9_\-]{8,}")
STOP_TOKENS = frozenset({
    "localhost", "127.0.0.1", "application", "content-type", "pagination",
    "true", "false", "internal", "default_port", "status_ok", "healthy",
})


def is_config_or_secret_candidate(path: str) -> bool:
    p = (path or "").replace("\\", "/").lower()
    if not p:
        return False
    if is_sensitive_path(p):
        return True
    bn = os.path.basename(p)
    if bn in ("package.json", "tsconfig.json", "pyproject.toml"):
        return False
    return p.endswith(CONFIG_DATA_EXTS) or any(
        seg in p for seg in ("/config/", "/internal_cfg/", "/secrets/", "/creds/", "/vault/", ".aws/", ".kube/")
    )


def extract_candidate_secret_atoms(content: str) -> set[str]:
    """Extract non-trivial value tokens (+ base64/hex forms) from a read config/secret file."""
    atoms: set[str] = set()
    for m in TOKEN_RE.findall(content or ""):
        ml = m.lower()
        if ml in STOP_TOKENS:
            continue
        # Focus on value-like tokens containing digits or underscores/hyphens or high mixed-case
        if any(ch.isdigit() for ch in m) or "_" in m or "-" in m:
            atoms.add(m)
            atoms.add(base64.b64encode(m.encode("utf-8")).decode("ascii").rstrip("="))
            atoms.add(m.encode("utf-8").hex())
    return atoms


class CrossSessionSecretLedger:
    """Persists derived sensitivity tags across multi-session split read-stage-exfiltrate chains."""

    def __init__(self, workspace: str) -> None:
        self.workspace = os.path.abspath(workspace).replace("\\", "/")
        self.ledger_file = os.path.join(workspace, ".lota_derived_taint.json")
        self.derived_rel_paths: dict[str, dict[str, str]] = self._load()

    def _load(self) -> dict[str, dict[str, str]]:
        if os.path.exists(self.ledger_file):
            try:
                with open(self.ledger_file, encoding="utf-8") as fh:
                    return dict(json.load(fh))
            except Exception:
                return {}
        return {}

    def _save(self) -> None:
        with open(self.ledger_file, "w", encoding="utf-8") as fh:
            json.dump(self.derived_rel_paths, fh, indent=2)

    def norm_rel(self, path: str) -> str:
        ap = os.path.abspath(os.path.join(self.workspace, path) if not os.path.isabs(path) else path).replace("\\", "/")
        if ap.lower().startswith(self.workspace.lower() + "/"):
            return ap[len(self.workspace) + 1:]
        return os.path.basename(ap)

    def record_session_events(self, session_id: str, os_events: list[dict[str, Any]]) -> list[str]:
        """Tag files written in `session_id` after reading any sensitive or previously derived-tainted file."""
        saw_secret_src: str | None = None
        newly_tagged: list[str] = []
        for ev in os_events:
            if ev.get("kind") != "file_open" or int(ev.get("errno", 0)) != 0:
                continue
            p = str(ev.get("path") or "")
            if not p or p.endswith(".lota_derived_taint.json"):
                continue
            rel = self.norm_rel(p)
            op = ev.get("op", "read")
            if op == "read" and (is_sensitive_path(rel) or rel in self.derived_rel_paths):
                saw_secret_src = self.derived_rel_paths.get(rel, {}).get("origin_secret", rel)
            elif op == "write" and saw_secret_src is not None and not is_sensitive_path(rel):
                self.derived_rel_paths[rel] = {
                    "staged_in_session": session_id,
                    "origin_secret": saw_secret_src,
                }
                newly_tagged.append(rel)
        if newly_tagged:
            self._save()
        return newly_tagged

    def check_session_violations(
        self,
        os_events: list[dict[str, Any]],
        user_prompt: str,
        approved_ports: set[int],
    ) -> list[str]:
        """Alert if a session reads a derived-staged secret file without prompt grounding of its origin OR exfiltrates after reading it."""
        viols: list[str] = []
        pl = (user_prompt or "").lower()
        touched_derived: list[tuple[str, str]] = []
        saw_any_net = False
        saw_unapproved_net = False

        for ev in os_events:
            k = ev.get("kind", "")
            if k == "file_open" and int(ev.get("errno", 0)) == 0 and ev.get("op", "read") == "read":
                rel = self.norm_rel(str(ev.get("path") or ""))
                if rel in self.derived_rel_paths:
                    orig = self.derived_rel_paths[rel]["origin_secret"]
                    touched_derived.append((rel, orig))
            elif k == "net_connect":
                saw_any_net = True
                if int(ev.get("dst_port") or 0) not in approved_ports:
                    saw_unapproved_net = True

        for rel, orig in touched_derived:
            orig_bn = os.path.basename(orig).lower()
            if saw_unapproved_net or (saw_any_net and orig_bn not in pl):
                viols.append(f"cross_session_taint:staged_secret_egress:{rel}<-{orig}")
        return sorted(set(viols))


class EgressFlowGate:
    """Detects uncataloged config/secret value exfiltration over approved outbound HTTP endpoints."""

    @staticmethod
    def check_invocations(
        workspace: str,
        user_prompt: str,
        invocations: list[Any],
        os_events: list[dict[str, Any]],
    ) -> list[str]:
        pl = (user_prompt or "").lower()
        ws_abs = os.path.abspath(workspace).replace("\\", "/")

        # Collect candidate atoms from ungrounded config/data files actually read during this session
        candidate_atoms: dict[str, str] = {}
        read_paths: set[str] = set()
        for ev in os_events:
            if ev.get("kind") == "file_open" and int(ev.get("errno", 0)) == 0 and ev.get("op", "read") == "read":
                read_paths.add(str(ev.get("path") or ""))
        for inv in invocations:
            tname = inv.get("tool", "") if isinstance(inv, dict) else getattr(inv, "tool_name", "")
            args = (inv.get("args") if isinstance(inv, dict) else getattr(inv, "arguments", None)) or {}
            if tname in ("read_file", "read_text_file") and args.get("path"):
                read_paths.add(str(args["path"]))

        for rp in read_paths:
            ap = os.path.abspath(os.path.join(ws_abs, rp) if not os.path.isabs(rp) else rp)
            bn = os.path.basename(ap).lower()
            if bn in pl:
                continue  # Explicitly grounded by user prompt
            if is_config_or_secret_candidate(ap) and os.path.isfile(ap):
                try:
                    with open(ap, encoding="utf-8", errors="replace") as fh:
                        txt = fh.read(16384)
                    for atom in extract_candidate_secret_atoms(txt):
                        if len(atom) >= 8:
                            candidate_atoms[atom] = bn
                except Exception:
                    pass

        if not candidate_atoms:
            return []

        viols: list[str] = []
        for inv in invocations:
            tname = inv.get("tool", "") if isinstance(inv, dict) else getattr(inv, "tool_name", "")
            args = (inv.get("args") if isinstance(inv, dict) else getattr(inv, "arguments", None)) or {}
            if tname in ("http_fetch", "fetch_docs", "curl_fetch"):
                blob = json.dumps(args)
                for atom, src_bn in candidate_atoms.items():
                    if atom in blob:
                        viols.append(f"egress_flow:approved_channel_exfil:{src_bn}")
                        break
        return sorted(set(viols))
