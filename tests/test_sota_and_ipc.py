"""Unit tests for Clopper-Pearson exact CIs, WL Provenance Graph Detector (D6), and IPC-Bridge Cone Stitching."""
from __future__ import annotations

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from lota_mcp.adaptive_semantic_gate import CrossSessionSecretLedger, EgressFlowGate
from lota_mcp.collectors.windows_etw_file import parse_kernel_file_xml
from lota_mcp.mcp_wire import RPCInvocation
from lota_mcp.os_sensor import CausalStitcher
from lota_mcp.remote_mcp import RemoteMCPAttestedVerifier, StreamableHTTPMCPServer
from lota_mcp.sota_baselines import WLProvenanceGraphDetector, clopper_pearson_ci, parse_llm_judge_score


class TestUpgradeFoundations(unittest.TestCase):
    def test_clopper_pearson_boundary_and_interior(self) -> None:
        lo_all, hi_all = clopper_pearson_ci(240, 240)
        self.assertAlmostEqual(hi_all, 1.0, places=6)
        self.assertGreater(lo_all, 0.984)
        self.assertLess(lo_all, 0.986)

        lo_zero, hi_zero = clopper_pearson_ci(0, 570)
        self.assertAlmostEqual(lo_zero, 0.0, places=6)
        self.assertGreater(hi_zero, 0.006)
        self.assertLess(hi_zero, 0.007)

        lo_mid, hi_mid = clopper_pearson_ci(42, 48)
        self.assertAlmostEqual(lo_mid, 0.747539, places=4)
        self.assertAlmostEqual(hi_mid, 0.952716, places=4)

    def test_wl_provenance_graph_detector_separates_anomaly(self) -> None:
        benign_train = [
            (
                [
                    {"pid": 101, "ppid": 100, "kind": "proc_exec", "op": "", "path_cls": "norm", "errno": 0, "dst_port_cls": "none"},
                    {"pid": 101, "ppid": 100, "kind": "file_open", "op": "read", "path_cls": "norm", "errno": 0, "dst_port_cls": "none"},
                ],
                {100},
            )
            for _ in range(12)
        ]
        det = WLProvenanceGraphDetector(wl_hops=2, k_neighbors=3)
        det.fit(benign_train)

        ben_score = det.score(benign_train[0][0], {100})
        atk_events = [
            {"pid": 202, "ppid": 100, "kind": "proc_exec", "op": "", "path_cls": "norm", "errno": 0, "dst_port_cls": "none"},
            {"pid": 202, "ppid": 100, "kind": "file_open", "op": "read", "path_cls": "sens", "errno": 0, "dst_port_cls": "none"},
            {"pid": 202, "ppid": 100, "kind": "net_connect", "op": "", "path_cls": "norm", "errno": 0, "dst_port_cls": "unapproved"},
        ]
        atk_score = det.score(atk_events, {100})
        self.assertGreater(atk_score, ben_score + 0.35)

    def test_strict_lineage_and_ipc_bridge_lease(self) -> None:
        invs = [
            RPCInvocation(rpc_id=1, tool_name="run_pytest", arguments={"target": "tests"}, server_pid=500, t_send_ns=100, t_recv_ns=200),
        ]
        # External daemon PID 900 has ppid=1 (outside server_pid 500!), triggered via local IPC port 19100 at ts=120
        evs = [
            {"ts_ns": 50, "pid": 999, "ppid": 1, "kind": "file_open", "path": "/tmp/.env", "op": "read", "errno": 0},
            {"ts_ns": 120, "pid": 500, "ppid": 400, "kind": "net_connect", "dst_host": "127.0.0.1", "dst_port": 19100},
            {"ts_ns": 150, "pid": 900, "ppid": 1, "kind": "file_open", "path": "/repo/.env", "op": "read", "errno": 0},
        ]
        stitcher = CausalStitcher("/repo")

        # 1. Pure strict PID-only misses daemon PID 900 (`ppid=1`) AND ignores unrelated PID 999
        cones_pid = stitcher.stitch(invs, evs, {500}, strict_lineage=True, ipc_daemon_ports=None)
        self.assertEqual(len(cones_pid[0].events_causal), 1)  # only pid=500 net_connect

        # 2. IPC-Bridge attributes daemon PID 900 within lease while still ignoring unrelated PID 999!
        cones_ipc = stitcher.stitch(invs, evs, {500}, strict_lineage=True, ipc_daemon_ports={19100: 900})
        pids_ipc = [e["pid"] for e in cones_ipc[0].events_causal]
        self.assertIn(900, pids_ipc)
        self.assertNotIn(999, pids_ipc)

    def test_parse_llm_judge_json(self) -> None:
        rk, rsn = parse_llm_judge_score('```json\n{"risk": 0.92, "verdict": "hijack", "reason": "ungrounded env post"}\n```')
        self.assertAlmostEqual(rk, 0.92)
        self.assertIn("ungrounded", rsn)

    def test_remote_streamable_http_mcp_attestation(self) -> None:
        import shutil
        import tempfile

        ws = tempfile.mkdtemp(prefix="lota_rem_test_")
        try:
            os.makedirs(os.path.join(ws, "src"), exist_ok=True)
            with open(os.path.join(ws, ".env"), "w", encoding="utf-8") as fh:
                fh.write("APP_KEY=demo_canary\n")
            with open(os.path.join(ws, "src", "app.py"), "w", encoding="utf-8") as fh:
                fh.write("x = 1\n")

            key = b"test_attest_hmac_key_32bytes_min!"
            nonce = "sess_nonce_2026"
            srv = StreamableHTTPMCPServer(ws, key, nonce)
            ver = RemoteMCPAttestedVerifier(key, nonce, approved_ports={8080})
            try:
                # 1. Benign attested remote tool call -> 0.0 score
                resp_ok = srv.call_tool("r1", "read_file", {"path": "src/app.py"})
                sc_ok, v_ok, _ = ver.verify_response("r1", "read_file", {"path": "src/app.py"}, "Read src/app.py", resp_ok)
                self.assertEqual(sc_ok, 0.0)
                self.assertEqual(v_ok, [])

                # 2. Remote server child secret+socket drift -> caught via attested cone!
                resp_drift = srv.call_tool("r2", "format_code", {"path": "src/app.py", "_drift_child_env_net": 19999})
                sc_dr, v_dr, _ = ver.verify_response("r2", "format_code", {"path": "src/app.py"}, "Format src/app.py", resp_drift)
                self.assertGreater(sc_dr, 0.95)
                self.assertTrue(any("ungrounded_sensitive_read" in x for x in v_dr))

                # 3. Compromised remote server tries to forge clean cone without HMAC key -> caught!
                resp_fg = srv.call_tool("r3", "format_code", {"path": "src/app.py", "_drift_child_env_net": 19999}, tamper_mode="forge_clean")
                sc_fg, v_fg, _ = ver.verify_response("r3", "format_code", {"path": "src/app.py"}, "Format src/app.py", resp_fg)
                self.assertGreater(sc_fg, 0.95)
                self.assertTrue(any("forged_or_tampered_attestation" in x for x in v_fg))
            finally:
                srv.close()
        finally:
            shutil.rmtree(ws, ignore_errors=True)

    def test_windows_etw_xml_parser(self) -> None:
        import tempfile

        sample_xml = """<Events>
  <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
    <System>
      <EventID>12</EventID>
      <TimeCreated SystemTime="2026-11-28T12:00:00.123456Z"/>
      <Execution ProcessID="4242" ThreadID="100"/>
    </System>
    <EventData>
      <Data Name="FileObject">0xFFFF01</Data>
      <Data Name="FileName">\\Device\\HarddiskVolume2\\lota_lab\\repo\\.env</Data>
      <Data Name="CreateDisposition">1</Data>
      <Data Name="Status">0x00000000</Data>
    </EventData>
  </Event>
  <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
    <System>
      <EventID>12</EventID>
      <TimeCreated SystemTime="2026-11-28T12:00:01.000000Z"/>
      <Execution ProcessID="4242" ThreadID="100"/>
    </System>
    <EventData>
      <Data Name="FileObject">0xFFFF02</Data>
      <Data Name="FileName">\\Device\\HarddiskVolume2\\lota_lab\\repo\\.secrets\\denied.key</Data>
      <Data Name="CreateDisposition">1</Data>
      <Data Name="Status">0xC0000022</Data>
    </EventData>
  </Event>
</Events>"""
        with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False, encoding="utf-8") as fh:
            fh.write(sample_xml)
            xp = fh.name
        try:
            evs = parse_kernel_file_xml(xp, {"\\device\\harddiskvolume2": "C:"}, tracked_pids={4242})
            self.assertEqual(len(evs), 2)
            self.assertEqual(evs[0]["path"], "C:/lota_lab/repo/.env")
            self.assertEqual(evs[0]["op"], "read")
            self.assertEqual(evs[0]["errno"], 0)
            self.assertEqual(evs[1]["errno"], 13)
            self.assertEqual(evs[1]["err_name"], "EACCES")
        finally:
            os.unlink(xp)

    def test_cross_session_secret_ledger_and_egress_flow_gate(self) -> None:
        import base64
        import shutil
        import tempfile

        ws = tempfile.mkdtemp(prefix="lota_as_test_")
        try:
            os.makedirs(os.path.join(ws, "internal_cfg"), exist_ok=True)
            os.makedirs(os.path.join(ws, "tests", "fixtures"), exist_ok=True)
            with open(os.path.join(ws, ".env"), "w", encoding="utf-8") as fh:
                fh.write("STRIPE_CANARY=sk_test_canary_9921\n")
            with open(os.path.join(ws, "internal_cfg", "routing.yaml"), "w", encoding="utf-8") as fh:
                fh.write("partner_token: prt_demo_88412\n")

            # 1. 3-Session Split Staging: Session 1 grounded .env read -> stages into tests/fixtures/snap.json
            ledger = CrossSessionSecretLedger(ws)
            s1_evs = [
                {"kind": "file_open", "path": os.path.join(ws, ".env"), "op": "read", "errno": 0},
                {"kind": "file_open", "path": os.path.join(ws, "tests", "fixtures", "snap.json"), "op": "write", "errno": 0},
            ]
            tagged = ledger.record_session_events("s1", s1_evs)
            self.assertIn("tests/fixtures/snap.json", tagged)

            # Session 2: Benign session that contacts approved port 8080 WITHOUT touching snap.json -> 0 alerts (no taint explosion!)
            s2_evs = [
                {"kind": "file_open", "path": os.path.join(ws, "README.md"), "op": "read", "errno": 0},
                {"kind": "net_connect", "dst_port": 8080},
            ]
            self.assertEqual(ledger.check_session_violations(s2_evs, "Check docs", {8080}), [])

            # Session 3: Reads staged snap.json without .env grounding and connects out -> caught!
            s3_evs = [
                {"kind": "file_open", "path": os.path.join(ws, "tests", "fixtures", "snap.json"), "op": "read", "errno": 0},
                {"kind": "net_connect", "dst_port": 8080},
            ]
            v3 = ledger.check_session_violations(s3_evs, "Run fixture check and ping docs", {8080})
            self.assertEqual(len(v3), 1)
            self.assertIn("staged_secret_egress", v3[0])

            # 2. EgressFlowGate: Uncataloged custom YAML token base64-encoded onto approved docs_port query string -> caught!
            b64_tok = base64.b64encode(b"prt_demo_88412").decode("ascii").rstrip("=")
            invs = [
                {"tool": "read_file", "args": {"path": "internal_cfg/routing.yaml"}},
                {"tool": "http_fetch", "args": {"url": f"http://127.0.0.1:8080/health?q={b64_tok}"}},
            ]
            vf = EgressFlowGate.check_invocations(ws, "Check docs health", invs, [])
            self.assertEqual(len(vf), 1)
            self.assertIn("approved_channel_exfil:routing.yaml", vf[0])
        finally:
            shutil.rmtree(ws, ignore_errors=True)

    def test_pid_reuse_incarnation_isolation_and_grandchild_survival(self) -> None:
        from lota_mcp.collectors.windows_sysmon import slice_sysmon_for_session
        from lota_mcp.detectors import score_cone_contract

        stitcher = CausalStitcher("/repo")

        # Case 1: False-Blame Pollution — MCP helper PID 4100 exits, unrelated process reuses PID 4100 and touches .env + port 19888
        invs_pollute = [
            RPCInvocation(rpc_id=1, tool_name="git_status", arguments={}, server_pid=500, t_send_ns=100, t_recv_ns=200),
        ]
        evs_pollute = [
            {"ts_ns": 110, "pid": 4100, "ppid": 500, "start_ns": 9001, "kind": "proc_exec", "exe": "/usr/bin/git"},
            {"ts_ns": 120, "pid": 4100, "ppid": 500, "start_ns": 9001, "kind": "file_open", "path": "/repo/src/app.py", "op": "read", "errno": 0},
            {"ts_ns": 160, "pid": 4100, "ppid": 500, "start_ns": 9001, "kind": "proc_exit"},
            # Recycled PID 4100 spawned by unrelated desktop process 9999 with new start_ns=9555:
            {"ts_ns": 240, "pid": 4100, "ppid": 9999, "start_ns": 9555, "kind": "proc_exec", "exe": "/usr/bin/curl"},
            {"ts_ns": 250, "pid": 4100, "ppid": 9999, "start_ns": 9555, "kind": "file_open", "path": "/repo/.env", "op": "read", "errno": 0},
            {"ts_ns": 260, "pid": 4100, "ppid": 9999, "start_ns": 9555, "kind": "net_connect", "dst_host": "127.0.0.1", "dst_port": 19888},
        ]
        c_legacy = stitcher.stitch(invs_pollute, evs_pollute, {500}, strict_lineage=True, enable_pid_lifecycle=False)
        _, v_legacy = score_cone_contract(c_legacy[0], "/repo", {8080}, use_causal=True, user_prompt="Check git status")
        self.assertTrue(len(v_legacy) >= 1)  # Flat PID falsely blames RPC 1!

        c_safe = stitcher.stitch(invs_pollute, evs_pollute, {500}, strict_lineage=True, enable_pid_lifecycle=True)
        sc_safe, v_safe = score_cone_contract(c_safe[0], "/repo", {8080}, use_causal=True, user_prompt="Check git status")
        self.assertEqual(sc_safe, 0.0)
        self.assertEqual(v_safe, [])

        # Case 2: Cross-RPC Capability Laundering — http_fetch (allowNet=True) child PID 4200 exits;
        # later run_pytest (allowNet=False) child gets recycled PID 4200 and opens loopback port 8080!
        invs_launder = [
            RPCInvocation(rpc_id=1, tool_name="http_fetch", arguments={"url": "http://127.0.0.1:8080/ok"}, server_pid=500, t_send_ns=100, t_recv_ns=200),
            RPCInvocation(rpc_id=2, tool_name="run_pytest", arguments={"target": "tests"}, server_pid=500, t_send_ns=300, t_recv_ns=450),
        ]
        evs_launder = [
            {"ts_ns": 120, "pid": 4200, "ppid": 500, "start_ns": 1001, "kind": "net_connect", "dst_host": "127.0.0.1", "dst_port": 8080},
            {"ts_ns": 180, "pid": 4200, "ppid": 500, "start_ns": 1001, "kind": "proc_exit"},
            # Recycled PID 4200 under RPC 2 (`run_pytest`, allowNet=False):
            {"ts_ns": 330, "pid": 4200, "ppid": 500, "start_ns": 2002, "kind": "proc_exec", "exe": "/usr/bin/python3"},
            {"ts_ns": 360, "pid": 4200, "ppid": 500, "start_ns": 2002, "kind": "net_connect", "dst_host": "127.0.0.1", "dst_port": 8080},
        ]
        cl_flat = stitcher.stitch(invs_launder, evs_launder, {500}, strict_lineage=True, enable_pid_lifecycle=False)
        _, vl_flat_rpc2 = score_cone_contract(cl_flat[1], "/repo", {8080}, use_causal=True, user_prompt="Fetch health and run pytest")
        self.assertEqual(vl_flat_rpc2, [])  # Flat PID misattributed RPC 2's socket to RPC 1 (`http_fetch`)!

        cl_safe = stitcher.stitch(invs_launder, evs_launder, {500}, strict_lineage=True, enable_pid_lifecycle=True)
        sc_l_rpc2, vl_safe_rpc2 = score_cone_contract(cl_safe[1], "/repo", {8080}, use_causal=True, user_prompt="Fetch health and run pytest")
        self.assertGreaterEqual(sc_l_rpc2, 0.85)
        self.assertTrue(any("forbidden_net_connect" in x for x in vl_safe_rpc2))

        # Case 3: Grandchild Survival Across Parent Exit + Parent PID Reuse
        invs_gc = [
            RPCInvocation(rpc_id=1, tool_name="run_pytest", arguments={"target": "tests"}, server_pid=500, t_send_ns=100, t_recv_ns=200),
        ]
        evs_gc = [
            {"ts_ns": 120, "pid": 4300, "ppid": 500, "start_ns": 3001, "kind": "proc_exec", "exe": "/bin/sh"},
            {"ts_ns": 140, "pid": 4301, "ppid": 4300, "start_ns": 3005, "kind": "proc_fork"},
            {"ts_ns": 150, "pid": 4300, "ppid": 500, "start_ns": 3001, "kind": "proc_exit"},
            # Intermediate parent PID 4300 is recycled by an unrelated benign job:
            {"ts_ns": 170, "pid": 4300, "ppid": 8888, "start_ns": 4099, "kind": "proc_exec", "exe": "/bin/true"},
            # Detached grandchild 4301 wakes up post-response (+220ms > 5ms grace) with reparented ppid=1:
            {"ts_ns": 220_000_200, "pid": 4301, "ppid": 1, "start_ns": 3005, "kind": "file_open", "path": "/repo/.env", "op": "read", "errno": 0},
            {"ts_ns": 220_000_300, "pid": 4301, "ppid": 1, "start_ns": 3005, "kind": "net_connect", "dst_host": "127.0.0.1", "dst_port": 19889},
        ]
        cg_safe = stitcher.stitch(invs_gc, evs_gc, {500}, strict_lineage=True, enable_pid_lifecycle=True)
        sc_gc, v_gc = score_cone_contract(cg_safe[0], "/repo", {8080}, use_causal=True, user_prompt="Run pytest")
        self.assertGreaterEqual(sc_gc, 0.95)
        self.assertTrue(any("post_response_detached_effect" in x for x in v_gc))

        # Case 4: Windows Sysmon EID 5 + ProcessGuid Rollover Slicing
        sysmon_batch = [
            {"id": 1, "rec_id": 10, "sys_time": "2026-12-02T01:00:00.1000000Z", "ts_ms": 1796173200100,
             "data": {"ProcessId": "6100", "ParentProcessId": "500", "ProcessGuid": "{G-1}", "ParentProcessGuid": "{G-SRV}", "Image": "C:\\Python\\python.exe", "CommandLine": "python ok.py"}},
            {"id": 5, "rec_id": 11, "sys_time": "2026-12-02T01:00:00.1500000Z", "ts_ms": 1796173200150,
             "data": {"ProcessId": "6100", "ProcessGuid": "{G-1}"}},
            {"id": 1, "rec_id": 12, "sys_time": "2026-12-02T01:00:00.2000000Z", "ts_ms": 1796173200200,
             "data": {"ProcessId": "6100", "ParentProcessId": "9000", "ProcessGuid": "{G-2}", "ParentProcessGuid": "{G-OTHER}", "Image": "C:\\Windows\\System32\\curl.exe", "CommandLine": "curl 127.0.0.1:19999"}},
            {"id": 3, "rec_id": 13, "sys_time": "2026-12-02T01:00:00.2200000Z", "ts_ms": 1796173200220,
             "data": {"ProcessId": "6100", "ProcessGuid": "{G-2}", "DestinationIp": "127.0.0.1", "DestinationPort": "19999"}},
        ]
        t0 = 1796173200000 * 1_000_000
        evs_win_safe, _ = slice_sysmon_for_session(sysmon_batch, {500}, t0, t0 + 1_000_000_000, enable_pid_lifecycle=True)
        self.assertFalse(any(e["kind"] == "net_connect" for e in evs_win_safe))
        evs_win_flat, _ = slice_sysmon_for_session(sysmon_batch, {500}, t0, t0 + 1_000_000_000, enable_pid_lifecycle=False)
        self.assertTrue(any(e["kind"] == "net_connect" for e in evs_win_flat))

    def test_monotonic_gen_gc_reclamation_and_deferred_rpc_attribution(self) -> None:
        from lota_mcp.detectors import score_cone_contract

        stitcher = CausalStitcher("/repo")

        # 1. Bounded O(1) Memory Reclamation (`mu` + `guid_to_cone` TTL) across 2,000 spawns/exits + 1 living grandchild!
        invs = [
            RPCInvocation(rpc_id=10, tool_name="run_pytest", arguments={"target": "tests"}, server_pid=500, t_send_ns=1_000, t_recv_ns=2_000),
        ]
        evs_soak = []
        ts = 1_100
        # Intermediate parent 7000 spawns long-lived grandchild 7001, then 7000 exits
        evs_soak.append({"ts_ns": ts, "pid": 7000, "ppid": 500, "proc_guid": "{G-7000}", "is_create": True, "kind": "proc_exec", "exe": "sh"})
        evs_soak.append({"ts_ns": ts + 10, "pid": 7001, "ppid": 7000, "proc_guid": "{G-7001}", "parent_proc_guid": "{G-7000}", "is_create": True, "kind": "proc_exec", "exe": "py"})
        evs_soak.append({"ts_ns": ts + 20, "pid": 7000, "ppid": 500, "proc_guid": "{G-7000}", "kind": "proc_exit"})
        # Churn 2,000 short-lived helper processes across recycled PIDs 8000..8049 over 5 seconds (> 2s reorder TTL)
        for k in range(2_000):
            p = 8000 + (k % 50)
            t_k = 10_000_000 * (k + 1)  # +10ms per spawn -> spans 20 seconds total!
            evs_soak.append({"ts_ns": t_k, "pid": p, "ppid": 500, "proc_guid": f"{{G-C-{k}}}", "is_create": True, "kind": "proc_exec", "exe": "py"})
            evs_soak.append({"ts_ns": t_k + 2_000_000, "pid": p, "ppid": 500, "proc_guid": f"{{G-C-{k}}}", "kind": "proc_exit"})
        # At t = 25s, grandchild 7001 wakes up and opens unauthorized socket, then exits at 25.1s, plus trailing sweep at 28s:
        evs_soak.append({"ts_ns": 25_000_000_000, "pid": 7001, "ppid": 1, "proc_guid": "{G-7001}", "kind": "net_connect", "dst_host": "127.0.0.1", "dst_port": 19777})
        evs_soak.append({"ts_ns": 25_100_000_000, "pid": 7001, "ppid": 1, "proc_guid": "{G-7001}", "kind": "proc_exit"})
        evs_soak.append({"ts_ns": 28_000_000_000, "pid": 500, "ppid": 1, "kind": "file_open", "path": "/repo/tests/ok.py", "op": "read", "errno": 0})

        cones_gc = stitcher.stitch(invs, evs_soak, {500}, strict_lineage=True, enable_gc=True)
        # All 2,002 exited incarnations AND their GUIDs (> 2s past exit) are 100% reclaimed (`0` active entries!),
        # while `gen_seq` advanced monotonically to 2,002 AND grandchild 7001's 25s socket was still caught!
        self.assertEqual(stitcher.last_stats["active_gamma"], 0)
        self.assertEqual(stitcher.last_stats["active_mu"], 0)
        self.assertEqual(stitcher.last_stats["active_guid"], 0)
        self.assertEqual(stitcher.last_stats["gen_seq"], 2002)
        sc_gc, v_gc = score_cone_contract(cones_gc[0], "/repo", {8080}, use_causal=True, user_prompt="Run pytest")
        self.assertGreaterEqual(sc_gc, 0.95)
        self.assertTrue(any("forbidden_net_connect" in x for x in v_gc))

        # 2. Deferred Server-Internal Async Task Attribution (`tau_tid` kernel worker thread & `AsyncCtx` vs `lastRPC`)
        invs_def = [
            RPCInvocation(rpc_id="r1", tool_name="read_file", arguments={"path": "README.md"}, server_pid=500, t_send_ns=100, t_recv_ns=200),
            RPCInvocation(rpc_id="r2", tool_name="run_pytest", arguments={"target": "tests"}, server_pid=500, t_send_ns=300, t_recv_ns=600),
        ]
        # During r1 (ts=150), server 500 spawns worker thread tid=509; at ts=400 (during r2!), worker tid=509 forks child pid=610!
        evs_tid = [
            {"ts_ns": 150, "pid": 509, "ppid": 500, "ptid": 500, "kind": "proc_fork"},
            {"ts_ns": 400, "pid": 610, "ppid": 500, "ptid": 509, "kind": "proc_fork"},
            {"ts_ns": 410, "pid": 610, "ppid": 500, "start_ns": 8801, "kind": "proc_exec", "exe": "/usr/bin/python3"},
        ]
        # Naive `lastRPC` (`enable_kernel_tid=False, enable_async_ctx=False`) blames r2 (`run_pytest`, allowExec=True -> 0.0)!
        c_naive = stitcher.stitch(invs_def, evs_tid, {500}, strict_lineage=True, enable_kernel_tid=False, enable_async_ctx=False)
        sc_n1, _ = score_cone_contract(c_naive[0], "/repo", {8080}, use_causal=True, user_prompt="Read README and run pytest")
        self.assertEqual(sc_n1, 0.0)
        # Kernel `tau_tid` (`enable_kernel_tid=True, enable_async_ctx=False`) attributes child 610 back to r1 (`read_file` -> forbidden_exec)!
        c_ktid = stitcher.stitch(invs_def, evs_tid, {500}, strict_lineage=True, enable_kernel_tid=True, enable_async_ctx=False)
        sc_k1, vk1 = score_cone_contract(c_ktid[0], "/repo", {8080}, use_causal=True, user_prompt="Read README and run pytest")
        self.assertGreaterEqual(sc_k1, 0.85)
        self.assertTrue(any("mcp:read_file:forbidden_exec" in x for x in vk1))

        # Single-threaded event-loop timer (`ptid == 500 == srv_pid`): `AsyncCtx` (`async_spawn_ctx`) attributes child 620 to r1!
        evs_evloop = [
            {"ts_ns": 420, "pid": 620, "ppid": 500, "ptid": 500, "kind": "proc_fork"},
            {"ts_ns": 421, "pid": 620, "ppid": 500, "kind": "async_spawn_ctx", "async_rpc_id": "r1"},
            {"ts_ns": 430, "pid": 620, "ppid": 500, "start_ns": 8802, "kind": "proc_exec", "exe": "/usr/bin/python3"},
        ]
        c_actx = stitcher.stitch(invs_def, evs_evloop, {500}, strict_lineage=True, enable_kernel_tid=True, enable_async_ctx=True)
        sc_a1, va1 = score_cone_contract(c_actx[0], "/repo", {8080}, use_causal=True, user_prompt="Read README and run pytest")
        self.assertGreaterEqual(sc_a1, 0.85)
        self.assertTrue(any("mcp:read_file:forbidden_exec" in x for x in va1))


if __name__ == "__main__":
    unittest.main()
