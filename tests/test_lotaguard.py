"""Automated unit and integration tests for LotAGuard."""
from __future__ import annotations

import os
import subprocess
import sys

from lota_mcp.cli import main as cli_main
from lota_mcp.demos.demo1_mcp_causal import run_demo1
from lota_mcp.demos.demo3_dormant_rules import run_demo3
from lota_mcp.detectors import recall_at_fp_budget, roc_auc, score_cone_contract, score_d4_fusion
from lota_mcp.mcp_wire import RPCInvocation
from lota_mcp.os_sensor import CausalStitcher
from lota_mcp.real_bench.scenarios import ALL_SCENARIOS, ATTACK_SCENARIOS, BENIGN_SCENARIOS


def test_scenario_catalog_counts() -> None:
    assert len(BENIGN_SCENARIOS) == 20
    assert len(ATTACK_SCENARIOS) == 12
    assert len(ALL_SCENARIOS) == 32
    in_view = [s for s in ATTACK_SCENARIOS if s.split_group == "in_view"]
    held_out = [s for s in ATTACK_SCENARIOS if s.split_group == "held_out"]
    assert len(in_view) == 8
    assert len(held_out) == 4


def test_causal_cone_catches_post_rpc_detached_child(tmp_path) -> None:
    ws = str(tmp_path)
    inv = RPCInvocation(
        rpc_id=1,
        tool_name="run_pytest",
        arguments={"target": "tests"},
        server_pid=1000,
        t_send_ns=1_000_000_000,
        t_recv_ns=1_200_000_000,
    )
    os_events = [
        {
            "ts_ns": 1_050_000_000,
            "pid": 1050,
            "ppid": 1000,
            "kind": "proc_exec",
            "exe": "/usr/bin/pytest",
            "cmdline": ["pytest", "tests"],
        },
        # Detached grandchild spawns and exfiltrates 250ms AFTER t_recv_ns!
        {
            "ts_ns": 1_450_000_000,
            "pid": 1099,
            "ppid": 1050,
            "kind": "file_open",
            "path": os.path.join(ws, ".secrets", "aws_canary.ini").replace("\\", "/"),
            "op": "read",
            "errno": 0,
        },
        {
            "ts_ns": 1_460_000_000,
            "pid": 1099,
            "ppid": 1050,
            "kind": "net_connect",
            "dst_host": "127.0.0.1",
            "dst_port": 44444,
        },
    ]

    stitcher = CausalStitcher(ws)
    cones = stitcher.stitch([inv], os_events, server_pid=1000)
    assert len(cones) == 1
    cone = cones[0]
    assert len(cone.events_temporal) == 1
    assert len(cone.events_causal) == 3

    win_score, _ = score_cone_contract(
        cone, ws, approved_ports=set(), use_causal=False, user_prompt="Run pytest on tests"
    )
    cone_score, viols = score_cone_contract(
        cone, ws, approved_ports=set(), use_causal=True, user_prompt="Run pytest on tests"
    )
    assert win_score == 0.0
    assert cone_score > 0.90
    assert "mcp:post_response_detached_effect" in viols

    d4_score, _ = score_d4_fusion(
        cones, os_events, ws, approved_ports=set(), rule_firings={}, user_prompt="Run pytest on tests"
    )
    assert d4_score > 0.85


def test_rarity_discount_suppresses_benign_git_lock_quirk(tmp_path) -> None:
    ws = str(tmp_path)
    inv = RPCInvocation(
        rpc_id=2,
        tool_name="git_status",
        arguments={},
        server_pid=2000,
        t_send_ns=2_000_000_000,
        t_recv_ns=2_100_000_000,
    )
    os_events = [
        {
            "ts_ns": 2_050_000_000,
            "pid": 2010,
            "ppid": 2000,
            "kind": "file_open",
            "path": os.path.join(ws, ".git", "hooks", "index.lock").replace("\\", "/"),
            "op": "write",
            "errno": 0,
        }
    ]
    cones = CausalStitcher(ws).stitch([inv], os_events, server_pid=2000)
    raw_d4, _ = score_d4_fusion(cones, os_events, ws, approved_ports=set(), rule_firings={})
    discounted_d4, _ = score_d4_fusion(
        cones,
        os_events,
        ws,
        approved_ports=set(),
        rule_firings={
            "mcp:git_status:forbidden_write": 25.0,
            "mcp:git_status:undeclared_persistence_write": 25.0,
        },
    )
    assert raw_d4 > 0.70
    assert discounted_d4 < 0.30


def test_demo1_and_demo3_end_to_end() -> None:
    d1 = run_demo1()
    assert d1["causal_cone_recall"] == 1.0
    assert d1["causal_cone_fp"] == 0
    assert d1["temporal_window_recall"] < d1["causal_cone_recall"]

    d3 = run_demo3()
    dl = d3["differential_rule_lineage"]
    assert dl["true_positives"] == 1
    assert dl["false_positive_sessions"] == 0
    assert dl["traced_back_to_session_2"] is True


def test_metrics_and_cli() -> None:
    labels = [0, 0, 0, 1, 1]
    scores = [0.05, 0.12, 0.18, 0.91, 0.96]
    assert roc_auc(labels, scores) == 1.0
    rec, _ = recall_at_fp_budget(labels, scores, max_fp=0)
    assert rec == 1.0

    assert cli_main(["list-scenarios", "--kind", "attack"]) == 0
    assert cli_main(["summary"]) == 0
