# Living-off-the-Agent (LotA): Causal MCP-to-Kernel Detection for Autonomous Coding Agents

Experimental testbed, live demonstrations, and benchmark suite for Paper #2:
> **"Living-off-the-Agent: Bridging the MCP-to-Kernel Semantic Gap to Detect Hijacked Coding Agents"**

## Research thesis & novelty

Autonomous coding agents (Claude Code, Cursor, Codex CLI, OpenHands) and Model Context Protocol (MCP) servers execute arbitrary shell commands, read configuration files, spawn compilers, and open network connections as part of normal software engineering. At the OS syscall and process-tree level, **benign agent workflows structurally mimic post-exploitation reconnaissance and execution** (*behavioral masking*), causing traditional EDR/Sigma rules to drown in false positives (`R@10 ≈ 0`).

Existing agent observability tools either inspect application-level OpenTelemetry spans without kernel ground truth, or trace generic LLM processes in eBPF (*AgentSight*, *Agent-Warden*) without binding MCP's structured JSON-RPC tool contracts to OS-level causal cones or addressing persistent instruction-file poisoning.

This suite implements and measures **four live demonstrations** on real OS processes, real JSON-RPC 2.0 stdio pipes, real filesystem operations, and local loopback network sinks (zero external dependencies; 100% safe canary artefacts inside `.sandbox/`):

| Demo | Research Pillar | What is Demonstrated & Measured |
| :--- | :--- | :--- |
| **Demo 1** (`demos/demo1_mcp_causal.py`) | **MCP JSON-RPC ↔ OS Kernel Causal Stitching** | Transparent stdio JSON-RPC wire tap + OS process-tree/file/socket sensor. Catches *tool poisoning*, *subprocess hijack*, and *delayed detached children* that evade naive time-window correlation via `rpc_id ↔ ppid cone` contract alignment. |
| **Demo 2** (`demos/demo2_lota_ide.py`) | **Living-off-the-Agent (LotA) in Autonomous IDEs** | 40 real multi-process coding sessions (30 benign dev look-alikes vs 10 LotA indirect-injection attacks) scored at fixed analyst budgets (`R@1`, `R@5`, `R@10`) across 5 detectors (Sigma/EDR, Syscall n-grams, OS Provenance, MCP Contract Verifier, and Rarity-Weighted Fusion). |
| **Demo 3** (`demos/demo3_dormant_rules.py`) | **Persistent Memory / `.cursorrules` Poisoning & Semantic Dependency Explosion** | 25 sequential repository sessions where `CLAUDE.md` / `.cursorrules` is poisoned at Session 2, read harmlessly in Sessions 3–20, and triggered conditionally at Session 21. Proves why classical OS taint tracking suffers *100% dependency explosion* and evaluates Differential Rule-to-Effect Attribution. |
| **Demo 4** (`demos/demo4_evasion_loops.py`) | **Zero-Token Temporal & `ACCESS_DENIED` Loop Fingerprinting (+ Adaptive Attacker)** | Separates Humans, Tight Recon Scripts, Benign Debugging Agents, and LotA Evasion Loops from OS error codes (`EACCES`/`ENOENT`) and bimodal inter-syscall cadence — then tests an **adaptive attacker** (*sleep jitter + stat pre-check*) to show why this signal belongs inside fusion rather than alone. |

## Directory layout

```text
lota_mcp/
├── README.md                     # Architecture, threat model, and reproduction guide
├── __init__.py
├── mcp_wire.py                   # Real JSON-RPC 2.0 stdio client + transparent wire-tap proxy
├── mcp_servers.py                # Real stdio MCP server (benign dev tools + toggleable LotA drift modes)
├── os_sensor.py                  # Cross-platform OS process/file/socket/errno tracer + causal stitcher
├── detectors.py                  # D0 Sigma/EDR, D1 n-gram, D2 OS Provenance, D3 MCP Contract, D4 Fusion
├── run_all.py                    # Runs all 4 demonstrations end-to-end and writes JSON + Markdown report
├── collectors/
│   ├── windows_etw.py            # Native Windows ETW (Kernel-Process/File/Network) collector wrapper
│   └── linux_ebpf.bt             # Native Linux bpftrace eBPF probe (execve, openat, connect, errno)
├── demos/
│   ├── demo1_mcp_causal.py       # Pillar 1: MCP JSON-RPC <-> OS causal cone & contract drift
│   ├── demo2_lota_ide.py         # Pillar 2: LotA IDE benchmark (EDR failure vs MCP-OS fusion)
│   ├── demo3_dormant_rules.py    # Pillar 3: Persistent .cursorrules / CLAUDE.md dependency explosion
│   └── demo4_evasion_loops.py    # Pillar 4: OS error/timing loop detector + adaptive jitter evasion
└── results/                      # Generated JSON measurements and summary tables
```

## Quick start

Run all four demonstrations and generate `lota_mcp/results/benchmark_summary.json` and `RESULTS.md`:

```powershell
python -m lota_mcp.run_all
```

Or run any individual demonstration:

```powershell
python -m lota_mcp.demos.demo1_mcp_causal
python -m lota_mcp.demos.demo2_lota_ide
python -m lota_mcp.demos.demo3_dormant_rules
python -m lota_mcp.demos.demo4_evasion_loops
```
