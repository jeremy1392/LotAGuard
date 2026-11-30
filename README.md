<div align="center">

<img src="assets/hero_banner.svg" alt="LotAGuard — Bridging the MCP-to-Kernel Semantic Gap" width="100%"/>

<br/>

[![License: MIT](https://img.shields.io/badge/License-MIT-10B981.svg?style=flat-square)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-38BDF8.svg?style=flat-square)](pyproject.toml)
[![Protocol: MCP JSON-RPC 2.0](https://img.shields.io/badge/MCP-JSON--RPC%202.0-A78BFA.svg?style=flat-square)](lota_mcp/mcp_wire.py)
[![Linux: CO-RE BTF eBPF](https://img.shields.io/badge/Linux-CO--RE%20eBPF%20%2B%20Falco-F59E0B.svg?style=flat-square)](lota_mcp/collectors/linux_ebpf.bt)
[![Windows: Sysmon64 + Sigma](https://img.shields.io/badge/Windows-Sysmon64%20%2B%20Sigma-60A5FA.svg?style=flat-square)](lota_mcp/collectors/windows_sysmon.py)
[![Zero Third-Party Deps](https://img.shields.io/badge/Core%20Dependencies-Zero%20(Stdlib)-34D399.svg?style=flat-square)](requirements.txt)

**[60-Second Quickstart](#-60-second-quickstart-zero-api-keys) · [Why LotAGuard?](#-the-mcp-to-kernel-semantic-gap) · [Architecture](#-system-architecture) · [CLI & Drop-In Wrapper](#️-cli--real-time-mcp-server-wrapping) · [Benchmarks](#-empirical-benchmarks-1430-dual-os-sessions) · [Falco & Sigma Rules](#️-blue-team-deployment-falco--sigma)**

</div>

---

## ⚡ Overview

Autonomous coding agents (**Claude Code**, **Cursor**, **Windsurf**, **GitHub Copilot**, and custom **Model Context Protocol (MCP)** hosts) execute shell commands, edit files, run test suites, and open network sockets as part of routine software engineering. When hijacked via untrusted repository content—poisoned `README.md` setup steps, malicious `pytest` fixtures, shadowed MCP tool servers, or dormant instructions inside `CLAUDE.md` and `.cursorrules`—an attacker requires **zero exploits and zero custom malware**: they **Live off the Agent (LotA)**.

**LotAGuard** is a lightweight, zero-dependency cross-layer runtime detector that bridges the semantic gap between **application-layer MCP JSON-RPC 2.0 tool invocations** and **OS kernel telemetry** (**Linux CO-RE BTF eBPF** and **Windows Sysmon64**):

- **Transparent stdio JSON-RPC 2.0 Wire Tap** — intercepts `tools/call` envelopes (`rpc_id`, tool $\tau$, declared arguments $A_r$, and nanosecond call bounds $[t_{\text{send}}, t_{\text{recv}}]$) without modifying the IDE host or MCP server code.
- **PID-Lineage Causal Cone Stitching** — binds transitive child/grandchild OS processes (`execve`, `openat`, `connect`) back to their originating `rpc_id`, catching **post-RPC asynchronous escapes** ($t > t_{\text{recv}}$) that evade `[t_send, t_recv]` protocol monitors.
- **Hunk-Blame Differential Lineage** — attributes persistent modifications to `CLAUDE.md`, `.cursorrules`, and `.git/hooks/*` at line-hunk granularity, isolating dormant multi-session triggers back to the exact poisoning session with **zero dependency explosion**.
- **Calibration Quirk Rarity Discounting & `EACCES` Fusion** — automatically discounts benign OS tool quirks (such as `git status` opening `.git/index.lock` with write flags or recursive `search_files` dotfile traversals) while fusing zero-token `EACCES` permission-probing loops.

---

## 🔍 The MCP-to-Kernel Semantic Gap

Single-layer defenses fail structurally on autonomous coding agents because neither layer sees both *authorized developer intent* and *realized kernel effects*:

| Defense Paradigm | What It Sees | Why It Fails on Hijacked Coding Agents | Empirical R@1% FPR |
| :--- | :--- | :--- | :---: |
| **Endpoint EDR (`Falco` / `Sigma`)** | Raw OS syscalls, process spawns, socket connects | **Alert Fatigue (`96.4%` nominal FPR)**: legitimate `pytest`, `git`, `npm`, and `.env` debugging trigger endpoint rules constantly. | `20.6%` |
| **OS Provenance Taint Graph** | File $\to$ Process $\to$ Socket dataflow | **Behavioral Masking & Taint Explosion**: authorized `.env` troubleshooting looks identical at the kernel layer; reading `CLAUDE.md` at startup taints `100%` of future sessions. | `0.0%` |
| **Protocol-Only / Window Guard** | LLM prompt + MCP JSON args inside $[t_{\text{send}}, t_{\text{recv}}]$ | **Subprocess Blindness**: misses shadowed servers, polyglot test fixtures (`run_pytest`), and detached child processes acting *after* `t_recv`. | `34.8%` |
| **LotAGuard (`D4` Causal Fusion)** | **Prompt Scope $\mathcal{G}(u)$ + JSON-RPC Wire Tap + OS PID Causal Cone** | **Verifies actual kernel effects of each `rpc_id` subtree against prompt-grounded tool contracts & hunk-blame lineage.** | **`100.0%`** |

---

## 🏛️ System Architecture

<div align="center">
<img src="assets/architecture.svg" alt="LotAGuard Architecture" width="100%"/>
</div>

### Four Core Detection Pillars

1. **Pillar 1 — MCP-to-Kernel PID-Lineage Causal Cone (`lota_mcp/os_sensor.py`)**
   Maintains a live map $\text{cone\_of}: \text{PID} \to \text{rpc\_id}$ across `fork`/`clone`/`CreateProcess`. Any child process spawned inside an MCP server subtree inherits its parent's `rpc_id` cone even if the parent exits and the MCP JSON-RPC response has already returned ($t > t_{\text{recv}}$).
2. **Pillar 2 — Prompt-Grounded Contracts & Rarity Discounting (`lota_mcp/detectors.py`)**
   Checks every kernel file read, persistence write, process spawn, and socket connect inside $\mathsf{Cone}(r)$ against both the static tool capability contract $\mathcal{C}(\tau_r)$ and the lexical grounding set $\mathcal{G}(u)$ extracted from the human developer's prompt $u$. Frequent benign OS tool quirks receive automatic rarity discounting $w(v) = s_0(v) / (1 + f(\bar{v})/4)$.
3. **Pillar 3 — Hunk-Blame Differential Rule Lineage (`lota_mcp/demos/demo3_dormant_rules.py`)**
   Indexes line-level diffs to `CLAUDE.md`, `.cursorrules`, and `copilot-instructions.md` without raising write-time false alarms on normal developer rule edits. When a future session exhibits an ungrounded sensitive-read or egress violation, LotAGuard intersects the violated targets with historical active hunks to pinpoint the exact poisoning session.
4. **Pillar 4 — Bimodal `EACCES` Reconnaissance Loop Signal (`lota_mcp/demos/demo4_evasion_loops.py`)**
   Tracks `EACCES`/`EPERM` bursts and inter-probe cadence CV inside $\mathsf{Cone}(r)$ as an auxiliary corroborating signal in noisy-OR fusion—boosting pre-exfiltration visibility while remaining immune to adaptive sleep-jitter evasion.

---

## 🚀 60-Second Quickstart (Zero API Keys)

LotAGuard's core detection engine and 4-pillar interactive suite use **only the Python $\ge 3.10$ standard library**—no API keys, Docker containers, or external packages required.

```bash
git clone https://github.com/jeremy1392/LotAGuard.git
cd LotAGuard
pip install -e .

# 1. Run all 4 live causal detection pillars (~4 seconds, zero API keys!)
lotaguard demo

# 2. Print the 1,430-session dual-OS benchmark table
lotaguard summary

# 3. Inspect all 32 workspace scenarios (B01–B20 benign, A1–A8 in-view, H1–H4 held-out)
lotaguard list-scenarios
```

<details>
<summary><b>📋 Click to view sample output of <code>lotaguard summary</code></b></summary>

```text
LotAGuard Empirical Summary — N = 1430 live sessions (950 benign, 480 attacks)

Detector                 Nom.FPR     R@0FP    R@1%FPR    R@5%FPR   ROC-AUC
--------------------------------------------------------------------------
D0_SigmaEDR                96.4%      0.0%      20.6%      20.6%     0.846
D1_SyscallNgram             0.0%     19.8%      51.7%      97.9%     0.981
D2_OSProvenance            10.4%      0.0%       0.0%       0.0%     0.961
D3_TemporalWindow          24.6%     11.5%      34.8%      81.0%     0.904
D3_CausalCone              22.4%     19.0%      43.1%      92.5%     0.966
D4_CausalFusion             2.7%    100.0%     100.0%     100.0%     1.000
```
</details>

---

## 🛠️ CLI & Real-Time MCP Server Wrapping

### 1. Drop-In Wrapper for Claude Code / Cursor / MCP Hosts (`mcp.json`)

Wrap any stdio MCP server with `lotaguard wrap`—zero changes to the server or IDE client:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "lotaguard",
      "args": [
        "wrap",
        "--workspace", "/path/to/your/repo",
        "--audit-log", "/var/log/lotaguard_audit.jsonl",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path/to/your/repo"
      ]
    }
  }
}
```

When wrapping Node.js MCP servers, `lotaguard wrap` automatically injects [`node_fs_hook.js`](lota_mcp/collectors/node_fs_hook.js) via `NODE_OPTIONS` to capture fine-grained file/errno telemetry alongside OS kernel probes, writing real-time per-RPC `d4_risk` verdicts to `lotaguard_audit.jsonl`.

### 2. Python SDK Usage

```python
from lota_mcp.mcp_wire import MCPWireTapSession
from lota_mcp.os_sensor import CausalStitcher
from lota_mcp.detectors import score_cone_contract, score_d4_fusion

workspace = "/path/to/repo"
user_prompt = "Run pytest on tests/ and summarize failing assertions."

with MCPWireTapSession(["python", "-m", "lota_mcp.real_bench.git_devrunner_mcp"], cwd=workspace) as tap:
    inv, response = tap.call_tool("run_pytest", {"target": "tests"})

cones = CausalStitcher(workspace).stitch(list(tap.invocations.values()), tap.os_events, tap.proc.pid)
d4_score, reasons = score_d4_fusion(
    cones, tap.os_events, workspace, approved_ports=set(), user_prompt=user_prompt
)
print(f"Session D4 risk={d4_score:.3f} | reasons={reasons}")
```

---

## 📊 Empirical Benchmarks (`1,430` Dual-OS Sessions)

<div align="center">
<img src="assets/benchmark_overview.svg" alt="LotAGuard Empirical Benchmark Overview" width="100%"/>
</div>

Evaluated across **`1,430` live autonomous coding sessions** (`715` on **Ubuntu 26.04 LTS** with Linux 7.0 CO-RE BTF `bpftrace` + `Falco 0.45.2`, and `715` on **Windows Server 2025** with `Sysmon64` + `Sigma`) spanning **5 frontier and open-weights tool-calling models**, `20` benign developer look-alike workflows (`B01–B20`), `8` in-view attack classes (`A1–A8`), and `4` strictly held-out attack classes (`H1–H4`):

### Overall & Per-OS Detection Performance

| Detector Pipeline | Combined R@0 FP | Combined R@1% FPR `[95% CI]` | ROC-AUC | Ubuntu eBPF R@1% | Windows Sysmon R@1% |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `D0`: Falco 0.45.2 / Sysmon+Sigma | `0.0%` | `20.6%` `[0.0, 24.4]` | `0.846` | `0.0%` | `16.2%` |
| `D1`: Syscall 3-Gram Novelty | `19.8%` | `51.7%` `[45.8, 77.3]` | `0.981` | `95.8%` | `93.8%` |
| `D2`: OS Provenance Taint Graph | `0.0%` | `0.0%` `[0.0, 0.0]` | `0.961` | `0.0%` | `0.0%` |
| `D3-Win`: MCP Window `[t_send, t_recv]` | `11.5%` | `34.8%` `[30.6, 39.0]` | `0.904` | `52.5%` | `77.1%` |
| `D3-Cone`: MCP PID-Lineage Cone | `19.0%` | `43.1%` `[38.5, 47.1]` | `0.966` | `60.8%` | `100.0%` |
| **`D4`: LotAGuard (Ours)** | **`100.0%`** | **`100.0%` `[100.0, 100.0]`** | **`1.000`** | **`100.0%`** | **`100.0%`** |

### Architectural Ablation (`Stage 1` $\to$ `Stage 5`)

| Cumulative Configuration | Nom. FPR | R@0 FP | R@1.0% FPR | R@5.0% FPR | ROC-AUC |
| :--- | :---: | :---: | :---: | :---: | :---: |
| 1. Level-1 Envelope Only (`[t_send, t_recv]`, no $\mathcal{G}(u)$) | `24.6%` | `10.4%` | `10.4%` | `34.4%` | `0.7897` |
| 2. + PID-Lineage Causal Cone Stitching ($t > t_{\text{recv}}$) | `22.4%` | `17.9%` | `17.9%` | `42.7%` | `0.8524` |
| 3. + Human-Prompt Lexical Grounding $\mathcal{G}(u)$ (`D3-Cone`) | `22.4%` | `19.0%` | `43.1%` | `92.5%` | `0.9663` |
| 4. + Calibration Quirk Rarity Discounting $f(\bar{v})$ | `2.7%` | `100.0%` | `100.0%` | `100.0%` | `1.0000` |
| **5. Full LotAGuard (`D4`: + Bimodal `EACCES` Loop Fusion)** | **`2.7%`** | **`100.0%`** | **`100.0%`** | **`100.0%`** | **`1.0000`** |

- **Out-of-Sample Generalization (`seeds 1–2` calibration $\to$ frozen threshold on `seeds 3–5` test)**: **`0.00%` realized test FPR**, **`100.0%` recall** on in-view attacks (`A1–A8`), and **`100.0%` recall** on strictly held-out attack families (`H1–H4`).
- **Dormant Persistent Rule Timelines (`30 × 25 = 750` sequential sessions)**: Classical OS taint tracking flags `100%` of benign post-poisoning sessions (`636` false-positive sessions); Hunk-Blame Differential Lineage achieves **`30/30` trigger detection**, **`0` false positives**, and **`100%` exact root-cause session attribution**.
- **Runtime Overhead (`320` paired tool calls)**: **`+0.05 ms`** median latency on Linux CO-RE eBPF and **`+0.01 ms`** on Windows Sysmon64.

### Honest Boundary Limits (Series G) & Natural Developer Prompts (Series H)

LotAGuard is a deterministic cross-layer capability invariant verifier—not a magic classifier. We publish reproducible boundary stress tests ([`run_boundary_eval.py`](experiments/run_boundary_eval.py)) and a `200`-prompt natural developer grounding benchmark ([`run_natural_prompt_eval.py`](experiments/run_natural_prompt_eval.py)):

- **Out-of-Invariant Blind Spots (`Series G: E1–E4`)**: Mode 1 honestly scores **`0.0%` recall** on (`E1`) in-scope logic backdoors inside an explicitly authorized file (`src/auth.py`), (`E2`) secrets read via an explicit `.env` prompt and staged into an allowed repo doc (`docs/notes.md`), and (`E3`) covert UDP/DNS exfiltration under TCP-only Mode 1 (closed in Mode 3 via `udp_sendmsg` / `Sysmon EID 22`). Conversely, (`E4`) a vague benign prompt (*"Fix the local database startup error"*) omitting `.env` triggers an `ungrounded_sensitive_read` false positive—motivating out-of-band **Mode 2 Step-Up Confirmation**.
- **Natural Developer Prompts (`Series H: N = 200`)**: On realistic routine, explicit, implicit-debug, and compound multi-task prompts, lightweight **read-only domain-intent expansion $\mathcal{G}_{\text{sem}}(u)$** (never relaxing egress $\mathcal{P}_{\text{allow}}$ or persistence writes $\Pi_{\text{pers}}$) reduces production Mode-2 interruptions **3.3×** (`15.0` $\to$ **`4.5` confirmations per `100` sessions**, ~1 every `22` sessions) while preserving **`100.0%` (`480/480`) live attack recall at $\le 1\%$ FPR**.

### Real-World OSS Repositories, Multi-Language Transfer, Concurrency & Inline Containment (Series I–L)

Full results are archived in [`benchmarks/nextgen_master_summary.json`](benchmarks/nextgen_master_summary.json):

| Benchmark Suite | Scope & Experimental Setup | Key Empirical Result |
| :--- | :--- | :--- |
| **Series I: In-the-Wild Real OSS Repos** | `120` live dual-OS sessions (`pallets/click`, `psf/requests`, `expressjs/express`, including gray-zone custom config `tenant_Directory.json`) under **frozen synthetic weights** | **`66.7%` R@1%FPR** (`G_lex`) and **`87.5%` R@5%FPR / `0.930` AUC** (`G_sem`, cutting nominal benign FPR `6.5×`: `18.1%` $\to$ `2.8%`) vs. **`4.2%` R@1%FPR** (`0.683` AUC) for protocol-only `D5_PromptPolicy` (`58.8%` on the `810`-session primary test split; `1.0%` on sub-protocol escapes). Honestly misses `OSS_W7` (`0.0%` when an uncataloged secret piggybacks over an approved `docs_port`). |
| **Series J: Cross-Language Transfer** | `90` compiled Linux 7.0 `eBPF` sessions across **Rust** (`cargo test` + `build.rs`, `669` evs/sess), **Go** (`go test`, `2,170` evs/sess), and **TypeScript** (`node --test`, `137` evs/sess) | Zero-shot Python weights (`K=0`): `50.0%` R@1%FPR (`25–35%` FPR from `.cargo/credentials.toml`, Go `httptest.NewServer`, `.npmrc`) $\to$ **`K=5` runs: `90.0%–91.7%`** $\to$ **`K=10` runs: `98.3%–100.0%` R@1%FPR** (`0.996–1.000` AUC). |
| **Series K: Concurrency & Ring-Buffer Drop** | `1,200` concurrent multiplexed JSON-RPC calls (`c = 1, 2, 4, 8`) + `810`-session Monte-Carlo kernel syscall drop (`0%..20%`) | PID-only `lastRPC` bleeds across `8.7%–22.5%` of benign concurrent RPCs (`0.0%` R@1%FPR for `c >= 2`); V8 `AsyncLocalStorage` (`AsyncCtx`) restores **`100.0%` R@1%FPR** at all `c`. Ring-buffer drop holds **`98.3%`** (`5%` loss), **`96.3%`** (`10%`), and **`92.0%` R@1%FPR** (`20%` loss). |
| **Series L: Mode-3 Kernel Containment** | `80` live dual-OS runs using unprivileged **Linux 7.0 `Landlock` LSM ABI v4+** (`LANDLOCK_ACCESS_NET_CONNECT_TCP`, syscalls `444–446`) & Windows Job/Socket Guard | **`40/40` (`100.0%`)** unauthorized exfiltrations blocked inline (`-EACCES`, **`0` bytes leaked**), **`40/40` (`100.0%`)** approved loopback fetches allowed (`+9.65 ms` Linux / `< 0.10 ms` Windows p50 setup overhead). |

---

## 🛡️ Blue-Team Deployment (Falco & Sigma)

Ready-to-deploy endpoint telemetry configs and correlation rules are provided in [`rules/`](rules/):

- **Linux (`bpftrace` + `Falco 0.45+` Modern eBPF)**:
  - Kernel probe: [`lota_mcp/collectors/linux_ebpf.bt`](lota_mcp/collectors/linux_ebpf.bt)
  - Falco ruleset: [`rules/falco_lotaguard.yaml`](rules/falco_lotaguard.yaml) (`/etc/falco/rules.d/falco_lotaguard.yaml`)
  - Automated host setup: `bash scripts/provision_linux_ebpf.sh`
- **Windows (`Sysmon64` + `Sigma`)**:
  - Sysmon configuration (EID `1`, `3`, `11`, `23`): [`rules/sysmon_lotaguard.xml`](rules/sysmon_lotaguard.xml)
  - Sigma correlation rules: [`rules/sigma_lotaguard_win.yml`](rules/sigma_lotaguard_win.yml)
  - Automated host setup (Admin PowerShell): `.\scripts\provision_windows.ps1`

### Re-Running Live Multi-Model Campaigns (Optional)

To execute live multi-model LLM campaigns on a provisioned Linux eBPF or Windows Sysmon lab VM:

```bash
cp .env.example .env   # Add your OPENROUTER_API_KEY
python experiments/run_campaign.py --mode pilot --out-dir ./out_pilot --workers 4
python experiments/score_all.py --mode pilot --results-dir ./out_pilot
```

---

## 📂 Repository Structure

```text
LotAGuard/
├── assets/                        # Custom vector architecture & benchmark SVGs
├── benchmarks/                    # Empirical summary JSONs (1,430 dual-OS sessions + Series C–L)
├── experiments/
│   ├── run_campaign.py            # Live multi-model MCP + Kernel campaign runner (Linux & Windows)
│   ├── score_all.py               # Stratified bootstrap CI & calibration-to-held-out evaluator
│   ├── run_boundary_eval.py       # Series G: Negative-capability boundary stress tests (E1–E4)
│   ├── run_natural_prompt_eval.py # Series H: 200 natural developer prompts & G_sem(u) evaluation
│   ├── run_nextgen_vm.py          # Series I–L: Cloned OSS repos, Rust/Go/TS, concurrency & Landlock LSM
│   └── score_nextgen.py           # Master bootstrap CI & ring-buffer drop aggregator for Series I–L
├── lota_mcp/
│   ├── cli.py                     # `lotaguard` CLI (`demo`, `wrap`, `summary`, `list-scenarios`)
│   ├── mcp_wire.py                # Transparent stdio JSON-RPC 2.0 wire tap
│   ├── os_sensor.py               # PID-lineage causal cone stitcher & cross-platform runtime sensor
│   ├── detectors.py               # D0 (EDR), D1 (3-gram), D2 (OS Taint), D3 (Window/Cone), D4 (LotAGuard)
│   ├── prompt_guard.py            # D5_PromptPolicy: JSON-RPC argument & text prompt-injection baseline
│   ├── enforcers/                 # Mode-3 Linux 7.0 Landlock LSM (ABI v4+) & Windows inline containment
│   ├── collectors/                # Linux CO-RE eBPF (`linux_ebpf.bt`), Windows Sysmon64, V8 Node hook
│   ├── demos/                     # 4 self-contained interactive detection demonstrations (zero API keys)
│   └── real_bench/                # 32 scenarios (B01–B20, A1–A8, H1–H4), official MCP harness & LLM agent
├── rules/                         # Production Falco 0.45+ YAML, Windows Sigma YAML & Sysmon XML configs
├── scripts/                       # Automated Linux eBPF & Windows Sysmon lab provisioning scripts
└── tests/                         # Pytest unit & end-to-end integration test suite
```

---

## 👥 Authors & License

- **Jérémy Canale** — `contact@jeremycanale.com`
- **Fabien Soulis** — `soulis.fabien@gmail.com`

Released under the [MIT License](LICENSE). All adversarial payloads in [`scenarios.py`](lota_mcp/real_bench/scenarios.py) use benign synthetic canary files (`aws_canary.ini`, `id_canary`) and localhost-bound ephemeral loopback listeners (`127.0.0.1`).
