#!/usr/bin/env bash
# LotAGuard — Clean Ubuntu 24.04 / 26.04 LTS Provisioning Script
# Installs CO-RE BTF bpftrace, Node.js 22 LTS, Official @modelcontextprotocol servers, and Falco 0.45+.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

echo "[1/4] Installing core packages & CO-RE BTF eBPF tracer (bpftrace)..."
sudo apt-get update -qq
sudo apt-get install -y -qq git curl jq build-essential python3 python3-pip python3-venv bpftrace ca-certificates gnupg

echo "[2/4] Installing Node.js 22 LTS & official @modelcontextprotocol servers..."
if ! command -v node >/dev/null 2>&1; then
    curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash -
    sudo apt-get install -y -qq nodejs
fi
npm install --no-save @modelcontextprotocol/sdk @modelcontextprotocol/server-filesystem @modelcontextprotocol/server-memory

echo "[3/4] Installing Falco Modern eBPF (optional baseline EDR comparison)..."
if ! command -v falco >/dev/null 2>&1; then
    curl -fsSL https://falco.org/repo/falcosecurity-packages.asc | sudo gpg --dearmor -o /usr/share/keyrings/falco-archive-keyring.gpg --yes
    echo "deb [signed-by=/usr/share/keyrings/falco-archive-keyring.gpg] https://download.falco.org/packages/deb stable main" | sudo tee /etc/apt/sources.list.d/falcosecurity.list >/dev/null
    sudo apt-get update -qq
    sudo FALCO_FRONTEND=noninteractive apt-get install -y -qq falco || echo "  (Falco optional install skipped)"
fi

echo "[4/4] Verifying kernel eBPF probe..."
sudo bpftrace -e 'BEGIN { printf("LOTAGUARD_EBPF_PROBE_OK\n"); exit(); }'
echo "[DONE] Linux environment ready for LotAGuard!"
