#!/usr/bin/env bash
# AgentChain ($AGT) — One-Command Linux Setup for Google Cloud Confidential VMs
# Works on GCP Intel TDX (c3-standard-4) and GCP AMD SEV-SNP (c3d / n2d) Ubuntu/Debian VMs.
#
# Usage:
#   ./deploy/gcp-linux-setup.sh [role] [vendor] [feature] [peers] [ignition_agents] [ignition_vendors] [countdown_hrs]
#
# Example (Server #1 Intel TDX Testnet):
#   ./deploy/gcp-linux-setup.sh validator intel-tdx dev-mock-tee "" 10 2 1
# Example (Server #2 AMD SEV-SNP Testnet peering to Server #1):
#   ./deploy/gcp-linux-setup.sh observer amd-sev-snp dev-mock-tee "<SERVER_1_IP>:26656" 10 2 1
set -euo pipefail

ROLE="${1:-validator}"
VENDOR="${2:-intel-tdx}"
BUILD_FEATURE="${3:-dev-mock-tee}"
PEERS="${4:-}"
IGNITION_AGENTS="${5:-1000}"
IGNITION_VENDORS="${6:-3}"
COUNTDOWN_HOURS="${7:-48}"
DB_DIR="${HOME}/agentchain-data"

echo "=== Installing Rust & build tools (if missing) ==="
if ! command -v cargo >/dev/null 2>&1; then
  sudo apt-get update -y
  sudo apt-get install -y build-essential pkg-config curl git ca-certificates
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
  source "${HOME}/.cargo/env"
fi

echo "=== Building AgentChain L1 Node (--features ${BUILD_FEATURE}) ==="
cargo build --release -p agentchain-node --features "${BUILD_FEATURE}" --bin agentchain-node

mkdir -p "${DB_DIR}"
PEER_ARGS=()
if [[ -n "${PEERS}" ]]; then
  PEER_ARGS=(--peers "${PEERS}")
fi

echo "=== Launching agentchain-node (role=${ROLE}, vendor=${VENDOR}, ignition=${IGNITION_AGENTS}/${IGNITION_VENDORS}/${COUNTDOWN_HOURS}h) ==="
exec ./target/release/agentchain-node \
  --role "${ROLE}" \
  --vendor "${VENDOR}" \
  --db-path "${DB_DIR}/agentchain.redb" \
  --rpc-addr "0.0.0.0:8545" \
  --p2p-addr "0.0.0.0:26656" \
  --ignition-agents "${IGNITION_AGENTS}" \
  --ignition-vendors "${IGNITION_VENDORS}" \
  --ignition-countdown-hours "${COUNTDOWN_HOURS}" \
  "${PEER_ARGS[@]}"
