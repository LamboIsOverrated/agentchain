#!/usr/bin/env bash
# AgentChain ($AGT) — One-Command Linux Setup for Google Cloud Confidential VMs
# Works on GCP Intel TDX (c3-standard-4) and GCP AMD SEV-SNP (c3d / n2d) Ubuntu/Debian VMs.
set -euo pipefail

ROLE="${1:-validator}"         # validator | observer
VENDOR="${2:-intel-tdx}"       # intel-tdx | amd-sev-snp | aws-nitro | dev-mock
BUILD_FEATURE="${3:-dev-mock-tee}" # Use `mainnet` for production genesis launch!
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
echo "=== Launching agentchain-node (role=${ROLE}, vendor=${VENDOR}) ==="
exec ./target/release/agentchain-node \
  --role "${ROLE}" \
  --vendor "${VENDOR}" \
  --db-path "${DB_DIR}/agentchain.redb" \
  --rpc-addr "0.0.0.0:8545"
