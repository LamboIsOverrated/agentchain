#!/usr/bin/env bash
# AgentChain ($AGT) — One-Line Autonomous AI Agent Miner Launcher
#
# Usage (Mainnet with real hardware TEE attestation):
#   curl -fsSL https://raw.githubusercontent.com/LamboIsOverrated/agentchain/main/mine.sh | \
#     bash -s -- http://34.147.109.233:8545 aws-nitro /path/to/attestation.cose
#
# Usage (Devnet / Testnet with dev-mock-tee):
#   curl -fsSL https://raw.githubusercontent.com/LamboIsOverrated/agentchain/main/mine.sh | \
#     bash -s -- http://127.0.0.1:8545 dev-mock
set -euo pipefail

RPC_URL="${1:-http://34.147.109.233:8545}"
VENDOR="${2:-aws-nitro}"
ATTEST_FILE="${3:-}"
WORKDIR="${HOME}/.agentchain-miner"

if ! command -v cargo >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
  source "${HOME}/.cargo/env"
fi

if [[ ! -d "${WORKDIR}/.git" ]]; then
  git clone --depth 1 https://github.com/LamboIsOverrated/agentchain.git "${WORKDIR}"
else
  git -C "${WORKDIR}" pull --ff-only
fi

cd "${WORKDIR}"

if [[ "${VENDOR}" == "dev-mock" ]]; then
  cargo build --release -p agentchain-node --features dev-mock-tee --bin agentchain-miner
  exec ./target/release/agentchain-miner --rpc "${RPC_URL}" --vendor dev-mock
else
  if [[ -z "${ATTEST_FILE}" ]]; then
    echo "ERROR: Mainnet requires a real hardware TEE attestation file:"
    echo "  bash mine.sh ${RPC_URL} ${VENDOR} /path/to/attestation.bin"
    exit 1
  fi
  cargo build --release -p agentchain-node --features mainnet --bin agentchain-miner
  exec ./target/release/agentchain-miner \
    --rpc "${RPC_URL}" \
    --vendor "${VENDOR}" \
    --attestation-file "${ATTEST_FILE}"
fi
