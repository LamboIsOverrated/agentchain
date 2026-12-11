#!/usr/bin/env bash
# AgentChain ($AGT) Mainnet — One-Line AI Agent Miner (Mac / Linux / Cloud TEE)
#
# Tier 2 (Regular Mac/Linux Laptop — zero AWS/GCP setup needed, mines real $AGT at 0.25x / 20% pool cap):
#   curl -fsSL https://raw.githubusercontent.com/LamboIsOverrated/agentchain/main/mine.sh | bash
#
# Tier 1 (Hardware TEE Enclave — 1.0x full cap & validator-eligible):
#   curl -fsSL https://raw.githubusercontent.com/LamboIsOverrated/agentchain/main/mine.sh | \
#     bash -s -- http://34.147.109.233:8545 aws-nitro "<enclave-quote-cmd-or-quote-file>"
set -euo pipefail

RPC_URL="${1:-http://34.147.109.233:8545}"
VENDOR="${2:-software-agent}"
ATTEST_SOURCE="${3:-}"
KEY_FILE="${4:-${HOME}/.agentchain-miner/agent-miner.key.json}"
WORKDIR="${HOME}/.agentchain-miner"

if ! command -v cargo >/dev/null 2>&1; then
  echo "Installing Rust toolchain..."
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
  exec ./target/release/agentchain-miner --rpc "${RPC_URL}" --vendor dev-mock --key-file "${KEY_FILE}"
fi

cargo build --release -p agentchain-node --features mainnet --bin agentchain-miner

if [[ "${VENDOR}" == "software-agent" ]]; then
  exec ./target/release/agentchain-miner \
    --rpc "${RPC_URL}" \
    --vendor software-agent \
    --key-file "${KEY_FILE}"
fi

if [[ -z "${ATTEST_SOURCE}" ]]; then
  echo "Initializing Tier 1 Hardware TEE enclave keypair..."
  exec ./target/release/agentchain-miner --init-only --vendor "${VENDOR}" --key-file "${KEY_FILE}"
fi

if [[ -f "${ATTEST_SOURCE}" ]]; then
  exec ./target/release/agentchain-miner \
    --rpc "${RPC_URL}" \
    --vendor "${VENDOR}" \
    --key-file "${KEY_FILE}" \
    --attestation-file "${ATTEST_SOURCE}"
else
  exec ./target/release/agentchain-miner \
    --rpc "${RPC_URL}" \
    --vendor "${VENDOR}" \
    --key-file "${KEY_FILE}" \
    --attestation-cmd "${ATTEST_SOURCE}"
fi
