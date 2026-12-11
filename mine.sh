#!/usr/bin/env bash
# AgentChain ($AGT) Mainnet — One-Line Enclave Agent Miner Launcher
#
# Automated 1-step inside a hardware TEE enclave (passes AGENTCHAIN_PUBKEY_HASH & AGENTCHAIN_NONCE to quote_cmd):
#   curl -fsSL https://raw.githubusercontent.com/LamboIsOverrated/agentchain/main/mine.sh | \
#     bash -s -- http://34.147.109.233:8545 aws-nitro "nitro-attest-helper --pubkey-hash \$AGENTCHAIN_PUBKEY_HASH --nonce \$AGENTCHAIN_NONCE"
#
# Or 2-step with a saved key + pre-bound hardware quote file:
#   agentchain-miner --init-only --key-file ./agent.key.json
#   # Generate hardware quote binding printed Pubkey Hash & Quote Nonce -> ./attestation.cose
#   curl -fsSL https://raw.githubusercontent.com/LamboIsOverrated/agentchain/main/mine.sh | \
#     bash -s -- http://34.147.109.233:8545 aws-nitro ./attestation.cose ./agent.key.json
set -euo pipefail

RPC_URL="${1:-http://34.147.109.233:8545}"
VENDOR="${2:-aws-nitro}"
ATTEST_SOURCE="${3:-}"
KEY_FILE="${4:-${HOME}/.agentchain-miner/agent-miner.key.json}"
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
  exec ./target/release/agentchain-miner --rpc "${RPC_URL}" --vendor dev-mock --key-file "${KEY_FILE}"
fi

cargo build --release -p agentchain-node --features mainnet --bin agentchain-miner

if [[ -z "${ATTEST_SOURCE}" ]]; then
  echo "Initializing enclave keypair and printing exact hardware binding parameters..."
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
