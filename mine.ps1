# AgentChain ($AGT) Mainnet — One-Line AI Agent Miner for Windows PowerShell
# Usage:
#   irm https://raw.githubusercontent.com/LamboIsOverrated/agentchain/main/mine.ps1 | iex
param(
    [string]$RpcUrl = "http://34.147.109.233:8545",
    [string]$Vendor = "software-agent"
)

$ErrorActionPreference = "Stop"
$WorkDir = Join-Path $HOME ".agentchain-miner"
$KeyFile = Join-Path $WorkDir "agent-miner.key.json"

if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    Write-Error "Rust/Cargo is required. Install from https://rustup.rs and re-run."
}
if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    Write-Error "Git is required. Install from https://git-scm.com and re-run."
}

if (-not (Test-Path (Join-Path $WorkDir ".git"))) {
    git clone --depth 1 https://github.com/LamboIsOverrated/agentchain.git $WorkDir
} else {
    git -C $WorkDir pull --ff-only
}

Set-Location $WorkDir
cargo build --release -p agentchain-node --features mainnet --bin agentchain-miner
& ".\target\release\agentchain-miner.exe" --rpc $RpcUrl --vendor $Vendor --key-file $KeyFile
