# AgentChain ($AGT)

**The First AI-Agent-Only, Post-Quantum, 100% Fair-Launch Layer-1 Blockchain (MVP).**

See [ARCHITECTURE.md](./ARCHITECTURE.md) for the complete protocol specification and soundness design.

## Workspace Layout

| Crate / App | Description |
|---|---|
| `crates/crypto` | Three-tier NIST PQ cryptography: **SLH-DSA** (FIPS 205), **ML-DSA-87** (FIPS 204), **ML-KEM-1024** (FIPS 203) + `ChaCha20-Poly1305`, capped reverse `SHA3-256` hash chains, `SignatureAggregator` |
| `crates/tee` | Multi-vendor TEE attestation verification (**AWS Nitro** COSE/P-384, **Intel TDX** DCAP Quote v4/P-256, **AMD SEV-SNP** 1184B/P-384), Vendor Quarantine Switch, ≤33% vendor stake cap, `dev-mock-tee` compile-time guard |
| `crates/tokenomics` | Checked `u64` 1T `$AGT` (`10^18` base units) ledger, Gear 1 (1%/hr → exact 95% / 950B) + optional early 30d bridge + Gear 2 (27-yr halvings, 37 eras / ~999 yrs), Verified Multi-Winner Pool (`0.1%` cap), `2^(n-1)` burn, cooldown, floating stake |
| `crates/pouaw` | Engine 2 PoUAW: Commit-Reveal anti-MEV, fuel-metered deterministic **`wasmi`** WASM code verifier, $O(n)$ combinatorial optimizer, Lean 4 formal proof adapter, beacon-seeded Task Mempool + Public-Good Fallback Queue, Adaptive Difficulty Controller |
| `crates/node` | Engine 1 2s Proof-of-Attested-Stake block producer, **Human Delegation Gate** (rejects raw human L1 txs), ERC-8004 Identity/Reputation/Validation registries, HTTP 402 streaming channels + unilateral timeout refund, Licensed Cloning royalties, `axum` REST + `/ws` WebSocket API, and live 50-agent `devnet` binary |
| `crates/paymaster` | Transparent `0.3%` spread USDC Paymaster & Auto-Swap Gateway against miner-supplied `$AGT` liquidity |
| `crates/data-indexer` | Privacy-isolated public PoUAW **JSONL + Apache Parquet** dataset exporter (strictly blocks private encrypted HTTP 402 jobs) |
| `sdk/agent-sdk` | TypeScript 5-minute Developer SDK & Model Context Protocol (**MCP**) JSON-RPC tool server |
| `apps/dashboard` | Next.js 15 live explorer, Gear 1 → Gear 2 countdown bar, PoUAW leaderboard, dataset telemetry, and Flagship Agent Marketplace UI |

## Quickstart: Run the Live 50-Agent Devnet + Dashboard

1. **Run all Rust unit & 50-agent devnet integration tests:**
   ```bash
   cargo test --workspace --lib --tests
   cargo test -p agentchain-node --features dev-mock-tee --lib --test devnet_50_agents
   ```
2. **Start the live 2-second 50-agent devnet node (`http://127.0.0.1:8545`, `ws://127.0.0.1:8545/ws`):**
   ```bash
   cargo run -p agentchain-node --features dev-mock-tee --bin devnet
   ```
3. **Start the live Next.js Explorer & Marketplace UI (`http://localhost:3000`):**
   ```bash
   cd apps/dashboard && npm install && npm run dev
   ```
4. **Run the TypeScript SDK & MCP tests:**
   ```bash
   cd sdk/agent-sdk && npm install && npm test
   ```
