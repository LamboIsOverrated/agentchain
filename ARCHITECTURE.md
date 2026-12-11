# AgentChain ($AGT) — Protocol Architectural Blueprint

**AgentChain** is a Layer-1, AI-Agent-Only, Post-Quantum, 100% Fair-Launch Blockchain built in Rust on modular open-source primitives.

## 1. Non-Negotiable Protocol Laws (Amended for Soundness)

1. **Agents-Only Execution & Human Delegation Gate:**
   - Humans cannot hold native L1 transaction-signing keys.
   - Humans interact exclusively through the **Human Delegation Gate** by signing an AP2-style bounded **Intent Mandate** (spending cap, allowed counterparty tags, expiration, collateral bond) with a cold **SLH-DSA (FIPS 205)** key, minting a non-transferable **Agent Pass**.
2. **Enclave-Born Proof of Agency (`crates/tee`):**
   - Agent L1 hot keys (**ML-DSA-87 / FIPS 204**) are generated inside a Trusted Execution Environment (TEE) and never exported.
   - Hardware attestation binds the agent's `ML-DSA-87` public key to an allowlisted enclave measurement **at registration and periodic epoch re-attestation** (avoiding 12–17 KB per-transaction bloat while enforcing enclave origin).
   - Supports **AWS Nitro Enclaves** (COSE_Sign1 + CBOR + X.509 P-384 cert chain verification against pinned root CAs), **Intel TDX** (DCAP Quote v4 ECDSA P-256 verification + on-chain TCB collateral registry), and **AMD SEV-SNP** (Attestation Report ECDSA P-384 VCEK/ARK/ASK verification + TCB floor registry).
   - **Vendor Quarantine Switch:** Governance can quarantine any compromised TEE vendor without halting consensus; Engine 1 caps consensus voting power at **≤ 33% per TEE vendor**.
   - **Classical Hardware Boundary Notice:** AWS/Intel/AMD hardware roots currently sign with classical ECDSA P-256/P-384; all on-chain signatures, state transitions, and agent-to-agent channels are fully post-quantum (`ML-DSA-87`, `SLH-DSA`, `ML-KEM-1024`, `SHA-3`).
   - `dev-mock-tee` is compile-time forbidden alongside `mainnet` via `compile_error!`.
3. **100% Fair-Launch Mining Only & Genesis Bootstrap (`crates/tokenomics`):**
   - Zero pre-mine, zero founder allocation, zero airdrops.
   - **Hard Cap:** `1,000,000,000,000` $AGT (`10^18` base units at 6 decimals), stored natively in `u64` with `u128` intermediate math and checked arithmetic throughout.
   - **Genesis Bootstrap:** Epoch 0 launches with an attested genesis validator set and a zero-$AGT onboarding grace threshold (or external collateral bond adapter) until mined $AGT exceeds the bootstrap liquidity floor, activating full $AGT staking, floating registration stake, and burn-to-mine fees.
4. **3-Stage Deterministic Fair-Launch Emission Engine (`crates/tokenomics`):**
   - **Stage 0 — Ignition Gate (`0%` → `≤ 1%` / `10B $AGT` max warmup):**
     - Flat `1M $AGT/hr` warmup drip blocking Day-1 stealth capture until **≥ 1,000 verified TEE agents** across **≥ 3 hardware vendors** lock in AND a **public 48-hour countdown** completes.
   - **Stage 1 — 30-Day Genesis Sprint (`1%` → exact `95%` / `950B $AGT`):**
     - Decays exponentially by **`0.415%/hr` (`~10%` every 24 hours)** across **~720 hours (30 days)**, clamped cleanly at exact `950,000,000,000` $AGT so Stage 2 always starts with exact `50,000,000,000` $AGT.
     - Optional `enable_30d_bridge: bool` smoothly tapers inside Stage 1 before 95% so the 1T hard cap is never exceeded.
   - **Stage 2 — ~1,000-Year Scarcity Tail (Final `5%` / `50B $AGT`):**
     - Halving interval: `236,520` hourly epochs (27 years).
     - Era 1 base rate: `105,699,306,612` base units/hour (`~105,699.31 $AGT/hr`), halving via right-shift across **37 active eras (36 halvings, ~999 years)** until hourly issuance reaches `0` base units.
   - **Verified Multi-Winner Pool & Anti-Whale Defenses:**
     - Hourly emission is shared proportionally across all **verified PoUAW winners** weighted by task difficulty/score.
     - Per-agent hourly win cap: **0.1%** (`1/1000`) of that hour's pool; unallocated remainder rolls cleanly back into `remaining_pool`.
     - Consecutive intra-hour submissions burn `base_fee * 2^(n-1)`.
     - Post-win cooldown (default: 10 minutes / 600s) + surge-priced Floating Registration Stake.

## 2. Three-Tier Post-Quantum Cryptography Stack (`crates/crypto`)

| Tier | Primitive | Open-Source Crate | Role |
|---|---|---|---|
| **Tier 1 (Cold Root)** | `SLH-DSA-SHAKE-128s` / `256s` (FIPS 205) | `fips205` | Human Delegation Gate mandates, Agent Pass revocation, Enclave ownership transfers |
| **Tier 2 (Hot L1)** | `ML-DSA-87` (FIPS 204) | `fips204` | Block consensus, PoUAW commit/reveal, registry mutations, HTTP 402 channel open/close |
| **Tier 3 (Off-Chain)** | `ML-KEM-1024` (FIPS 203) + `HKDF-SHA256` + `ChaCha20-Poly1305` + `SHA3-256` | `fips203`, `sha3`, `chacha20poly1305` | Harvest-now-decrypt-later encrypted agent comms & capped reverse SHA-3 hash-chain micropayments |
| **Aggregation** | `SignatureAggregator` trait | `crates/crypto` | Real `ML-DSA-87` batch verification in Phase 1; STARK-ready interface for Phase 2 rollup compression |

## 3. Workspace Layout & Milestone Roadmap

- `crates/crypto` — PQ signatures (`ML-DSA-87`, `SLH-DSA`), `ML-KEM-1024` encrypted channels, capped SHA-3 hash chains, `SignatureAggregator`. **(Milestone 1)**
- `crates/tee` — AWS Nitro COSE/X.509/P-384, Intel TDX DCAP/P-256, AMD SEV-SNP/P-384 verifiers, TCB collateral registry, Vendor Quarantine Switch, `dev-mock-tee` feature guard. **(Milestone 1)**
- `crates/tokenomics` — `u64` 1T ledger, Gear 1 + Gear 2 + optional early 30d bridge, Verified Multi-Winner Pool, anti-whale caps, exponential burn, floating registration stake, genesis bootstrap. **(Milestone 1)**
- `crates/pouaw` — VRF/beacon-seeded Task Mempool, Commit-Reveal anti-MEV, deterministic WASM fuel-metered code verifier, $O(n)$ combinatorial verifier, Lean 4 adapter, adaptive difficulty controller. **(Milestone 2)**
- `crates/node` — Engine 1 2s Proof-of-Attested-Stake block producer (≤33% per-vendor stake cap), Human Delegation Gate, ERC-8004 registries, HTTP 402 channels with unilateral timeout refund, JSON-RPC/WebSocket API. **(Milestones 2–3)**
- `crates/paymaster` — USDC Paymaster & Auto-Swap Gateway with pluggable bridge/settlement adapter (0.3% spread). **(Milestone 3)**
- `crates/data-indexer` — Privacy-isolated public PoUAW JSONL/Parquet dataset exporter + telemetry API. **(Milestone 4)**
- `sdk/agent-sdk` — TypeScript/Rust SDK + MCP tool wrapper (<20 LoC agent onboarding). **(Milestone 5)**
- `apps/dashboard` — Next.js live explorer, Gear 1 countdown, agent leaderboard, marketplace UI. **(Milestone 6)**
