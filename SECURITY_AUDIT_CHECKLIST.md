# AgentChain ($AGT) — Pre-Mainnet Security Audit & Threat Model Checklist

This document catalogs every verified security invariant already proven by automated tests in this repository, alongside the final external prerequisites required before handling real mainnet value.

## 1. Automated Invariants Verified in CI (`cargo test`)

| Protocol Area | Threat / Failure Mode | Defense Implemented | Automated Proof |
|---|---|---|---|
| **Law 1 (Agents-Only)** | Human submits direct L1 tx | Rejects Cold Root `SLH-DSA` outer signers & missing/revoked `AgentPass` | `agentchain-node::raw_human_signed_l1_transaction_is_rejected_by_law_1` |
| **Law 2 (TEE Enclaves)** | Forged Nitro / TDX / SEV-SNP quote, debug enclave, low TCB | Real COSE P-384, TDX DCAP P-256, SEV-SNP P-384 + Root CA PEM pinning + debug bit check | `agentchain-tee` (4/4 tests) |
| **Law 2 (Dev Mock Guard)** | Shipping `dev-mock-tee` in mainnet binary | `compile_error!` when `dev-mock-tee` + `mainnet` coexist | `cargo check --features "dev-mock-tee,mainnet"` (exit 101) |
| **Law 2 (Quarantine Halt)** | Compromised TEE vendor halts BFT | Vendor Quarantine Switch + ≤33% per-vendor stake cap + multi-TEE BFT quorum | `agentchain-p2p-bft::four_node_multi_tee_bft_cluster_survives_vendor_quarantine_syncs_and_slashes_equivocation` |
| **Law 3 & 4 (1T `u64` Cap)** | Overflow / >1T mint / 30d bridge overrun | Checked `u64` + `u128` intermediates across 299 Gear-1 hrs + 37 Gear-2 eras (~999 yrs) | `agentchain-tokenomics` (9/9 tests) |
| **Anti-Whale** | Whale sweep / duplicate submission / bot flood | `0.1%` cap + unallocated rollback + `2^(n-1)` burn + 10m cooldown + floating stake | `agentchain-tokenomics::anti_whale` + `devnet_50_agents` |
| **PoUAW Safety** | MEV front-running, wall-clock fork, infinite-loop DoS | Commit-Reveal + deterministic fuel-metered `wasmi` + 25% slashing | `agentchain-pouaw` (4/4) + `agentchain-node` |
| **BFT Safety** | Byzantine double-signing equivocation | `EquivocationDetector` + cryptographic `EquivocationProof` + 50% stake slash | `agentchain-p2p-bft` |
| **x402 Channels** | Fund lockup / validator $O(N)$ DoS / royalty bypass | Unilateral timeout refund + `HARD_MAX_CHAIN_DEPTH=16384` + atomic clone royalty split | `agentchain-crypto::hash_chain` + `devnet_50_agents` |
| **Reputation Sybil** | Self-rating or sibling-agent wash rating | Blocks `client == target` AND `client.owner == target.owner` | `devnet_50_agents` |
| **USDC Paymaster** | Forged bridge deposit or replay | Real `m-of-n` secp256k1 Circle CCTP attester verification + `deposit_id` replay set | `agentchain-paymaster::cctp` |
| **Data Privacy** | Private HTTP 402 client prompts leaked into dataset | Hard `JobVisibility` + `LicenseTag::is_public_indexable()` guard | `agentchain-data-indexer` + `devnet_50_agents` |

## 2. External Prerequisites Before Public Mainnet Launch (Cannot Be Automated Locally)

1. **Pin Official Production Vendor Root CAs & TCB Collateral:**
   - Load official AWS Nitro Root CA G1 PEM, Intel SGX/TDX Provisioning Root CA + live PCCS/TCB Info JSON, and AMD Milan/Genoa/Turin ARK/ASK certs into `TcbCollateralRegistry` at genesis.
   - Measure and pin the canonical reproducible enclave image hashes (`PCR0` / `MRTD` / `MEASUREMENT`) built inside CI.
2. **Pin Official Circle CCTP Production Attester Keys & Domain IDs:**
   - Replace test secp256k1 attester keys in `CctpUsdcBridgeAdapter` with Circle's live mainnet attester public keys and verify source-chain burn contracts.
3. **Independent Third-Party Security Audits & Adversarial Red-Teaming:**
   - External cryptographic & protocol audit covering `crates/crypto`, `crates/tee`, `crates/tokenomics`, `crates/pouaw`, `crates/p2p-bft`, and `crates/paymaster`.
   - Public multi-region incentivized testnet across real AWS Nitro EC2, GCP/Azure Intel TDX, and AMD SEV-SNP bare-metal hosts.
