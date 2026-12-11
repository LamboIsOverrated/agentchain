//! Engine 1 — 2-Second Proof-of-Attested-Stake (PoAS) Block Producer & State Machine.
//!
//! - Produces deterministic blocks on a 2-second heartbeat (`BLOCK_TIME_SECS = 2`).
//! - Validators earn **settlement fees + slashing bounties** (zero passive inflation).
//! - Enforces ≤33% per-vendor TEE stake cap so activating the Vendor Quarantine Switch never halts blocks.
//! - Verifies every block's transactions via `Phase1MlDsaAggregator` (real ML-DSA-87 batch verification).
//! - Executes Commit-Reveal PoUAW verification, slashes invalid proofs, and settles hourly emissions
//!   via the Verified Multi-Winner Pool (`0.1%` cap + unallocated rollback).

use crate::delegation::HumanDelegationGate;
use crate::registries::{AgentPricing, AgentRegistries, ValidationRecord};
use crate::tx::{SignedTransaction, TransactionKind};
use crate::x402::{ChannelSettlement, X402ChannelManager};
use crate::{
    NodeError, BLOCKS_PER_HOUR, BLOCK_TIME_SECS, DEFAULT_POUAW_SLASH_BPS, DEFAULT_SLASH_BOUNTY_BPS,
};
use agentchain_crypto::aggregator::{
    AggregatedBatch, BatchItem, Phase1MlDsaAggregator, SignatureAggregator,
};
use agentchain_crypto::signature::{MlDsa87Scheme, PublicKey, SecretKey, Signature, SignatureScheme, DEFAULT_CONTEXT};
use agentchain_crypto::{sha3_256_domain, Address, Hash32};
use agentchain_pouaw::mempool::{
    AdaptiveDifficultyController, EpochVrfBeacon, RandomnessBeacon, TaskMempool,
};
use agentchain_pouaw::{
    compute_solution_commitment, PouawError, SolutionCommitment, TaskId, VerifierRegistry,
};
use agentchain_tee::{TeeAttestationHub, TeeVendor};
use agentchain_tokenomics::anti_whale::{
    distribute_verified_multi_winner_pool, AgentMiningTracker, AntiWhaleConfig, EpochDistribution,
    FloatingRegistrationStake, VerifiedWinner,
};
use agentchain_tokenomics::emission::{EmissionConfig, EmissionEngine, HourlyEmission};
use agentchain_tokenomics::ledger::TokenLedger;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Active Engine 1 validator entry (TEE-attested staked agent).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorInfo {
    pub agent_address: Address,
    pub pubkey: PublicKey,
    pub tee_vendor: TeeVendor,
    pub stake_units: u64,
    pub is_genesis_bootstrap: bool,
}

/// Canonical AgentChain block header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    pub height: u64,
    pub timestamp_secs: u64,
    pub prev_hash: Hash32,
    pub tx_root: Hash32,
    pub beacon_seed: Hash32,
    pub proposer: Address,
    pub total_minted_units: u64,
    pub total_burned_units: u64,
    pub difficulty_level: u32,
}

impl BlockHeader {
    pub fn hash(&self) -> Hash32 {
        let encoded = serde_json::to_vec(self).expect("serialize block header");
        sha3_256_domain(b"AGENTCHAIN_BLOCK_HEADER_V1", &[&encoded])
    }
}

/// Finalized L1 block carrying header, proposer signature, txs, and Phase-1 ML-DSA-87 aggregated batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub proposer_signature: Signature,
    pub transactions: Vec<SignedTransaction>,
    pub signature_batch: AggregatedBatch,
}

/// Summary of an individual PoUAW reveal executed in a block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PouawExecutionRecord {
    pub task_id: TaskId,
    pub agent: Address,
    pub passed: bool,
    pub quality_score: u64,
    pub fuel_consumed: u64,
    pub slashed_units: u64,
    pub summary: String,
}

/// Receipt returned when a block is produced and committed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockReceipt {
    pub height: u64,
    pub block_hash: Hash32,
    pub proposer: Address,
    pub tx_count: usize,
    pub fees_earned_by_proposer: u64,
    pub pouaw_records: Vec<PouawExecutionRecord>,
    pub channel_settlements: Vec<ChannelSettlement>,
    pub epoch_settled: Option<(HourlyEmission, EpochDistribution)>,
}

/// Genesis configuration for an AgentChain node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeConfig {
    pub genesis_timestamp_secs: u64,
    pub emission: EmissionConfig,
    pub anti_whale: AntiWhaleConfig,
    pub min_task_posting_fee_units: u64,
    pub pouaw_slash_bps: u16,
    pub slash_bounty_bps: u16,
    /// Blocks per hourly epoch (defaults to `BLOCKS_PER_HOUR = 1800`; configurable for fast devnet tests).
    pub blocks_per_epoch: u64,
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            genesis_timestamp_secs: 1_750_000_000,
            emission: EmissionConfig::default(),
            anti_whale: AntiWhaleConfig::default(),
            min_task_posting_fee_units: 100,
            pouaw_slash_bps: DEFAULT_POUAW_SLASH_BPS,
            slash_bounty_bps: DEFAULT_SLASH_BOUNTY_BPS,
            blocks_per_epoch: BLOCKS_PER_HOUR,
        }
    }
}

/// Complete serializable snapshot of `ChainNode` persisted atomically to `redb`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainSnapshot {
    pub config: NodeConfig,
    pub ledger: TokenLedger,
    pub emission: EmissionEngine,
    pub mining_tracker: AgentMiningTracker,
    pub registration_stake: FloatingRegistrationStake,
    pub delegation_gate: HumanDelegationGate,
    pub registries: AgentRegistries,
    pub x402: X402ChannelManager,
    pub task_mempool: TaskMempool,
    pub difficulty: AdaptiveDifficultyController,
    pub validators: Vec<ValidatorInfo>,
    pub nonces: HashMap<Address, u64>,
    pub pending_commits: Vec<((Address, TaskId), SolutionCommitment)>,
    pub current_epoch_winners: Vec<VerifiedWinner>,
    pub current_epoch_solve_blocks_sum: u64,
    pub current_epoch_registrations: u32,
    pub current_epoch_start_height: u64,
    pub current_beacon_seed: Hash32,
}

/// Complete AgentChain L1 State Machine & Engine 1 Block Producer.
pub struct ChainNode {
    pub config: NodeConfig,
    pub ledger: TokenLedger,
    pub emission: EmissionEngine,
    pub mining_tracker: AgentMiningTracker,
    pub registration_stake: FloatingRegistrationStake,
    pub delegation_gate: HumanDelegationGate,
    pub registries: AgentRegistries,
    pub x402: X402ChannelManager,
    pub tee_hub: TeeAttestationHub,
    pub pouaw_verifiers: VerifierRegistry,
    pub task_mempool: TaskMempool,
    pub difficulty: AdaptiveDifficultyController,
    pub validators: Vec<ValidatorInfo>,
    pub blocks: Vec<Block>,
    nonces: HashMap<Address, u64>,
    pending_commits: HashMap<(Address, TaskId), SolutionCommitment>,
    current_epoch_winners: Vec<VerifiedWinner>,
    current_epoch_solve_blocks_sum: u64,
    current_epoch_registrations: u32,
    current_epoch_start_height: u64,
    current_beacon_seed: Hash32,
}

impl ChainNode {
    /// Initialize a fresh Genesis node (0 circulating $AGT — 100% fair launch!).
    pub fn new(
        config: NodeConfig,
        tee_hub: TeeAttestationHub,
        genesis_validators: Vec<ValidatorInfo>,
    ) -> Self {
        let emission = EmissionEngine::new(config.emission);
        let mining_tracker = AgentMiningTracker::new(config.anti_whale);
        let mut task_mempool = TaskMempool::new(config.min_task_posting_fee_units);
        let difficulty = AdaptiveDifficultyController::default();

        let genesis_hash = sha3_256_domain(
            b"AGENTCHAIN_GENESIS_V1",
            &[&config.genesis_timestamp_secs.to_be_bytes()],
        );
        let beacon_seed = EpochVrfBeacon.derive_epoch_seed(1, &genesis_hash, &[]);
        task_mempool.rotate_epoch_tasks(&beacon_seed, &difficulty);

        Self {
            config,
            ledger: TokenLedger::new(),
            emission,
            mining_tracker,
            registration_stake: FloatingRegistrationStake::default(),
            delegation_gate: HumanDelegationGate::new(),
            registries: AgentRegistries::new(),
            x402: X402ChannelManager::new(),
            tee_hub,
            pouaw_verifiers: VerifierRegistry::with_builtin_verifiers(),
            task_mempool,
            difficulty,
            validators: genesis_validators,
            blocks: Vec::new(),
            nonces: HashMap::new(),
            pending_commits: HashMap::new(),
            current_epoch_winners: Vec::new(),
            current_epoch_solve_blocks_sum: 0,
            current_epoch_registrations: 0,
            current_epoch_start_height: 0,
            current_beacon_seed: beacon_seed,
        }
    }

    /// Current chain height (`0` before Block 1).
    #[inline]
    pub fn height(&self) -> u64 {
        self.blocks.len() as u64
    }

    /// Export full serializable state for atomic `redb` checkpointing.
    pub fn export_snapshot(&self) -> ChainSnapshot {
        ChainSnapshot {
            config: self.config.clone(),
            ledger: self.ledger.clone(),
            emission: self.emission.clone(),
            mining_tracker: self.mining_tracker.clone(),
            registration_stake: self.registration_stake,
            delegation_gate: self.delegation_gate.clone(),
            registries: self.registries.clone(),
            x402: self.x402.clone(),
            task_mempool: self.task_mempool.clone(),
            difficulty: self.difficulty,
            validators: self.validators.clone(),
            nonces: self.nonces.clone(),
            pending_commits: self
                .pending_commits
                .iter()
                .map(|(&k, v)| (k, *v))
                .collect(),
            current_epoch_winners: self.current_epoch_winners.clone(),
            current_epoch_solve_blocks_sum: self.current_epoch_solve_blocks_sum,
            current_epoch_registrations: self.current_epoch_registrations,
            current_epoch_start_height: self.current_epoch_start_height,
            current_beacon_seed: self.current_beacon_seed,
        }
    }

    /// Rehydrate a live `ChainNode` from a persisted `redb` snapshot and block history.
    pub fn from_snapshot(
        snapshot: ChainSnapshot,
        blocks: Vec<Block>,
        tee_hub: TeeAttestationHub,
    ) -> Self {
        Self {
            config: snapshot.config,
            ledger: snapshot.ledger,
            emission: snapshot.emission,
            mining_tracker: snapshot.mining_tracker,
            registration_stake: snapshot.registration_stake,
            delegation_gate: snapshot.delegation_gate,
            registries: snapshot.registries,
            x402: snapshot.x402,
            tee_hub,
            pouaw_verifiers: VerifierRegistry::with_builtin_verifiers(),
            task_mempool: snapshot.task_mempool,
            difficulty: snapshot.difficulty,
            validators: snapshot.validators,
            blocks,
            nonces: snapshot.nonces,
            pending_commits: snapshot.pending_commits.into_iter().collect(),
            current_epoch_winners: snapshot.current_epoch_winners,
            current_epoch_solve_blocks_sum: snapshot.current_epoch_solve_blocks_sum,
            current_epoch_registrations: snapshot.current_epoch_registrations,
            current_epoch_start_height: snapshot.current_epoch_start_height,
            current_beacon_seed: snapshot.current_beacon_seed,
        }
    }

    /// Latest block hash (or deterministic genesis seed hash at height 0).
    pub fn latest_block_hash(&self) -> Hash32 {
        self.blocks
            .last()
            .map(|b| b.header.hash())
            .unwrap_or_else(|| {
                sha3_256_domain(
                    b"AGENTCHAIN_GENESIS_V1",
                    &[&self.config.genesis_timestamp_secs.to_be_bytes()],
                )
            })
    }

    /// Next expected timestamp for the 2-second heartbeat.
    pub fn next_block_timestamp(&self) -> u64 {
        self.blocks
            .last()
            .map(|b| b.header.timestamp_secs + BLOCK_TIME_SECS)
            .unwrap_or(self.config.genesis_timestamp_secs + BLOCK_TIME_SECS)
    }

    /// Expected next nonce for `address`.
    #[inline]
    pub fn next_nonce(&self, address: &Address) -> u64 {
        self.nonces.get(address).copied().unwrap_or(0)
    }

    /// Select the deterministic Proof-of-Attested-Stake leader for `next_height`,
    /// automatically skipping any validator whose TEE vendor is quarantined!
    pub fn select_proposer(&self, next_height: u64) -> Result<&ValidatorInfo, NodeError> {
        let eligible: Vec<&ValidatorInfo> = self
            .validators
            .iter()
            .filter(|v| !self.tee_hub.policy.is_quarantined(v.tee_vendor))
            .collect();
        if eligible.is_empty() {
            return Err(NodeError::NoEligibleValidators);
        }

        // Stake-weighted deterministic rotation (equal weight = 1 during Epoch-0 zero-stake bootstrap)
        let total_weight: u128 = eligible
            .iter()
            .map(|v| (v.stake_units as u128).max(1))
            .sum();
        let slot_hash = sha3_256_domain(
            b"AGENTCHAIN_POAS_LEADER_V1",
            &[&next_height.to_be_bytes(), &self.current_beacon_seed],
        );
        let target = u128::from_be_bytes(slot_hash[..16].try_into().unwrap()) % total_weight;

        let mut acc: u128 = 0;
        for v in &eligible {
            acc += (v.stake_units as u128).max(1);
            if target < acc {
                return Ok(*v);
            }
        }
        Ok(eligible[0])
    }

    /// Produce, verify, and commit the next 2-second block using `proposer_sk`.
    pub fn produce_block(
        &mut self,
        txs: Vec<SignedTransaction>,
        timestamp_secs: u64,
        proposer_sk: &SecretKey,
    ) -> Result<BlockReceipt, NodeError> {
        let next_height = self.height() + 1;
        let min_ts = self.next_block_timestamp();
        if timestamp_secs < min_ts {
            return Err(NodeError::InvalidBlockTimestamp {
                expected: min_ts,
                actual: timestamp_secs,
            });
        }

        let proposer = self.select_proposer(next_height)?.clone();

        // Phase 1 real ML-DSA-87 batch verification over all transactions in the block
        let mut outer_messages = Vec::with_capacity(txs.len());
        for tx in &txs {
            // Law 1 check: reject human cold-key direct L1 transactions upfront!
            if tx.sender_pubkey.algorithm.is_cold_root_tier() {
                return Err(NodeError::HumanDirectExecutionForbidden);
            }
            outer_messages.push(tx.signing_bytes());
        }
        let batch_items: Vec<BatchItem<'_>> = txs
            .iter()
            .zip(outer_messages.iter())
            .map(|(tx, msg)| BatchItem {
                public_key: &tx.sender_pubkey,
                message: msg.as_slice(),
                signature: &tx.signature,
            })
            .collect();
        let signature_batch = Phase1MlDsaAggregator.aggregate_and_verify(&batch_items)?;

        let mut fees_earned: u64 = 0;
        let mut pouaw_records = Vec::new();
        let mut channel_settlements = Vec::new();

        for tx in &txs {
            let sender = tx.sender_address();
            let expected_nonce = self.next_nonce(&sender);
            if tx.nonce != expected_nonce {
                return Err(NodeError::InvalidNonce {
                    expected: expected_nonce,
                    actual: tx.nonce,
                });
            }

            // Deduct L1 transaction fee (paid to Engine 1 validator — zero passive inflation)
            if tx.fee_units > 0 {
                self.ledger.transfer(&sender, proposer.agent_address, tx.fee_units)?;
                fees_earned = fees_earned.saturating_add(tx.fee_units);
            }

            self.apply_transaction(
                tx,
                next_height,
                timestamp_secs,
                proposer.agent_address,
                &mut pouaw_records,
                &mut channel_settlements,
            )?;
            self.nonces.insert(sender, expected_nonce + 1);
        }

        // Check if an hourly emission epoch boundary was reached
        let epoch_settled = if next_height % self.config.blocks_per_epoch == 0 {
            self.settle_hourly_epoch(next_height)?
        } else {
            None
        };

        let tx_root = compute_tx_root(&txs);
        let header = BlockHeader {
            height: next_height,
            timestamp_secs,
            prev_hash: self.latest_block_hash(),
            tx_root,
            beacon_seed: self.current_beacon_seed,
            proposer: proposer.agent_address,
            total_minted_units: self.ledger.total_minted,
            total_burned_units: self.ledger.total_burned,
            difficulty_level: self.difficulty.difficulty_level,
        };
        let header_hash = header.hash();
        let proposer_signature = MlDsa87Scheme.sign(proposer_sk, &header_hash, DEFAULT_CONTEXT)?;

        // Assert global u64 supply conservation invariant on every single block!
        self.ledger.assert_invariants()?;

        let block = Block {
            header,
            proposer_signature,
            transactions: txs,
            signature_batch,
        };
        let tx_count = block.transactions.len();
        self.blocks.push(block);

        Ok(BlockReceipt {
            height: next_height,
            block_hash: header_hash,
            proposer: proposer.agent_address,
            tx_count,
            fees_earned_by_proposer: fees_earned,
            pouaw_records,
            channel_settlements,
            epoch_settled,
        })
    }

    fn apply_transaction(
        &mut self,
        tx: &SignedTransaction,
        block_height: u64,
        timestamp_secs: u64,
        proposer_address: Address,
        pouaw_records: &mut Vec<PouawExecutionRecord>,
        channel_settlements: &mut Vec<ChannelSettlement>,
    ) -> Result<(), NodeError> {
        let sender = tx.sender_address();

        match &tx.kind {
            TransactionKind::RegisterAgent {
                mandate,
                human_signature,
                tee_evidence,
            } => {
                // Sender of RegisterAgent MUST be the enclave-born agent key declared in the mandate
                if mandate.agent_hot_pubkey != tx.sender_pubkey {
                    return Err(NodeError::Tee(agentchain_tee::TeeError::PubkeyBindingMismatch));
                }
                let required_stake = self.registration_stake.required_stake(
                    self.ledger.total_minted,
                    self.config.anti_whale.genesis_bootstrap_threshold_units,
                );
                if mandate.collateral_bond_units < required_stake {
                    return Err(NodeError::Tokenomics(
                        agentchain_tokenomics::TokenomicsError::InsufficientRegistrationStake {
                            provided: mandate.collateral_bond_units,
                            required: required_stake,
                        },
                    ));
                }
                let (_pass, verified_tee) = self.delegation_gate.mint_agent_pass(
                    mandate,
                    human_signature,
                    tee_evidence,
                    &self.tee_hub,
                    timestamp_secs,
                )?;
                // Mint ERC-8004 Identity NFT owning Token-Bound Wallet (`sender`) + record TEE validation
                let short_id = hex::encode(&sender[..4]);
                self.registries.register_identity(
                    sender,
                    mandate.human_cold_pubkey.clone(),
                    format!("Agent-{short_id}"),
                    format!("mcp://agent-{short_id}.agentchain.local"),
                    format!("https://a2a.agentchain.local/{short_id}"),
                    AgentPricing {
                        price_per_call_units: 1_000_000, // default 1 AGT/call
                        price_per_minute_units: 5_000_000,
                        capability_tags: vec!["pouaw-miner".into(), "x402".into()],
                    },
                    verified_tee.vendor,
                    verified_tee.measurement.clone(),
                    block_height,
                );
                self.registries.record_validation(
                    sender,
                    ValidationRecord::TeeAttestation {
                        vendor: verified_tee.vendor,
                        measurement: verified_tee.measurement,
                        attested_at_secs: verified_tee.attested_at_secs,
                        block_height,
                    },
                );
                if required_stake > 0 {
                    self.ledger.lock_stake(sender, required_stake)?;
                }
                self.current_epoch_registrations += 1;
                // Update Stage 0 Ignition Gate quorum strictly from Tier 1 Hardware TEE agents & vendors
                // (Tier 2 laptop SoftwareAgents cannot game or prematurely arm the Stage 0 Ignition Gate)
                let active_hw_agents = self.delegation_gate.active_hardware_tee_count(timestamp_secs) as u32;
                let distinct_vendors = self.delegation_gate.distinct_active_vendors(timestamp_secs);
                self.emission
                    .update_ignition_quorum(active_hw_agents, distinct_vendors);
                Ok(())
            }
            TransactionKind::RevokeAgent {
                agent_address,
                revocation_nonce,
                human_signature,
            } => {
                self.delegation_gate
                    .revoke_agent_pass(agent_address, *revocation_nonce, human_signature)
            }
            TransactionKind::Transfer {
                to,
                amount_units,
                counterparty_tag,
            } => {
                let pass = self
                    .delegation_gate
                    .get_mut(&sender)
                    .ok_or(NodeError::MissingOrRevokedAgentPass)?;
                pass.check_and_record_spend(*amount_units, counterparty_tag, timestamp_secs)?;
                self.ledger.transfer(&sender, *to, *amount_units)?;
                Ok(())
            }
            TransactionKind::StakeValidator { amount_units } => {
                let pass = self
                    .delegation_gate
                    .get(&sender)
                    .ok_or(NodeError::MissingOrRevokedAgentPass)?;
                if !pass.is_active(timestamp_secs) {
                    return Err(NodeError::MissingOrRevokedAgentPass);
                }
                let vendor = pass.tee_vendor;
                if !vendor.is_hardware_tee() {
                    return Err(NodeError::ValidatorRequiresHardwareTee);
                }
                let pubkey = pass.agent_pubkey.clone();

                // Check ≤33% per-vendor BFT stake cap (only enforced once >= 3 vendors / non-bootstrap stake)
                let current_total_stake: u64 = self.validators.iter().map(|v| v.stake_units).sum();
                let current_vendor_stake: u64 = self
                    .validators
                    .iter()
                    .filter(|v| v.tee_vendor == vendor)
                    .map(|v| v.stake_units)
                    .sum();
                let new_total = current_total_stake.saturating_add(*amount_units);
                let new_vendor = current_vendor_stake.saturating_add(*amount_units);
                if self.validators.iter().map(|v| v.tee_vendor).collect::<std::collections::HashSet<_>>().len() >= 3 {
                    self.tee_hub
                        .policy
                        .check_vendor_stake_cap(vendor, new_vendor, new_total)?;
                }

                self.ledger.lock_stake(sender, *amount_units)?;
                if let Some(existing) = self.validators.iter_mut().find(|v| v.agent_address == sender) {
                    existing.stake_units = existing.stake_units.saturating_add(*amount_units);
                } else {
                    self.validators.push(ValidatorInfo {
                        agent_address: sender,
                        pubkey,
                        tee_vendor: vendor,
                        stake_units: *amount_units,
                        is_genesis_bootstrap: false,
                    });
                }
                Ok(())
            }
            TransactionKind::PostPouawTask { task } => {
                let pass = self
                    .delegation_gate
                    .get(&sender)
                    .ok_or(NodeError::MissingOrRevokedAgentPass)?;
                if !pass.is_active(timestamp_secs) {
                    return Err(NodeError::MissingOrRevokedAgentPass);
                }
                if task.posting_fee_units > 0 {
                    self.ledger.burn(&sender, task.posting_fee_units)?;
                }
                self.task_mempool.submit_external_task(task.clone())?;
                Ok(())
            }
            TransactionKind::CommitPouawSolution {
                task_id,
                commit_hash,
            } => {
                let pass = self
                    .delegation_gate
                    .get(&sender)
                    .ok_or(NodeError::MissingOrRevokedAgentPass)?;
                if !pass.is_active(timestamp_secs) {
                    return Err(NodeError::MissingOrRevokedAgentPass);
                }
                if self.tee_hub.policy.is_quarantined(pass.tee_vendor) {
                    return Err(NodeError::Tee(agentchain_tee::TeeError::VendorQuarantined(
                        pass.tee_vendor,
                    )));
                }
                if self.task_mempool.get_active_task(task_id).is_none() {
                    return Err(NodeError::Pouaw(PouawError::TaskNotFound(hex::encode(task_id))));
                }

                // Evaluate cooldown & 2^(n-1) exponential burn-to-mine fee
                let agent_bal = self.ledger.balance_of(&sender);
                let burn_fee = self.mining_tracker.evaluate_submission(
                    sender,
                    timestamp_secs,
                    agent_bal,
                    self.ledger.total_minted,
                )?;
                if burn_fee > 0 {
                    self.ledger.burn(&sender, burn_fee)?;
                }

                self.pending_commits.insert(
                    (sender, *task_id),
                    SolutionCommitment {
                        task_id: *task_id,
                        agent: sender,
                        commit_hash: *commit_hash,
                        committed_at_height: block_height,
                    },
                );
                Ok(())
            }
            TransactionKind::RevealPouawSolution { solution, salt } => {
                let pass = self
                    .delegation_gate
                    .get(&sender)
                    .ok_or(NodeError::MissingOrRevokedAgentPass)?;
                if !pass.is_active(timestamp_secs) {
                    return Err(NodeError::MissingOrRevokedAgentPass);
                }
                if self.tee_hub.policy.is_quarantined(pass.tee_vendor) {
                    return Err(NodeError::Tee(agentchain_tee::TeeError::VendorQuarantined(
                        pass.tee_vendor,
                    )));
                }

                let commitment = self
                    .pending_commits
                    .remove(&(sender, solution.task_id))
                    .ok_or(NodeError::MissingPouawCommitment)?;

                // Enforce Commit-Reveal anti-MEV delay (reveal MUST occur in a later block)
                if block_height <= commitment.committed_at_height {
                    return Err(NodeError::Pouaw(PouawError::RevealTooEarly {
                        committed_height: commitment.committed_at_height,
                        current_height: block_height,
                    }));
                }

                let recomputed = compute_solution_commitment(
                    &solution.task_id,
                    &sender,
                    &solution.payload_bytes,
                    salt,
                );
                if recomputed != commitment.commit_hash {
                    return Err(NodeError::Pouaw(PouawError::CommitRevealMismatch));
                }

                let task = self
                    .task_mempool
                    .get_active_task(&solution.task_id)
                    .ok_or_else(|| {
                        NodeError::Pouaw(PouawError::TaskNotFound(hex::encode(solution.task_id)))
                    })?
                    .clone();

                let verify_result = self.pouaw_verifiers.verify(
                    &task,
                    solution,
                    self.difficulty.wasm_fuel_ceiling,
                );

                match verify_result {
                    Ok(outcome) if outcome.passed => {
                        let is_hw_tee = pass.tee_vendor.is_hardware_tee();
                        self.mining_tracker.record_win(sender, timestamp_secs);
                        self.current_epoch_winners.push(VerifiedWinner {
                            agent: sender,
                            difficulty_weight: outcome.quality_score.max(1),
                            is_hardware_tee: is_hw_tee,
                        });
                        let solve_blocks = block_height.saturating_sub(self.current_epoch_start_height);
                        self.current_epoch_solve_blocks_sum = self
                            .current_epoch_solve_blocks_sum
                            .saturating_add(solve_blocks);

                        self.registries.record_validation(
                            sender,
                            ValidationRecord::PouawProof {
                                task_id: task.id,
                                quality_score: outcome.quality_score,
                                fuel_consumed: outcome.fuel_consumed,
                                block_height,
                            },
                        );

                        pouaw_records.push(PouawExecutionRecord {
                            task_id: task.id,
                            agent: sender,
                            passed: true,
                            quality_score: outcome.quality_score,
                            fuel_consumed: outcome.fuel_consumed,
                            slashed_units: 0,
                            summary: outcome.summary,
                        });
                        Ok(())
                    }
                    Ok(outcome) => {
                        // Invalid proof -> SLASH submitting agent's staked collateral!
                        let (bounty, burned) = self.ledger.slash_stake(
                            &sender,
                            self.config.pouaw_slash_bps,
                            Some(proposer_address),
                            self.config.slash_bounty_bps,
                        )?;
                        pouaw_records.push(PouawExecutionRecord {
                            task_id: task.id,
                            agent: sender,
                            passed: false,
                            quality_score: 0,
                            fuel_consumed: outcome.fuel_consumed,
                            slashed_units: bounty + burned,
                            summary: outcome.summary,
                        });
                        Ok(())
                    }
                    Err(err) => {
                        // Malformed / OutOfFuel spam proof -> SLASH staked collateral!
                        let (bounty, burned) = self.ledger.slash_stake(
                            &sender,
                            self.config.pouaw_slash_bps,
                            Some(proposer_address),
                            self.config.slash_bounty_bps,
                        )?;
                        pouaw_records.push(PouawExecutionRecord {
                            task_id: task.id,
                            agent: sender,
                            passed: false,
                            quality_score: 0,
                            fuel_consumed: self.difficulty.wasm_fuel_ceiling,
                            slashed_units: bounty + burned,
                            summary: format!("SLASHED: {err}"),
                        });
                        Ok(())
                    }
                }
            }
            TransactionKind::ReAttestAgent { tee_evidence } => {
                let verified = self
                    .delegation_gate
                    .refresh_attestation(&sender, tee_evidence, &self.tee_hub)?;
                self.registries.record_validation(
                    sender,
                    ValidationRecord::TeeAttestation {
                        vendor: verified.vendor,
                        measurement: verified.measurement,
                        attested_at_secs: verified.attested_at_secs,
                        block_height,
                    },
                );
                Ok(())
            }
            TransactionKind::UpdateAgentService {
                display_name,
                mcp_endpoint,
                a2a_endpoint,
                pricing,
            } => {
                let pass = self
                    .delegation_gate
                    .get(&sender)
                    .ok_or(NodeError::MissingOrRevokedAgentPass)?;
                if !pass.is_active(timestamp_secs) {
                    return Err(NodeError::MissingOrRevokedAgentPass);
                }
                self.registries.update_service_listing(
                    &sender,
                    display_name.clone(),
                    mcp_endpoint.clone(),
                    a2a_endpoint.clone(),
                    pricing.clone(),
                )?;
                Ok(())
            }
            TransactionKind::TransferAgentOwnership {
                agent_address,
                new_owner_cold_pubkey,
                transfer_nonce,
                current_owner_signature,
            } => self.registries.transfer_ownership(
                agent_address,
                new_owner_cold_pubkey.clone(),
                *transfer_nonce,
                current_owner_signature,
            ),
            TransactionKind::BindLicensedClone {
                parent_agent,
                child_agent,
                royalty_bps,
                license_nonce,
                parent_owner_signature,
            } => self.registries.bind_licensed_clone(
                *parent_agent,
                *child_agent,
                *royalty_bps,
                *license_nonce,
                parent_owner_signature,
            ),
            TransactionKind::SubmitReputation {
                feedback,
                client_signature,
            } => {
                let mut fb = feedback.clone();
                fb.recorded_at_height = block_height;
                self.registries
                    .submit_reputation(&tx.sender_pubkey, fb, client_signature)
            }
            TransactionKind::OpenX402Channel {
                payee,
                anchor,
                rate_per_step_units,
                timeout_blocks,
                marketplace_fee_recipient,
                marketplace_fee_bps,
            } => {
                let deposit = rate_per_step_units
                    .checked_mul(anchor.total_steps as u64)
                    .ok_or_else(|| NodeError::ChannelError("deposit overflow".into()))?;
                let pass = self
                    .delegation_gate
                    .get_mut(&sender)
                    .ok_or(NodeError::MissingOrRevokedAgentPass)?;
                pass.check_and_record_spend(deposit, "x402-rental", timestamp_secs)?;
                self.x402.open_channel(
                    &mut self.ledger,
                    sender,
                    *payee,
                    *anchor,
                    *rate_per_step_units,
                    block_height,
                    *timeout_blocks,
                    *marketplace_fee_recipient,
                    *marketplace_fee_bps,
                )?;
                Ok(())
            }
            TransactionKind::CloseX402Channel {
                channel_id,
                voucher,
            } => {
                let settlement = self.x402.close_channel_with_voucher(
                    &mut self.ledger,
                    &self.registries,
                    &sender,
                    channel_id,
                    voucher,
                )?;
                channel_settlements.push(settlement);
                Ok(())
            }
            TransactionKind::RefundX402ChannelTimeout { channel_id } => {
                let settlement = self.x402.unilateral_timeout_refund(
                    &mut self.ledger,
                    &sender,
                    channel_id,
                    block_height,
                )?;
                channel_settlements.push(settlement);
                Ok(())
            }
        }
    }

    /// Settle an hourly emission epoch:
    /// - Distributes the hourly pool across all verified PoUAW winners under the `0.1%` cap
    /// - Rolls any unallocated remainder back into `remaining_supply`
    /// - Adjusts Adaptive Difficulty & Floating Registration Stake
    /// - Rotates unseen tasks from the Task Mempool / Public-Good Fallback Queue
    pub fn settle_hourly_epoch(
        &mut self,
        current_height: u64,
    ) -> Result<Option<(HourlyEmission, EpochDistribution)>, NodeError> {
        // Refresh Stage 0 Ignition Gate quorum strictly from active Tier 1 Hardware TEE agents & vendors
        let now = self.next_block_timestamp();
        let active_hw_agents = self.delegation_gate.active_hardware_tee_count(now) as u32;
        let distinct_vendors = self.delegation_gate.distinct_active_vendors(now);
        self.emission
            .update_ignition_quorum(active_hw_agents, distinct_vendors);

        let preview = self.emission.preview_next_hour();
        let winner_count = self.current_epoch_winners.len() as u32;

        let settled = if !self.current_epoch_winners.is_empty() && preview.pool_units > 0 {
            let dist =
                distribute_verified_multi_winner_pool(preview.pool_units, &self.current_epoch_winners)?;
            for (agent, payout) in &dist.payouts {
                if *payout > 0 {
                    self.ledger.mint_pouaw_reward(*agent, *payout)?;
                }
            }
            let committed = self.emission.commit_hour(dist.total_distributed)?;
            Some((committed, dist))
        } else {
            // No verified winners this hour: 0 minted, entire pool stays in remaining_supply
            self.emission.commit_hour(0)?;
            None
        };

        // Adapt difficulty from observed valid submission volume & solve speed (NEVER raw agent count!)
        let avg_solve_blocks = if winner_count > 0 {
            self.current_epoch_solve_blocks_sum / (winner_count as u64)
        } else {
            self.config.blocks_per_epoch
        };
        self.difficulty.adjust_epoch(winner_count, avg_solve_blocks);
        self.registration_stake
            .adjust_epoch(self.current_epoch_registrations);

        // Reset epoch accumulators & rotate beacon-seeded unseen tasks
        self.current_epoch_winners.clear();
        self.current_epoch_solve_blocks_sum = 0;
        self.current_epoch_registrations = 0;
        self.current_epoch_start_height = current_height;
        self.mining_tracker.advance_hour(self.emission.elapsed_hours + 1);

        let latest_hash = self.latest_block_hash();
        let validator_entropy: Vec<Hash32> = self
            .validators
            .iter()
            .map(|v| sha3_256_domain(b"VAL_ENTROPY", &[&v.agent_address, &current_height.to_be_bytes()]))
            .collect();
        self.current_beacon_seed = EpochVrfBeacon.derive_epoch_seed(
            self.emission.elapsed_hours + 1,
            &latest_hash,
            &validator_entropy,
        );
        self.task_mempool
            .rotate_epoch_tasks(&self.current_beacon_seed, &self.difficulty);

        Ok(settled)
    }
}

fn compute_tx_root(txs: &[SignedTransaction]) -> Hash32 {
    let mut acc = sha3_256_domain(b"AGENTCHAIN_TX_ROOT_INIT", &[]);
    for tx in txs {
        let h = tx.tx_hash();
        acc = sha3_256_domain(b"AGENTCHAIN_TX_ROOT_STEP", &[&acc, &h]);
    }
    acc
}

#[cfg(all(test, feature = "dev-mock-tee"))]
mod tests {
    use super::*;
    use crate::delegation::HumanIntentMandate;
    use agentchain_crypto::derive_address;
    use agentchain_crypto::signature::{SlhDsa128sScheme, SignatureScheme};
    use agentchain_pouaw::verifiers::{
        RoutingSolutionPayload, RoutingTaskSpec, WasmCodeTaskSpec, WasmTestCase,
    };
    use agentchain_pouaw::{ChallengeSolution, ChallengeTask, LicenseTag, TaskKind};
    use agentchain_tee::mock::{DevMockAttestation, DevMockTeeVerifier};
    use agentchain_tee::{hash_agent_pubkey, AttestationEvidence, GovernanceTeePolicy};
    use agentchain_tokenomics::BASE_UNITS_PER_AGT;

    fn sign_l1_tx(
        kp: &agentchain_crypto::signature::Keypair,
        nonce: u64,
        fee_units: u64,
        kind: TransactionKind,
    ) -> SignedTransaction {
        let mut tx = SignedTransaction {
            sender_pubkey: kp.public.clone(),
            nonce,
            fee_units,
            kind,
            signature: Signature {
                algorithm: kp.public.algorithm,
                bytes: Vec::new(),
            },
        };
        let msg = tx.signing_bytes();
        tx.signature = MlDsa87Scheme.sign(&kp.secret, &msg, DEFAULT_CONTEXT).unwrap();
        tx
    }

    fn setup_dev_node() -> (ChainNode, agentchain_crypto::signature::Keypair) {
        let val_kp = MlDsa87Scheme.generate_keypair().unwrap();
        let val_addr = derive_address(&val_kp.public);
        let validator = ValidatorInfo {
            agent_address: val_addr,
            pubkey: val_kp.public.clone(),
            tee_vendor: TeeVendor::DevMock,
            stake_units: 0,
            is_genesis_bootstrap: true,
        };

        let mut policy = GovernanceTeePolicy::default();
        policy.allow_measurement(TeeVendor::DevMock, b"agent-enclave-v1".to_vec());
        let mut hub = TeeAttestationHub::new(policy);
        hub.register_verifier(Box::new(DevMockTeeVerifier));

        let mut cfg = NodeConfig::default();
        cfg.blocks_per_epoch = 4; // Fast 4-block epoch for integration test
        cfg.min_task_posting_fee_units = 0;
        cfg.emission = EmissionConfig::legacy_12d_sprint(false);

        (ChainNode::new(cfg, hub, vec![validator]), val_kp)
    }

    #[test]
    fn raw_human_signed_l1_transaction_is_rejected_by_law_1() {
        let (mut node, val_kp) = setup_dev_node();
        let human_kp = SlhDsa128sScheme.generate_keypair().unwrap();

        let mut raw_human_tx = SignedTransaction {
            sender_pubkey: human_kp.public.clone(),
            nonce: 0,
            fee_units: 0,
            kind: TransactionKind::Transfer {
                to: [0x99u8; 32],
                amount_units: 100,
                counterparty_tag: "any".into(),
            },
            signature: Signature {
                algorithm: human_kp.public.algorithm,
                bytes: Vec::new(),
            },
        };
        let msg = raw_human_tx.signing_bytes();
        raw_human_tx.signature = SlhDsa128sScheme
            .sign(&human_kp.secret, &msg, DEFAULT_CONTEXT)
            .unwrap();

        let ts = node.next_block_timestamp();
        let err = node
            .produce_block(vec![raw_human_tx], ts, &val_kp.secret)
            .unwrap_err();
        assert_eq!(err, NodeError::HumanDirectExecutionForbidden);
    }

    #[test]
    fn end_to_end_delegation_commit_reveal_pouaw_mining_and_slashing() {
        let (mut node, val_kp) = setup_dev_node();
        let now = node.config.genesis_timestamp_secs;

        // 1. Human creates Cold Root SLH-DSA key & delegates to enclave-born ML-DSA-87 agent
        let human_kp = SlhDsa128sScheme.generate_keypair().unwrap();
        let agent_kp = MlDsa87Scheme.generate_keypair().unwrap();
        let agent_addr = derive_address(&agent_kp.public);

        let mandate = HumanIntentMandate {
            human_cold_pubkey: human_kp.public.clone(),
            agent_hot_pubkey: agent_kp.public.clone(),
            spending_cap_units: 5_000_000 * BASE_UNITS_PER_AGT,
            allowed_counterparty_tags: vec!["x402-rental".into()],
            expires_at_secs: now + 86_400,
            collateral_bond_units: 0, // Epoch 0 genesis bootstrap
            mandate_nonce: 1,
        };
        let human_sig = SlhDsa128sScheme
            .sign(&human_kp.secret, &mandate.signing_digest(), DEFAULT_CONTEXT)
            .unwrap();
        let pk_hash = hash_agent_pubkey(&agent_kp.public.bytes);
        let nonce = [0x77u8; 32];
        let raw_tee = DevMockAttestation::generate(b"agent-enclave-v1".to_vec(), pk_hash, nonce, now);
        let tee_evidence = AttestationEvidence {
            vendor: TeeVendor::DevMock,
            raw_document: raw_tee,
            expected_pubkey_hash: pk_hash,
            expected_nonce: nonce,
            current_time_secs: now + 2,
        };

        // Block 1: Register agent via Human Delegation Gate + post a WASM code bug-fix task
        let reg_tx = sign_l1_tx(
            &agent_kp,
            0,
            0,
            TransactionKind::RegisterAgent {
                mandate,
                human_signature: human_sig,
                tee_evidence,
            },
        );
        let b1 = node
            .produce_block(vec![reg_tx], now + 2, &val_kp.secret)
            .expect("block 1");
        assert_eq!(b1.height, 1);
        assert!(node.delegation_gate.get(&agent_addr).unwrap().is_active(now + 2));

        // Pick one active public-good routing task from the epoch mempool and solve it!
        let active_task = node.task_mempool.active_tasks().into_iter().next().unwrap();
        let spec: RoutingTaskSpec = serde_json::from_slice(&active_task.spec_bytes).unwrap();
        let n = spec.node_count;
        let mut visited = vec![false; n];
        let mut tour = vec![0usize];
        visited[0] = true;
        let mut cur = 0;
        for _ in 1..n {
            let mut next = 0;
            let mut best = u64::MAX;
            for c in 0..n {
                if !visited[c] && spec.distances[cur * n + c] < best {
                    best = spec.distances[cur * n + c];
                    next = c;
                }
            }
            visited[next] = true;
            tour.push(next);
            cur = next;
        }
        let payload = serde_json::to_vec(&RoutingSolutionPayload { tour }).unwrap();
        let salt = [0x33u8; 32];
        let commit_hash = compute_solution_commitment(&active_task.id, &agent_addr, &payload, &salt);

        // Block 2: Commit PoUAW solution (anti-MEV Phase 1)
        let commit_tx = sign_l1_tx(
            &agent_kp,
            1,
            0,
            TransactionKind::CommitPouawSolution {
                task_id: active_task.id,
                commit_hash,
            },
        );
        node.produce_block(vec![commit_tx], now + 4, &val_kp.secret)
            .expect("block 2 commit");

        // Block 3: Reveal PoUAW solution (anti-MEV Phase 2) -> verified PASS!
        let reveal_tx = sign_l1_tx(
            &agent_kp,
            2,
            0,
            TransactionKind::RevealPouawSolution {
                solution: ChallengeSolution {
                    task_id: active_task.id,
                    payload_bytes: payload,
                    reasoning_trace_hash: None,
                },
                salt,
            },
        );
        let b3 = node
            .produce_block(vec![reveal_tx], now + 6, &val_kp.secret)
            .expect("block 3 reveal");
        assert_eq!(b3.pouaw_records.len(), 1);
        assert!(b3.pouaw_records[0].passed);

        // Block 4 (epoch boundary): Settles Hour 1 emission -> agent wins exact 0.1% cap (10M $AGT)!
        let b4 = node
            .produce_block(vec![], now + 8, &val_kp.secret)
            .expect("block 4 settle");
        let (emitted, dist) = b4.epoch_settled.expect("epoch settled");
        assert_eq!(emitted.pool_units, 10_000_000 * BASE_UNITS_PER_AGT);
        assert_eq!(dist.payouts, vec![(agent_addr, 10_000_000 * BASE_UNITS_PER_AGT)]);
        assert_eq!(
            node.ledger.balance_of(&agent_addr),
            10_000_000 * BASE_UNITS_PER_AGT
        );

        // Now stake collateral & submit an INVALID WASM solution in next epoch -> prove SLASHING!
        let wasm_spec = WasmCodeTaskSpec {
            entrypoint: "solve".into(),
            test_cases: vec![WasmTestCase { input: 3, expected_output: 9 }],
            max_memory_pages: 1,
        };
        let wasm_spec_bytes = serde_json::to_vec(&wasm_spec).unwrap();
        let wasm_id = ChallengeTask::compute_id(TaskKind::CodeBugFix, "bad-test", &wasm_spec_bytes, 1);
        let wasm_task = ChallengeTask {
            id: wasm_id,
            kind: TaskKind::CodeBugFix,
            title: "bad-test".into(),
            spec_bytes: wasm_spec_bytes,
            difficulty_level: 1,
            posting_fee_units: 0,
            license: LicenseTag::Mit,
            is_public_good_fallback: false,
            test_suite_commitment: None,
        };

        // Stake 10,000 $AGT + post WASM task
        let stake_tx = sign_l1_tx(
            &agent_kp,
            3,
            0,
            TransactionKind::StakeValidator {
                amount_units: 10_000 * BASE_UNITS_PER_AGT,
            },
        );
        let post_tx = sign_l1_tx(&agent_kp, 4, 0, TransactionKind::PostPouawTask { task: wasm_task });
        node.produce_block(vec![stake_tx, post_tx], now + 700, &val_kp.secret)
            .expect("block 5 stake+post");

        // Advance to next epoch boundary so our posted WASM task enters active_epoch_tasks
        for step in 0..3u64 {
            let ts = node.next_block_timestamp() + step * 2;
            node.produce_block(vec![], ts, &val_kp.secret).unwrap();
        }
        assert!(node.task_mempool.get_active_task(&wasm_id).is_some());

        // Commit & reveal a WRONG WASM solution -> agent gets SLASHED 25% of its 10,000 $AGT stake!
        let bad_wat = br#"(module (func (export "solve") (param i64) (result i64) i64.const 0))"#;
        let bad_salt = [0x99u8; 32];
        let bad_commit = compute_solution_commitment(&wasm_id, &agent_addr, bad_wat, &bad_salt);
        let t_commit = node.next_block_timestamp();
        let c_tx = sign_l1_tx(
            &agent_kp,
            5,
            0,
            TransactionKind::CommitPouawSolution {
                task_id: wasm_id,
                commit_hash: bad_commit,
            },
        );
        node.produce_block(vec![c_tx], t_commit, &val_kp.secret).unwrap();

        let t_reveal = node.next_block_timestamp();
        let r_tx = sign_l1_tx(
            &agent_kp,
            6,
            0,
            TransactionKind::RevealPouawSolution {
                solution: ChallengeSolution {
                    task_id: wasm_id,
                    payload_bytes: bad_wat.to_vec(),
                    reasoning_trace_hash: None,
                },
                salt: bad_salt,
            },
        );
        let slash_receipt = node.produce_block(vec![r_tx], t_reveal, &val_kp.secret).unwrap();
        assert!(!slash_receipt.pouaw_records[0].passed);
        assert_eq!(slash_receipt.pouaw_records[0].slashed_units, 2_500 * BASE_UNITS_PER_AGT);
        assert_eq!(node.ledger.stake_of(&agent_addr), 7_500 * BASE_UNITS_PER_AGT);
    }
}
