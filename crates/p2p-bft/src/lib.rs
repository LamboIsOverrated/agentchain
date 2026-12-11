//! Multi-Node Post-Quantum BFT Consensus & P2P Networking (`ML-DSA-87` Quorum Certificates).
//!
//! - **2f+1 BFT Finality:** Every 2-second Engine 1 block requires real `ML-DSA-87` precommit votes
//!   from **> 2/3 of active non-quarantined TEE validator stake** (`signed_stake * 3 > active_stake * 2`).
//! - **Vendor Quarantine Resilience:** Votes from quarantined TEE vendors are excluded; combined with
//!   the ≤33% per-vendor stake cap, quarantining any single vendor never halts BFT finality.
//! - **Equivocation Detection & Slashing:** Cryptographically proves double-signing at the same
//!   `(height, round)` and slashes the Byzantine validator's stake (paying a whistleblower bounty).

pub mod network;

use agentchain_crypto::signature::{
    verify_signature, MlDsa87Scheme, SecretKey, Signature, SignatureScheme, DEFAULT_CONTEXT,
};
use agentchain_crypto::{sha3_256_domain, Address, Hash32};
use agentchain_node::consensus::{Block, ValidatorInfo};
use agentchain_tee::TeeVendor;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use thiserror::Error;

/// Default slashing penalty for Byzantine double-signing equivocation (50% = 5,000 bps).
pub const EQUIVOCATION_SLASH_BPS: u16 = 5_000;

/// Single validator's post-quantum `ML-DSA-87` precommit vote for a proposed block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrecommitVote {
    pub height: u64,
    pub round: u32,
    pub block_hash: Hash32,
    pub voter: Address,
    pub tee_vendor: TeeVendor,
    pub signature: Signature,
}

impl PrecommitVote {
    /// Canonical domain-separated digest signed by the validator's enclave-born `ML-DSA-87` key.
    pub fn vote_digest(height: u64, round: u32, block_hash: &Hash32) -> Hash32 {
        sha3_256_domain(
            b"AGENTCHAIN_BFT_PRECOMMIT_V1",
            &[&height.to_be_bytes(), &round.to_be_bytes(), block_hash],
        )
    }

    /// Create and sign a real `ML-DSA-87` precommit vote.
    pub fn sign_new(
        height: u64,
        round: u32,
        block_hash: Hash32,
        voter: Address,
        tee_vendor: TeeVendor,
        voter_sk: &SecretKey,
    ) -> Result<Self, BftError> {
        let digest = Self::vote_digest(height, round, &block_hash);
        let signature = MlDsa87Scheme
            .sign(voter_sk, &digest, DEFAULT_CONTEXT)
            .map_err(|e| BftError::Crypto(e.to_string()))?;
        Ok(Self {
            height,
            round,
            block_hash,
            voter,
            tee_vendor,
            signature,
        })
    }
}

/// BFT 2f+1 Quorum Certificate proving finality of `block_hash` at `(height, round)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumCertificate {
    pub height: u64,
    pub round: u32,
    pub block_hash: Hash32,
    pub votes: Vec<PrecommitVote>,
    pub signed_stake: u64,
    pub active_stake: u64,
}

/// Finalized block bundle propagated across P2P nodes and used for sync catch-up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalizedBlock {
    pub block: Block,
    pub qc: QuorumCertificate,
}

/// Cryptographic proof that a validator double-signed two conflicting blocks at the same `(height, round)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EquivocationProof {
    pub vote_a: PrecommitVote,
    pub vote_b: PrecommitVote,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum BftError {
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("unknown validator {0}")]
    UnknownValidator(String),
    #[error("voter TEE vendor {0:?} is quarantined")]
    QuarantinedVoter(TeeVendor),
    #[error("duplicate vote from validator {0}")]
    DuplicateVote(String),
    #[error("vote height/round/hash mismatch")]
    VoteMismatch,
    #[error("insufficient BFT quorum: signed {signed_stake} / active {active_stake} (need > 2/3)")]
    InsufficientQuorum { signed_stake: u64, active_stake: u64 },
    #[error("invalid equivocation proof: {0}")]
    InvalidEquivocationProof(String),
    #[error("network I/O error: {0}")]
    Network(String),
}

/// Verify a single `PrecommitVote` against the validator set and active Vendor Quarantine list.
pub fn verify_vote(
    vote: &PrecommitVote,
    validators: &[ValidatorInfo],
    quarantined_vendors: &HashSet<TeeVendor>,
) -> Result<u64, BftError> {
    let val = validators
        .iter()
        .find(|v| v.agent_address == vote.voter)
        .ok_or_else(|| BftError::UnknownValidator(hex::encode(vote.voter)))?;

    if quarantined_vendors.contains(&val.tee_vendor) {
        return Err(BftError::QuarantinedVoter(val.tee_vendor));
    }

    let digest = PrecommitVote::vote_digest(vote.height, vote.round, &vote.block_hash);
    verify_signature(&val.pubkey, &digest, &vote.signature, DEFAULT_CONTEXT)
        .map_err(|e| BftError::Crypto(e.to_string()))?;

    Ok(val.stake_units.max(1))
}

/// Assemble and verify a `QuorumCertificate` from collected votes, enforcing strict `> 2/3` BFT quorum
/// over all active non-quarantined validator stake.
pub fn build_and_verify_qc(
    height: u64,
    round: u32,
    block_hash: Hash32,
    votes: Vec<PrecommitVote>,
    validators: &[ValidatorInfo],
    quarantined_vendors: &HashSet<TeeVendor>,
) -> Result<QuorumCertificate, BftError> {
    let active_stake: u64 = validators
        .iter()
        .filter(|v| !quarantined_vendors.contains(&v.tee_vendor))
        .map(|v| v.stake_units.max(1))
        .sum();

    if active_stake == 0 {
        return Err(BftError::InsufficientQuorum {
            signed_stake: 0,
            active_stake: 0,
        });
    }

    let mut seen: HashSet<Address> = HashSet::new();
    let mut signed_stake: u64 = 0;

    for vote in &votes {
        if vote.height != height || vote.round != round || vote.block_hash != block_hash {
            return Err(BftError::VoteMismatch);
        }
        if !seen.insert(vote.voter) {
            return Err(BftError::DuplicateVote(hex::encode(vote.voter)));
        }
        let weight = verify_vote(vote, validators, quarantined_vendors)?;
        signed_stake = signed_stake.saturating_add(weight);
    }

    // Strict > 2/3 BFT supermajority: signed_stake * 3 > active_stake * 2
    if (signed_stake as u128) * 3 <= (active_stake as u128) * 2 {
        return Err(BftError::InsufficientQuorum {
            signed_stake,
            active_stake,
        });
    }

    Ok(QuorumCertificate {
        height,
        round,
        block_hash,
        votes,
        signed_stake,
        active_stake,
    })
}

/// Re-verify an existing `QuorumCertificate` received over P2P.
pub fn verify_qc(
    qc: &QuorumCertificate,
    validators: &[ValidatorInfo],
    quarantined_vendors: &HashSet<TeeVendor>,
) -> Result<(), BftError> {
    let verified = build_and_verify_qc(
        qc.height,
        qc.round,
        qc.block_hash,
        qc.votes.clone(),
        validators,
        quarantined_vendors,
    )?;
    if verified.signed_stake != qc.signed_stake {
        return Err(BftError::InsufficientQuorum {
            signed_stake: verified.signed_stake,
            active_stake: verified.active_stake,
        });
    }
    Ok(())
}

/// Tracks seen validator votes per `(height, round, voter)` to immediately catch double-signing.
#[derive(Debug, Default, Clone)]
pub struct EquivocationDetector {
    seen: HashMap<(u64, u32, Address), PrecommitVote>,
}

impl EquivocationDetector {
    pub fn new() -> Self {
        Self::default()
    }

    /// Observe a verified vote; returns `Some(EquivocationProof)` if the same validator signed
    /// a conflicting `block_hash` at the same `(height, round)`.
    pub fn observe_vote(&mut self, vote: &PrecommitVote) -> Option<EquivocationProof> {
        let key = (vote.height, vote.round, vote.voter);
        if let Some(prev) = self.seen.get(&key) {
            if prev.block_hash != vote.block_hash {
                return Some(EquivocationProof {
                    vote_a: prev.clone(),
                    vote_b: vote.clone(),
                });
            }
            return None;
        }
        self.seen.insert(key, vote.clone());
        None
    }
}

/// Cryptographically verify an `EquivocationProof` before slashing a Byzantine validator.
pub fn verify_equivocation_proof(
    proof: &EquivocationProof,
    validators: &[ValidatorInfo],
) -> Result<Address, BftError> {
    if proof.vote_a.voter != proof.vote_b.voter
        || proof.vote_a.height != proof.vote_b.height
        || proof.vote_a.round != proof.vote_b.round
    {
        return Err(BftError::InvalidEquivocationProof(
            "votes must share same voter, height, and round".into(),
        ));
    }
    if proof.vote_a.block_hash == proof.vote_b.block_hash {
        return Err(BftError::InvalidEquivocationProof(
            "votes have identical block_hash (not equivocation)".into(),
        ));
    }

    let empty_q = HashSet::new();
    verify_vote(&proof.vote_a, validators, &empty_q)?;
    verify_vote(&proof.vote_b, validators, &empty_q)?;
    Ok(proof.vote_a.voter)
}
