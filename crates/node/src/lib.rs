//! AgentChain L1 Node — Engine 1 (2-Second Proof-of-Attested-Stake) + Human Delegation Gate.
//!
//! Enforces Non-Negotiable Protocol Laws:
//! - Law 1: Raw human-signed L1 transactions are ALWAYS rejected. Humans interact strictly via
//!   the `HumanDelegationGate` using cold `SLH-DSA` Intent Mandates to mint non-transferable `AgentPass`es.
//! - Law 2: Every active agent & validator key is bound to a verified hardware TEE attestation
//!   (subject to the Vendor Quarantine Switch and ≤33% per-vendor BFT stake cap).
//! - Law 3: Validators earn settlement fees + slashing bounties ONLY (zero passive inflation);
//!   all new $AGT is minted exclusively via verified Commit-Reveal PoUAW work.

pub mod consensus;
pub mod delegation;
pub mod p2p;
pub mod registries;
pub mod rpc;
pub mod storage;
pub mod tx;
pub mod x402;

use agentchain_crypto::CryptoError;
use agentchain_pouaw::PouawError;
use agentchain_tee::TeeError;
use agentchain_tokenomics::TokenomicsError;
use thiserror::Error;

/// Canonical Engine 1 block heartbeat interval (2 seconds).
pub const BLOCK_TIME_SECS: u64 = 2;

/// Number of 2-second blocks per hourly emission epoch (3600 / 2 = 1800 blocks).
pub const BLOCKS_PER_HOUR: u64 = 1_800;

/// Default slashing penalty (25% = 2,500 bps) for submitting invalid or spam PoUAW proofs.
pub const DEFAULT_POUAW_SLASH_BPS: u16 = 2_500;

/// Default whistleblower / block-proposer share of slashed collateral (20% = 2,000 bps; 80% burned).
pub const DEFAULT_SLASH_BOUNTY_BPS: u16 = 2_000;

/// Errors returned by L1 node transaction validation, delegation gate, or consensus execution.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum NodeError {
    #[error("LAW 1 VIOLATION: humans cannot submit native L1 transactions directly; use HumanDelegationGate")]
    HumanDirectExecutionForbidden,
    #[error("missing, expired, or revoked AgentPass for sender")]
    MissingOrRevokedAgentPass,
    #[error("AgentPass spending cap exceeded: spent {spent} + attempted {attempted} > cap {cap}")]
    MandateSpendingCapExceeded {
        spent: u64,
        attempted: u64,
        cap: u64,
    },
    #[error("counterparty tag '{0}' not authorized by Human Intent Mandate")]
    UnauthorizedCounterpartyTag(String),
    #[error("human mandate requires Cold Root SLH-DSA signature, found {0:?}")]
    MandateRequiresColdRootSignature(agentchain_crypto::signature::SignatureAlgorithm),
    #[error("agent L1 key must be Hot Tier ML-DSA-87, found {0:?}")]
    AgentKeyMustBeMlDsa87(agentchain_crypto::signature::SignatureAlgorithm),
    #[error("human mandate has expired at {expires_at}, current time {now}")]
    MandateExpired { expires_at: u64, now: u64 },
    #[error("invalid transaction nonce: expected {expected}, got {actual}")]
    InvalidNonce { expected: u64, actual: u64 },
    #[error("duplicate AgentPass registration for agent")]
    DuplicateAgentRegistration,
    #[error("unauthorized revocation: only the original delegating human may revoke this AgentPass")]
    UnauthorizedRevocation,
    #[error("no eligible non-quarantined TEE validators available to produce block")]
    NoEligibleValidators,
    #[error("Engine 1 validators require Tier 1 Hardware TEE attestation (SoftwareAgent cannot validate)")]
    ValidatorRequiresHardwareTee,
    #[error("invalid block timestamp: expected >= {expected}, got {actual}")]
    InvalidBlockTimestamp { expected: u64, actual: u64 },
    #[error("no pending PoUAW commitment found for agent & task")]
    MissingPouawCommitment,
    #[error("invalid clone license or royalty terms")]
    InvalidCloneLicense,
    #[error("self-rating or same-owner rating is forbidden by the Reputation Registry")]
    SelfRatingForbidden,
    #[error("reputation score out of bounds")]
    InvalidReputationScore,
    #[error("HTTP 402 payment channel error: {0}")]
    ChannelError(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("TEE attestation error: {0}")]
    Tee(#[from] TeeError),
    #[error("tokenomics error: {0}")]
    Tokenomics(#[from] TokenomicsError),
    #[error("PoUAW error: {0}")]
    Pouaw(#[from] PouawError),
}
