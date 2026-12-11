//! Native L1 Transaction types and strict Law-1 signing validation.

use crate::delegation::HumanIntentMandate;
use crate::registries::{AgentPricing, ReputationFeedback};
use crate::NodeError;
use agentchain_crypto::hash_chain::{HashChainAnchor, HashChainVoucher};
use agentchain_crypto::signature::{
    verify_signature, PublicKey, Signature, DEFAULT_CONTEXT,
};
use agentchain_crypto::{derive_address, sha3_256_domain, Address, Hash32};
use agentchain_pouaw::{ChallengeSolution, ChallengeTask, TaskId};
use agentchain_tee::AttestationEvidence;
use serde::{Deserialize, Serialize};

/// L1 Transaction payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransactionKind {
    /// Human Delegation Gate onboarding: binds human's cold `SLH-DSA` mandate + enclave TEE attestation.
    RegisterAgent {
        mandate: HumanIntentMandate,
        human_signature: Signature,
        tee_evidence: AttestationEvidence,
    },
    /// Human-authorized revocation of an AgentPass (submitted to the gate with human's cold `SLH-DSA` sig).
    RevokeAgent {
        agent_address: Address,
        revocation_nonce: u64,
        human_signature: Signature,
    },
    /// Metered agent-to-agent $AGT transfer bounded by the agent's AP2 Intent Mandate.
    Transfer {
        to: Address,
        amount_units: u64,
        counterparty_tag: String,
    },
    /// Stake liquid $AGT to participate as an Engine 1 Proof-of-Attested-Stake validator.
    StakeValidator { amount_units: u64 },
    /// Submit an external PoUAW task to the Task Mempool (pays non-refundable posting fee).
    PostPouawTask { task: ChallengeTask },
    /// Anti-MEV Phase 1: commit `H(task_id || agent || solution_hash || salt)` before revealing.
    CommitPouawSolution {
        task_id: TaskId,
        commit_hash: Hash32,
    },
    /// Anti-MEV Phase 2: reveal plaintext solution & salt in a subsequent block (`height > commit_height`).
    RevealPouawSolution {
        solution: ChallengeSolution,
        salt: [u8; 32],
    },
    /// Periodic epoch TEE re-attestation refresh.
    ReAttestAgent { tee_evidence: AttestationEvidence },
    /// Update ERC-8004 Identity Registry service endpoints & metered $AGT pricing.
    UpdateAgentService {
        display_name: String,
        mcp_endpoint: String,
        a2a_endpoint: String,
        pricing: AgentPricing,
    },
    /// Sealed Enclave Acquisition: Cold Root `SLH-DSA` transfer of Agent Identity NFT + TBW.
    TransferAgentOwnership {
        agent_address: Address,
        new_owner_cold_pubkey: PublicKey,
        transfer_nonce: u64,
        current_owner_signature: Signature,
    },
    /// Licensed Cloning: bind child agent with perpetual royalty routed to parent treasury.
    BindLicensedClone {
        parent_agent: Address,
        child_agent: Address,
        royalty_bps: u16,
        license_nonce: u64,
        parent_owner_signature: Signature,
    },
    /// ERC-8004 Reputation Registry client-signed feedback (blocks self-rating & sibling-rating).
    SubmitReputation {
        feedback: ReputationFeedback,
        client_signature: Signature,
    },
    /// Open an x402 / HTTP 402 reverse SHA-3 hash-chain streaming payment channel.
    OpenX402Channel {
        payee: Address,
        anchor: HashChainAnchor,
        rate_per_step_units: u64,
        timeout_blocks: u64,
        marketplace_fee_recipient: Option<Address>,
        marketplace_fee_bps: u16,
    },
    /// Close an x402 channel in 1 L1 tx using the highest revealed reverse SHA-3 preimage.
    CloseX402Channel {
        channel_id: Hash32,
        voucher: HashChainVoucher,
    },
    /// Unilateral timeout refund after `unlock_height` if payee disappears.
    RefundX402ChannelTimeout { channel_id: Hash32 },
}

/// Signed L1 transaction envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedTransaction {
    pub sender_pubkey: PublicKey,
    pub nonce: u64,
    pub fee_units: u64,
    pub kind: TransactionKind,
    pub signature: Signature,
}

impl SignedTransaction {
    /// Canonical deterministic signing bytes over `(sender, nonce, fee, kind)`.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let kind_json = serde_json::to_vec(&self.kind).expect("serialize tx kind");
        let digest = sha3_256_domain(
            b"AGENTCHAIN_L1_TX_V1",
            &[
                &[self.sender_pubkey.algorithm.tag()],
                &self.sender_pubkey.bytes,
                &self.nonce.to_be_bytes(),
                &self.fee_units.to_be_bytes(),
                &kind_json,
            ],
        );
        digest.to_vec()
    }

    /// Canonical transaction hash.
    pub fn tx_hash(&self) -> Hash32 {
        let msg = self.signing_bytes();
        sha3_256_domain(b"AGENTCHAIN_TX_HASH_V1", &[&msg, &self.signature.bytes])
    }

    #[inline]
    pub fn sender_address(&self) -> Address {
        derive_address(&self.sender_pubkey)
    }

    /// Enforce Law 1 at the signature tier:
    /// - Cold Root (`SLH-DSA`) human keys are **STRICTLY FORBIDDEN** from signing native L1 txs!
    /// - Only enclave-born Hot L1 (`ML-DSA-87`) keys may sign L1 transactions.
    pub fn verify_outer_signature(&self) -> Result<(), NodeError> {
        if self.sender_pubkey.algorithm.is_cold_root_tier() {
            return Err(NodeError::HumanDirectExecutionForbidden);
        }
        if !self.sender_pubkey.algorithm.is_hot_l1_tier() {
            return Err(NodeError::AgentKeyMustBeMlDsa87(self.sender_pubkey.algorithm));
        }
        let msg = self.signing_bytes();
        verify_signature(&self.sender_pubkey, &msg, &self.signature, DEFAULT_CONTEXT)?;
        Ok(())
    }
}
