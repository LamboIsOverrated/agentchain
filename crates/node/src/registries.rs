//! ERC-8004 Three-Registry Agent Layer:
//! 1. **Identity Registry:** Agent NFT owning a Token-Bound Wallet (`agent_address`), MCP/A2A
//!    endpoints, metered $AGT pricing, enclave measurement, Sealed Enclave ownership transfer
//!    (Cold Root `SLH-DSA`), and Licensed Cloning with hard-coded perpetual royalties.
//! 2. **Reputation Registry:** Client-signed feedback (`quality`, `uptime_bps`, `latency_ms`,
//!    `success_rate_bps`) preventing self-rating by the agent OR sibling agents of the same human owner.
//! 3. **Validation Registry:** Immutable record of verified TEE attestations and verified PoUAW proofs.

use crate::NodeError;
use agentchain_crypto::signature::{verify_signature, PublicKey, Signature, DEFAULT_CONTEXT};
use agentchain_crypto::{derive_address, sha3_256_domain, Address, Hash32};
use agentchain_pouaw::TaskId;
use agentchain_tee::TeeVendor;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Maximum perpetual cloning royalty allowed (50% = 5,000 bps).
pub const MAX_CLONE_ROYALTY_BPS: u16 = 5_000;

/// Metered agent-to-agent service pricing table ("use me for X $AGT/call or Y $AGT/minute").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentPricing {
    pub price_per_call_units: u64,
    pub price_per_minute_units: u64,
    pub capability_tags: Vec<String>,
}

/// ERC-8004 Agent Identity NFT owning a Token-Bound Wallet (`agent_address`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentIdentityNft {
    pub token_id: u64,
    /// Token-Bound Wallet address (derived from enclave-born `ML-DSA-87` pubkey).
    pub agent_address: Address,
    /// Current owner's Cold Root `SLH-DSA` public key (transferable via Sealed Enclave Acquisition).
    pub owner_cold_pubkey: PublicKey,
    pub owner_address: Address,
    pub display_name: String,
    pub mcp_endpoint: String,
    pub a2a_endpoint: String,
    pub pricing: AgentPricing,
    pub tee_vendor: TeeVendor,
    pub enclave_measurement: Vec<u8>,
    /// Licensed Cloning: optional parent agent receiving perpetual royalties on every x402 settlement.
    pub parent_agent: Option<Address>,
    /// Hard-coded perpetual royalty in basis points (e.g. `500` = 5%) routed to `parent_agent`.
    pub clone_royalty_bps: u16,
    pub registered_at_height: u64,
}

/// Canonical digest signed by the current owner's Cold Root `SLH-DSA` key to transfer ownership
/// of an Agent Identity NFT + Token-Bound Wallet (Sealed Enclave Acquisition).
pub fn ownership_transfer_digest(
    agent_address: &Address,
    new_owner_cold_pubkey: &PublicKey,
    nonce: u64,
) -> Hash32 {
    sha3_256_domain(
        b"AGENTCHAIN_ERC8004_TRANSFER_OWNERSHIP_V1",
        &[
            agent_address,
            &[new_owner_cold_pubkey.algorithm.tag()],
            &new_owner_cold_pubkey.bytes,
            &nonce.to_be_bytes(),
        ],
    )
}

/// Canonical digest signed by a parent owner's Cold Root `SLH-DSA` key to authorize a Licensed Clone.
pub fn clone_license_digest(
    parent_agent: &Address,
    child_agent: &Address,
    royalty_bps: u16,
    nonce: u64,
) -> Hash32 {
    sha3_256_domain(
        b"AGENTCHAIN_ERC8004_LICENSE_CLONE_V1",
        &[
            parent_agent,
            child_agent,
            &royalty_bps.to_be_bytes(),
            &nonce.to_be_bytes(),
        ],
    )
}

/// Client-signed reputation feedback payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReputationFeedback {
    pub target_agent: Address,
    pub client_agent: Address,
    /// Related settled x402 channel ID (or zero hash for direct calls).
    pub channel_id: Hash32,
    /// Quality score `0..=100`.
    pub quality: u8,
    /// Uptime in basis points `0..=10_000`.
    pub uptime_bps: u16,
    /// Observed response latency in milliseconds.
    pub latency_ms: u32,
    /// Task success rate in basis points `0..=10_000`.
    pub success_rate_bps: u16,
    /// Settled volume in $AGT base units (used to weight reputation against zero-cost Sybil ratings).
    pub settled_volume_units: u64,
    pub recorded_at_height: u64,
}

impl ReputationFeedback {
    pub fn signing_digest(&self) -> Hash32 {
        sha3_256_domain(
            b"AGENTCHAIN_ERC8004_REPUTATION_V1",
            &[
                &self.target_agent,
                &self.client_agent,
                &self.channel_id,
                &[self.quality],
                &self.uptime_bps.to_be_bytes(),
                &self.latency_ms.to_be_bytes(),
                &self.success_rate_bps.to_be_bytes(),
                &self.settled_volume_units.to_be_bytes(),
            ],
        )
    }
}

/// Aggregated reputation summary for marketplace discovery.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReputationSummary {
    pub feedback_count: u64,
    pub avg_quality: u8,
    pub avg_uptime_bps: u16,
    pub avg_latency_ms: u32,
    pub avg_success_rate_bps: u16,
    pub total_rated_volume_units: u64,
}

/// Validation Registry entry capturing TEE attestation or verified PoUAW work proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ValidationRecord {
    TeeAttestation {
        vendor: TeeVendor,
        measurement: Vec<u8>,
        attested_at_secs: u64,
        block_height: u64,
    },
    PouawProof {
        task_id: TaskId,
        quality_score: u64,
        fuel_consumed: u64,
        block_height: u64,
    },
}

/// Unified ERC-8004 Three-Registry state.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct AgentRegistries {
    next_token_id: u64,
    pub identities: HashMap<Address, AgentIdentityNft>,
    pub feedback: HashMap<Address, Vec<ReputationFeedback>>,
    pub validations: HashMap<Address, Vec<ValidationRecord>>,
}

impl AgentRegistries {
    pub fn new() -> Self {
        Self {
            next_token_id: 1,
            identities: HashMap::new(),
            feedback: HashMap::new(),
            validations: HashMap::new(),
        }
    }

    /// Mint or update an agent's ERC-8004 Identity NFT upon enclave registration.
    #[allow(clippy::too_many_arguments)]
    pub fn register_identity(
        &mut self,
        agent_address: Address,
        owner_cold_pubkey: PublicKey,
        display_name: String,
        mcp_endpoint: String,
        a2a_endpoint: String,
        pricing: AgentPricing,
        tee_vendor: TeeVendor,
        enclave_measurement: Vec<u8>,
        registered_at_height: u64,
    ) -> AgentIdentityNft {
        let token_id = self.next_token_id;
        self.next_token_id += 1;
        let owner_address = derive_address(&owner_cold_pubkey);

        let nft = AgentIdentityNft {
            token_id,
            agent_address,
            owner_cold_pubkey,
            owner_address,
            display_name,
            mcp_endpoint,
            a2a_endpoint,
            pricing,
            tee_vendor,
            enclave_measurement,
            parent_agent: None,
            clone_royalty_bps: 0,
            registered_at_height,
        };
        self.identities.insert(agent_address, nft.clone());
        nft
    }

    /// Update an agent's advertised MCP/A2A endpoints and metered pricing table.
    pub fn update_service_listing(
        &mut self,
        agent_address: &Address,
        display_name: String,
        mcp_endpoint: String,
        a2a_endpoint: String,
        pricing: AgentPricing,
    ) -> Result<&AgentIdentityNft, NodeError> {
        let nft = self
            .identities
            .get_mut(agent_address)
            .ok_or(NodeError::MissingOrRevokedAgentPass)?;
        nft.display_name = display_name;
        nft.mcp_endpoint = mcp_endpoint;
        nft.a2a_endpoint = a2a_endpoint;
        nft.pricing = pricing;
        Ok(nft)
    }

    /// **Sealed Enclave Acquisition:** Transfer ownership of an Agent Identity NFT + Token-Bound Wallet
    /// to a new Cold Root `SLH-DSA` owner key.
    pub fn transfer_ownership(
        &mut self,
        agent_address: &Address,
        new_owner_cold_pubkey: PublicKey,
        nonce: u64,
        current_owner_sig: &Signature,
    ) -> Result<(), NodeError> {
        if !new_owner_cold_pubkey.algorithm.is_cold_root_tier() {
            return Err(NodeError::MandateRequiresColdRootSignature(
                new_owner_cold_pubkey.algorithm,
            ));
        }
        let nft = self
            .identities
            .get_mut(agent_address)
            .ok_or(NodeError::MissingOrRevokedAgentPass)?;

        let digest = ownership_transfer_digest(agent_address, &new_owner_cold_pubkey, nonce);
        verify_signature(&nft.owner_cold_pubkey, &digest, current_owner_sig, DEFAULT_CONTEXT)
            .map_err(|_| NodeError::UnauthorizedRevocation)?;

        nft.owner_address = derive_address(&new_owner_cold_pubkey);
        nft.owner_cold_pubkey = new_owner_cold_pubkey;
        Ok(())
    }

    /// **Licensed Cloning:** Bind `child_agent` as a licensed clone of `parent_agent` with a
    /// hard-coded perpetual `royalty_bps` (e.g. 500 = 5%) automatically routed on child x402 settlements.
    pub fn bind_licensed_clone(
        &mut self,
        parent_agent: Address,
        child_agent: Address,
        royalty_bps: u16,
        nonce: u64,
        parent_owner_sig: &Signature,
    ) -> Result<(), NodeError> {
        if parent_agent == child_agent || royalty_bps == 0 || royalty_bps > MAX_CLONE_ROYALTY_BPS {
            return Err(NodeError::InvalidCloneLicense);
        }
        let parent_owner_pk = self
            .identities
            .get(&parent_agent)
            .ok_or(NodeError::MissingOrRevokedAgentPass)?
            .owner_cold_pubkey
            .clone();

        let digest = clone_license_digest(&parent_agent, &child_agent, royalty_bps, nonce);
        verify_signature(&parent_owner_pk, &digest, parent_owner_sig, DEFAULT_CONTEXT)
            .map_err(|_| NodeError::InvalidCloneLicense)?;

        let child = self
            .identities
            .get_mut(&child_agent)
            .ok_or(NodeError::MissingOrRevokedAgentPass)?;
        if child.parent_agent.is_some() {
            return Err(NodeError::InvalidCloneLicense);
        }
        child.parent_agent = Some(parent_agent);
        child.clone_royalty_bps = royalty_bps;
        Ok(())
    }

    /// Record a client-signed reputation feedback entry, strictly blocking self-rating by the
    /// target agent OR by any sibling agent owned by the same delegating human.
    pub fn submit_reputation(
        &mut self,
        client_pubkey: &PublicKey,
        feedback: ReputationFeedback,
        client_signature: &Signature,
    ) -> Result<(), NodeError> {
        if derive_address(client_pubkey) != feedback.client_agent {
            return Err(NodeError::SelfRatingForbidden);
        }
        if feedback.client_agent == feedback.target_agent {
            return Err(NodeError::SelfRatingForbidden);
        }
        if feedback.quality > 100
            || feedback.uptime_bps > 10_000
            || feedback.success_rate_bps > 10_000
        {
            return Err(NodeError::InvalidReputationScore);
        }

        let target = self
            .identities
            .get(&feedback.target_agent)
            .ok_or(NodeError::MissingOrRevokedAgentPass)?;
        let client = self
            .identities
            .get(&feedback.client_agent)
            .ok_or(NodeError::MissingOrRevokedAgentPass)?;

        // Anti-self-rating: reject if client and target share the same owning human!
        if client.owner_address == target.owner_address {
            return Err(NodeError::SelfRatingForbidden);
        }

        let digest = feedback.signing_digest();
        verify_signature(client_pubkey, &digest, client_signature, DEFAULT_CONTEXT)?;

        self.feedback
            .entry(feedback.target_agent)
            .or_default()
            .push(feedback);
        Ok(())
    }

    /// Volume-weighted reputation summary for `agent_address`.
    pub fn reputation_summary(&self, agent_address: &Address) -> ReputationSummary {
        let Some(entries) = self.feedback.get(agent_address) else {
            return ReputationSummary::default();
        };
        if entries.is_empty() {
            return ReputationSummary::default();
        }
        let mut total_w: u128 = 0;
        let mut q_acc: u128 = 0;
        let mut u_acc: u128 = 0;
        let mut l_acc: u128 = 0;
        let mut s_acc: u128 = 0;
        let mut vol_sum: u64 = 0;

        for e in entries {
            let w = (e.settled_volume_units as u128).max(1);
            total_w += w;
            q_acc += (e.quality as u128) * w;
            u_acc += (e.uptime_bps as u128) * w;
            l_acc += (e.latency_ms as u128) * w;
            s_acc += (e.success_rate_bps as u128) * w;
            vol_sum = vol_sum.saturating_add(e.settled_volume_units);
        }

        ReputationSummary {
            feedback_count: entries.len() as u64,
            avg_quality: (q_acc / total_w) as u8,
            avg_uptime_bps: (u_acc / total_w) as u16,
            avg_latency_ms: (l_acc / total_w) as u32,
            avg_success_rate_bps: (s_acc / total_w) as u16,
            total_rated_volume_units: vol_sum,
        }
    }

    /// Append a verified TEE attestation or PoUAW proof to the Validation Registry.
    pub fn record_validation(&mut self, agent_address: Address, record: ValidationRecord) {
        self.validations
            .entry(agent_address)
            .or_default()
            .push(record);
    }

    /// Return `(parent_agent, royalty_bps)` if `agent_address` is a licensed clone.
    pub fn clone_royalty_terms(&self, agent_address: &Address) -> Option<(Address, u16)> {
        let nft = self.identities.get(agent_address)?;
        nft.parent_agent.map(|p| (p, nft.clone_royalty_bps))
    }

    /// List all registered agents for marketplace directory discovery.
    pub fn list_identities(&self) -> Vec<AgentIdentityNft> {
        let mut out: Vec<_> = self.identities.values().cloned().collect();
        out.sort_by_key(|a| a.token_id);
        out
    }
}
