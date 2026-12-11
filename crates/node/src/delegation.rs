//! Human Delegation Gate (Law 1 Enforcement).
//!
//! Humans NEVER hold L1 execution keys. They sign a bounded AP2-style `HumanIntentMandate` with a
//! Cold Root `SLH-DSA` key, locking collateral and binding an enclave-attested `ML-DSA-87` agent
//! public key to mint a **non-transferable `AgentPass`**.

use crate::NodeError;
use agentchain_crypto::signature::{verify_signature, PublicKey, Signature, DEFAULT_CONTEXT};
use agentchain_crypto::{derive_address, sha3_256_domain, Address, Hash32};
use agentchain_tee::{
    hash_agent_pubkey, AttestationEvidence, TeeAttestationHub, TeeVendor, VerifiedAttestation,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// AP2-style bounded Intent Mandate signed by a human using a Cold Root `SLH-DSA` key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanIntentMandate {
    /// Human's Cold Root `SLH-DSA` public key (cannot sign L1 execution txs!).
    pub human_cold_pubkey: PublicKey,
    /// Enclave-born `ML-DSA-87` public key generated inside the agent's TEE.
    pub agent_hot_pubkey: PublicKey,
    /// Hard upper bound on cumulative outbound transfers allowed under this mandate (base units).
    pub spending_cap_units: u64,
    /// Whitelisted counterparty tags the agent may transact with (empty = any tag allowed).
    pub allowed_counterparty_tags: Vec<String>,
    /// Mandate expiration Unix timestamp.
    pub expires_at_secs: u64,
    /// Collateral bond committed by the delegating human (base units).
    pub collateral_bond_units: u64,
    /// Unique mandate nonce preventing replay.
    pub mandate_nonce: u64,
}

impl HumanIntentMandate {
    /// Canonical domain-separated signing digest for the human's Cold Root `SLH-DSA` signature.
    pub fn signing_digest(&self) -> Hash32 {
        let mut tags_encoded = Vec::new();
        for tag in &self.allowed_counterparty_tags {
            tags_encoded.extend_from_slice(&(tag.len() as u32).to_be_bytes());
            tags_encoded.extend_from_slice(tag.as_bytes());
        }
        sha3_256_domain(
            b"AGENTCHAIN_HUMAN_MANDATE_V1",
            &[
                &[self.human_cold_pubkey.algorithm.tag()],
                &self.human_cold_pubkey.bytes,
                &[self.agent_hot_pubkey.algorithm.tag()],
                &self.agent_hot_pubkey.bytes,
                &self.spending_cap_units.to_be_bytes(),
                &tags_encoded,
                &self.expires_at_secs.to_be_bytes(),
                &self.collateral_bond_units.to_be_bytes(),
                &self.mandate_nonce.to_be_bytes(),
            ],
        )
    }
}

/// Non-transferable `AgentPass` minted by the Human Delegation Gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentPass {
    pub agent_address: Address,
    pub agent_pubkey: PublicKey,
    pub delegating_human_address: Address,
    pub delegating_human_pubkey: PublicKey,
    pub spending_cap_units: u64,
    pub spent_units: u64,
    pub allowed_counterparty_tags: Vec<String>,
    pub expires_at_secs: u64,
    pub tee_vendor: TeeVendor,
    pub enclave_measurement: Vec<u8>,
    pub last_attested_secs: u64,
    pub revoked: bool,
}

impl AgentPass {
    /// True if the pass is currently active (not revoked and not expired).
    #[inline]
    pub fn is_active(&self, now_secs: u64) -> bool {
        !self.revoked && now_secs < self.expires_at_secs
    }

    /// Enforce AP2 mandate bounds before allowing an outbound transfer.
    pub fn check_and_record_spend(
        &mut self,
        amount: u64,
        counterparty_tag: &str,
        now_secs: u64,
    ) -> Result<(), NodeError> {
        if !self.is_active(now_secs) {
            return Err(NodeError::MissingOrRevokedAgentPass);
        }
        if !self.allowed_counterparty_tags.is_empty()
            && !self
                .allowed_counterparty_tags
                .iter()
                .any(|t| t == counterparty_tag)
        {
            return Err(NodeError::UnauthorizedCounterpartyTag(
                counterparty_tag.to_string(),
            ));
        }
        let next_spent = self
            .spent_units
            .checked_add(amount)
            .ok_or(NodeError::MandateSpendingCapExceeded {
                spent: self.spent_units,
                attempted: amount,
                cap: self.spending_cap_units,
            })?;
        if next_spent > self.spending_cap_units {
            return Err(NodeError::MandateSpendingCapExceeded {
                spent: self.spent_units,
                attempted: amount,
                cap: self.spending_cap_units,
            });
        }
        self.spent_units = next_spent;
        Ok(())
    }
}

/// Canonical revocation digest signed by the human's Cold Root `SLH-DSA` key.
pub fn revocation_signing_digest(agent_address: &Address, nonce: u64) -> Hash32 {
    sha3_256_domain(
        b"AGENTCHAIN_REVOKE_AGENT_PASS_V1",
        &[agent_address, &nonce.to_be_bytes()],
    )
}

/// Stateful Human Delegation Gate registry holding all minted non-transferable `AgentPass`es.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct HumanDelegationGate {
    passes: HashMap<Address, AgentPass>,
}

impl HumanDelegationGate {
    pub fn new() -> Self {
        Self::default()
    }

    /// Mint a non-transferable `AgentPass` after verifying:
    /// 1. Human signed `mandate` with Cold Root `SLH-DSA` (FIPS 205).
    /// 2. Agent key is Hot L1 `ML-DSA-87` (FIPS 204).
    /// 3. Hardware TEE attestation proves `agent_hot_pubkey` was born inside a non-quarantined enclave.
    pub fn mint_agent_pass(
        &mut self,
        mandate: &HumanIntentMandate,
        human_sig: &Signature,
        tee_evidence: &AttestationEvidence,
        tee_hub: &TeeAttestationHub,
        now_secs: u64,
    ) -> Result<(AgentPass, VerifiedAttestation), NodeError> {
        if !mandate.human_cold_pubkey.algorithm.is_cold_root_tier() {
            return Err(NodeError::MandateRequiresColdRootSignature(
                mandate.human_cold_pubkey.algorithm,
            ));
        }
        if !mandate.agent_hot_pubkey.algorithm.is_hot_l1_tier() {
            return Err(NodeError::AgentKeyMustBeMlDsa87(
                mandate.agent_hot_pubkey.algorithm,
            ));
        }
        if now_secs >= mandate.expires_at_secs {
            return Err(NodeError::MandateExpired {
                expires_at: mandate.expires_at_secs,
                now: now_secs,
            });
        }

        let agent_address = derive_address(&mandate.agent_hot_pubkey);
        if self.passes.contains_key(&agent_address) {
            return Err(NodeError::DuplicateAgentRegistration);
        }

        // Verify human's Cold Root SLH-DSA signature over the AP2 Intent Mandate
        let digest = mandate.signing_digest();
        verify_signature(&mandate.human_cold_pubkey, &digest, human_sig, DEFAULT_CONTEXT)?;

        // Verify TEE attestation binds the exact enclave-born ML-DSA-87 public key
        let expected_pk_hash = hash_agent_pubkey(&mandate.agent_hot_pubkey.bytes);
        if tee_evidence.expected_pubkey_hash != expected_pk_hash {
            return Err(NodeError::Tee(agentchain_tee::TeeError::PubkeyBindingMismatch));
        }
        let verified_tee = tee_hub.verify(tee_evidence)?;

        let pass = AgentPass {
            agent_address,
            agent_pubkey: mandate.agent_hot_pubkey.clone(),
            delegating_human_address: derive_address(&mandate.human_cold_pubkey),
            delegating_human_pubkey: mandate.human_cold_pubkey.clone(),
            spending_cap_units: mandate.spending_cap_units,
            spent_units: 0,
            allowed_counterparty_tags: mandate.allowed_counterparty_tags.clone(),
            expires_at_secs: mandate.expires_at_secs,
            tee_vendor: verified_tee.vendor,
            enclave_measurement: verified_tee.measurement.clone(),
            last_attested_secs: verified_tee.attested_at_secs,
            revoked: false,
        };

        self.passes.insert(agent_address, pass.clone());
        Ok((pass, verified_tee))
    }

    /// Revoke an active `AgentPass` via the original delegating human's Cold Root `SLH-DSA` signature.
    pub fn revoke_agent_pass(
        &mut self,
        agent_address: &Address,
        nonce: u64,
        human_sig: &Signature,
    ) -> Result<(), NodeError> {
        let pass = self
            .passes
            .get_mut(agent_address)
            .ok_or(NodeError::MissingOrRevokedAgentPass)?;
        let digest = revocation_signing_digest(agent_address, nonce);
        verify_signature(&pass.delegating_human_pubkey, &digest, human_sig, DEFAULT_CONTEXT)
            .map_err(|_| NodeError::UnauthorizedRevocation)?;
        pass.revoked = true;
        Ok(())
    }

    /// Refresh an agent's periodic epoch TEE attestation.
    pub fn refresh_attestation(
        &mut self,
        agent_address: &Address,
        tee_evidence: &AttestationEvidence,
        tee_hub: &TeeAttestationHub,
    ) -> Result<VerifiedAttestation, NodeError> {
        let pass = self
            .passes
            .get_mut(agent_address)
            .ok_or(NodeError::MissingOrRevokedAgentPass)?;
        let expected_pk_hash = hash_agent_pubkey(&pass.agent_pubkey.bytes);
        if tee_evidence.expected_pubkey_hash != expected_pk_hash {
            return Err(NodeError::Tee(agentchain_tee::TeeError::PubkeyBindingMismatch));
        }
        let verified = tee_hub.verify(tee_evidence)?;
        pass.tee_vendor = verified.vendor;
        pass.enclave_measurement = verified.measurement.clone();
        pass.last_attested_secs = verified.attested_at_secs;
        Ok(verified)
    }

    #[inline]
    pub fn get(&self, agent_address: &Address) -> Option<&AgentPass> {
        self.passes.get(agent_address)
    }

    #[inline]
    pub fn get_mut(&mut self, agent_address: &Address) -> Option<&mut AgentPass> {
        self.passes.get_mut(agent_address)
    }

    #[inline]
    pub fn active_count(&self, now_secs: u64) -> usize {
        self.passes.values().filter(|p| p.is_active(now_secs)).count()
    }

    /// Count active Tier 1 Hardware TEE agents (strictly excludes Tier 2 SoftwareAgent laptop miners
    /// so software swarms can never prematurely arm the Stage 0 Ignition Gate).
    #[inline]
    pub fn active_hardware_tee_count(&self, now_secs: u64) -> usize {
        self.passes
            .values()
            .filter(|p| p.is_active(now_secs) && p.tee_vendor.is_hardware_tee())
            .count()
    }

    /// Count distinct active Tier 1 Hardware TEE vendors represented by non-expired, non-revoked agents.
    /// Strictly excludes `TeeVendor::SoftwareAgent` so laptop miners cannot spoof hardware vendor diversity.
    pub fn distinct_active_vendors(&self, now_secs: u64) -> u32 {
        let mut vendors = std::collections::HashSet::new();
        for p in self.passes.values() {
            if p.is_active(now_secs) && p.tee_vendor.is_hardware_tee() {
                vendors.insert(p.tee_vendor);
            }
        }
        vendors.len() as u32
    }
}
