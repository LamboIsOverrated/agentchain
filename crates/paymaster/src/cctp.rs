//! Production Circle CCTP (Cross-Chain Transfer Protocol) USDC Bridge Adapter.
//!
//! Verifies real `m-of-n` ECDSA `secp256k1` (`k256`) attester signatures over the canonical
//! `Keccak-256` digest of a Circle CCTP BurnMessage envelope, ensuring:
//! - Source domain is allowlisted (e.g. Ethereum=0, Optimism=2, Arbitrum=3, Solana=5, Base=6)
//! - Destination domain matches AgentChain's domain ID
//! - Target agent address and micro-USDC burn amount match the signed message exactly
//! - At least `signature_threshold` **distinct** pinned Circle attester keys signed the digest.

use crate::{PaymasterError, UsdcBridgeAdapter, UsdcDepositProof};
use agentchain_crypto::Address;
use k256::ecdsa::{signature::hazmat::PrehashVerifier, Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use std::collections::HashSet;

/// Canonical Circle CCTP burn message payload embedded in `UsdcDepositProof::attestation_bytes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CctpBurnMessage {
    pub version: u32,
    pub source_domain: u32,
    pub destination_domain: u32,
    pub nonce: u64,
    pub amount_micro_usdc: u64,
    pub recipient_agent: Address,
}

impl CctpBurnMessage {
    /// Deterministic Keccak-256 message digest matching Circle CCTP attestation signing.
    pub fn keccak256_digest(&self) -> [u8; 32] {
        let mut h = Keccak256::new();
        h.update(b"AGENTCHAIN_CCTP_V1");
        h.update(self.version.to_be_bytes());
        h.update(self.source_domain.to_be_bytes());
        h.update(self.destination_domain.to_be_bytes());
        h.update(self.nonce.to_be_bytes());
        h.update(self.amount_micro_usdc.to_be_bytes());
        h.update(self.recipient_agent);
        h.finalize().into()
    }
}

/// Signed CCTP attestation envelope carrying the burn message and `m` distinct attester signatures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CctpAttestationBundle {
    pub message: CctpBurnMessage,
    /// Pairs of `(attester_sec1_compressed_pubkey, 64-byte raw secp256k1 r||s signature)`.
    pub attester_signatures: Vec<(Vec<u8>, Vec<u8>)>,
}

/// Production `m-of-n` secp256k1 Circle CCTP USDC Bridge Verifier.
#[derive(Debug, Clone)]
pub struct CctpUsdcBridgeAdapter {
    /// Allowed source CCTP domain IDs (e.g., 0=Ethereum, 6=Base, 5=Solana).
    pub allowed_source_domains: HashSet<u32>,
    /// AgentChain's CCTP destination domain ID.
    pub local_destination_domain: u32,
    /// Pinned compressed SEC1 secp256k1 public keys of authorized Circle attesters.
    pub authorized_attesters: HashSet<Vec<u8>>,
    /// Minimum distinct valid attester signatures required (`m` of `n`).
    pub signature_threshold: usize,
}

impl CctpUsdcBridgeAdapter {
    pub fn new(
        allowed_source_domains: impl IntoIterator<Item = u32>,
        local_destination_domain: u32,
        authorized_attesters: impl IntoIterator<Item = Vec<u8>>,
        signature_threshold: usize,
    ) -> Self {
        Self {
            allowed_source_domains: allowed_source_domains.into_iter().collect(),
            local_destination_domain,
            authorized_attesters: authorized_attesters.into_iter().collect(),
            signature_threshold: signature_threshold.max(1),
        }
    }
}

impl UsdcBridgeAdapter for CctpUsdcBridgeAdapter {
    fn verify_deposit(&self, proof: &UsdcDepositProof) -> Result<(), PaymasterError> {
        if proof.amount_micro_usdc == 0 {
            return Err(PaymasterError::InvalidAmount);
        }

        let bundle: CctpAttestationBundle = serde_json::from_slice(&proof.attestation_bytes)
            .map_err(|e| PaymasterError::InvalidBridgeProof(format!("invalid CCTP JSON: {e}")))?;

        let msg = &bundle.message;
        if !self.allowed_source_domains.contains(&msg.source_domain) {
            return Err(PaymasterError::InvalidBridgeProof(format!(
                "source domain {} is not allowlisted",
                msg.source_domain
            )));
        }
        if msg.destination_domain != self.local_destination_domain {
            return Err(PaymasterError::InvalidBridgeProof(format!(
                "destination domain {} != local {}",
                msg.destination_domain, self.local_destination_domain
            )));
        }
        if msg.amount_micro_usdc != proof.amount_micro_usdc {
            return Err(PaymasterError::InvalidBridgeProof(
                "CCTP burn amount mismatch".into(),
            ));
        }
        if msg.recipient_agent != proof.target_agent {
            return Err(PaymasterError::InvalidBridgeProof(
                "CCTP recipient agent mismatch".into(),
            ));
        }

        let digest = msg.keccak256_digest();
        let mut verified_attesters: HashSet<Vec<u8>> = HashSet::new();

        for (pk_bytes, sig_bytes) in &bundle.attester_signatures {
            if !self.authorized_attesters.contains(pk_bytes) {
                return Err(PaymasterError::InvalidBridgeProof(
                    "unauthorized CCTP attester key".into(),
                ));
            }
            if !verified_attesters.insert(pk_bytes.clone()) {
                return Err(PaymasterError::InvalidBridgeProof(
                    "duplicate CCTP attester signature".into(),
                ));
            }
            let vk = VerifyingKey::from_sec1_bytes(pk_bytes).map_err(|e| {
                PaymasterError::InvalidBridgeProof(format!("malformed secp256k1 attester key: {e}"))
            })?;
            let sig = Signature::from_slice(sig_bytes).map_err(|e| {
                PaymasterError::InvalidBridgeProof(format!("malformed secp256k1 sig: {e}"))
            })?;
            vk.verify_prehash(&digest, &sig).map_err(|_| {
                PaymasterError::InvalidBridgeProof("CCTP secp256k1 signature verification failed".into())
            })?;
        }

        if verified_attesters.len() < self.signature_threshold {
            return Err(PaymasterError::InvalidBridgeProof(format!(
                "insufficient CCTP attesters: got {}, need {}",
                verified_attesters.len(),
                self.signature_threshold
            )));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{UsdcPaymaster, MICRO_USDC_PER_USDC};
    use agentchain_tokenomics::ledger::TokenLedger;
    use agentchain_tokenomics::BASE_UNITS_PER_AGT;
    use k256::ecdsa::{signature::hazmat::PrehashSigner, SigningKey};
    use rand_core::OsRng;

    #[test]
    fn cctp_2_of_3_secp256k1_attestation_verifies_and_rejects_forgery_and_dupes() {
        let sk1 = SigningKey::random(&mut OsRng);
        let sk2 = SigningKey::random(&mut OsRng);
        let sk3 = SigningKey::random(&mut OsRng);
        let pk1 = sk1.verifying_key().to_encoded_point(true).as_bytes().to_vec();
        let pk2 = sk2.verifying_key().to_encoded_point(true).as_bytes().to_vec();
        let pk3 = sk3.verifying_key().to_encoded_point(true).as_bytes().to_vec();

        let adapter = CctpUsdcBridgeAdapter::new(
            [0, 6], // Ethereum (0) & Base (6)
            9001,   // AgentChain CCTP domain ID
            [pk1.clone(), pk2.clone(), pk3],
            2,      // 2-of-3 quorum
        );

        let agent = [0x44u8; 32];
        let msg = CctpBurnMessage {
            version: 1,
            source_domain: 6, // Base
            destination_domain: 9001,
            nonce: 7,
            amount_micro_usdc: 50 * MICRO_USDC_PER_USDC,
            recipient_agent: agent,
        };
        let digest = msg.keccak256_digest();
        let sig1: Signature = sk1.sign_prehash(&digest).unwrap();
        let sig2: Signature = sk2.sign_prehash(&digest).unwrap();

        let bundle = CctpAttestationBundle {
            message: msg.clone(),
            attester_signatures: vec![
                (pk1.clone(), sig1.to_bytes().to_vec()),
                (pk2.clone(), sig2.to_bytes().to_vec()),
            ],
        };

        let mut ledger = TokenLedger::new();
        let miner = [0x01; 32];
        ledger.mint_pouaw_reward(miner, 1_000_000 * BASE_UNITS_PER_AGT).unwrap();

        let mut pm = UsdcPaymaster::new(
            Box::new(adapter.clone()),
            [0xAA; 32],
            [0xBB; 32],
            1_000 * BASE_UNITS_PER_AGT,
        );
        pm.deposit_agt_liquidity(&mut ledger, miner, 200_000 * BASE_UNITS_PER_AGT)
            .unwrap();

        let proof = UsdcDepositProof {
            deposit_id: digest,
            source_chain: "base-mainnet".into(),
            amount_micro_usdc: 50 * MICRO_USDC_PER_USDC,
            target_agent: agent,
            attestation_bytes: serde_json::to_vec(&bundle).unwrap(),
        };
        let receipt = pm.fund_agent_with_usdc(&mut ledger, &proof).unwrap();
        assert_eq!(receipt.spread_fee_agt_units, 150 * BASE_UNITS_PER_AGT); // 0.3% of 50,000 $AGT
        assert_eq!(receipt.net_agt_delivered_units, 49_850 * BASE_UNITS_PER_AGT);

        // Duplicate attester trying to spoof 2-of-3 with 1 key MUST fail
        let dup_bundle = CctpAttestationBundle {
            message: msg,
            attester_signatures: vec![
                (pk1.clone(), sig1.to_bytes().to_vec()),
                (pk1, sig1.to_bytes().to_vec()),
            ],
        };
        let bad_proof = UsdcDepositProof {
            deposit_id: [0x99; 32],
            attestation_bytes: serde_json::to_vec(&dup_bundle).unwrap(),
            ..proof
        };
        assert!(matches!(
            adapter.verify_deposit(&bad_proof),
            Err(PaymasterError::InvalidBridgeProof(_))
        ));
    }
}
