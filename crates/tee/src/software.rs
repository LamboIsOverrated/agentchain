//! Tier 2 Open Software / Laptop Agent Self-Attestation Verifier (`TeeVendor::SoftwareAgent`).
//!
//! Allows any developer on a regular Mac, Windows, or Linux laptop to mine verified PoUAW work
//! without cloud TEE hardware, while enforcing:
//! - Cryptographic binding to `expected_pubkey_hash` (`ML-DSA-87`) and `expected_nonce`
//! - Lightweight anti-Sybil SHA3-256 registration Proof-of-Work (`SOFTWARE_AGENT_POW_BITS = 16`)
//! - Strictly separated from Hardware TEEs (`is_hardware_tee() == false`):
//!   - **Cannot** become an Engine 1 BFT validator
//!   - **Cannot** count toward the Stage 0 Hardware TEE Ignition Gate (`1,000` agents / `3` vendors)
//!   - Collectively hard-capped at **20%** of each hourly PoUAW emission pool (`0.25x` per-agent cap).

use crate::{AttestationEvidence, TeeError, TeeVendor, TeeVerifier, VerifiedAttestation};
use agentchain_crypto::{sha3_256_domain, Hash32};
use serde::{Deserialize, Serialize};

/// Lightweight anti-Sybil registration PoW difficulty (16 leading zero bits ≈ 65k SHA3 hashes ≈ ~25ms).
pub const SOFTWARE_AGENT_POW_BITS: u32 = 16;

/// Canonical CBOR self-attestation submitted by a Tier 2 laptop/VPS `SoftwareAgent`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SoftwareAgentAttestation {
    pub client_version: String,
    pub pubkey_hash: Hash32,
    pub nonce: [u8; 32],
    pub attested_at_secs: u64,
    /// Proof-of-Work nonce such that `SHA3-256(...)` has >= `SOFTWARE_AGENT_POW_BITS` leading zero bits.
    pub pow_nonce: u64,
}

impl SoftwareAgentAttestation {
    /// Compute the PoW digest for `(client_version, pubkey_hash, nonce, attested_at_secs, pow_nonce)`.
    pub fn pow_hash(&self) -> Hash32 {
        sha3_256_domain(
            b"AGENTCHAIN_SOFTWARE_AGENT_POW_V1",
            &[
                self.client_version.as_bytes(),
                &self.pubkey_hash,
                &self.nonce,
                &self.attested_at_secs.to_be_bytes(),
                &self.pow_nonce.to_be_bytes(),
            ],
        )
    }

    /// Count leading zero bits in a 32-byte digest.
    pub fn leading_zero_bits(digest: &Hash32) -> u32 {
        let mut bits = 0u32;
        for &b in digest {
            if b == 0 {
                bits += 8;
            } else {
                bits += b.leading_zeros();
                break;
            }
        }
        bits
    }

    /// Mine a valid lightweight anti-Sybil registration PoW stamp and CBOR-encode the attestation.
    pub fn generate(
        client_version: impl Into<String>,
        pubkey_hash: Hash32,
        nonce: [u8; 32],
        attested_at_secs: u64,
    ) -> Vec<u8> {
        let mut doc = Self {
            client_version: client_version.into(),
            pubkey_hash,
            nonce,
            attested_at_secs,
            pow_nonce: 0,
        };
        while Self::leading_zero_bits(&doc.pow_hash()) < SOFTWARE_AGENT_POW_BITS {
            doc.pow_nonce = doc.pow_nonce.wrapping_add(1);
        }
        let mut out = Vec::new();
        ciborium::into_writer(&doc, &mut out).expect("cbor encode software attestation");
        out
    }
}

/// Production verifier for Tier 2 Open Software / Laptop Agents (available in mainnet builds).
#[derive(Debug, Default, Clone, Copy)]
pub struct SoftwareAgentVerifier;

impl TeeVerifier for SoftwareAgentVerifier {
    fn vendor(&self) -> TeeVendor {
        TeeVendor::SoftwareAgent
    }

    fn verify(&self, evidence: &AttestationEvidence) -> Result<VerifiedAttestation, TeeError> {
        if evidence.vendor != TeeVendor::SoftwareAgent {
            return Err(TeeError::UnsupportedVendor(evidence.vendor));
        }
        let doc: SoftwareAgentAttestation = ciborium::from_reader(evidence.raw_document.as_slice())
            .map_err(|e| {
                TeeError::MalformedDocument(format!("invalid SoftwareAgent attestation: {e}"))
            })?;

        if doc.pubkey_hash != evidence.expected_pubkey_hash {
            return Err(TeeError::PubkeyBindingMismatch);
        }
        if doc.nonce != evidence.expected_nonce {
            return Err(TeeError::NonceMismatch);
        }

        let pow_bits = SoftwareAgentAttestation::leading_zero_bits(&doc.pow_hash());
        if pow_bits < SOFTWARE_AGENT_POW_BITS {
            return Err(TeeError::InvalidSignature(format!(
                "insufficient SoftwareAgent PoW: got {pow_bits} bits, need {SOFTWARE_AGENT_POW_BITS}"
            )));
        }

        let measurement = sha3_256_domain(
            b"AGENTCHAIN_SOFTWARE_AGENT_MEASUREMENT_V1",
            &[doc.client_version.as_bytes()],
        )
        .to_vec();

        Ok(VerifiedAttestation {
            vendor: TeeVendor::SoftwareAgent,
            measurement,
            agent_pubkey_hash: doc.pubkey_hash,
            nonce: doc.nonce,
            attested_at_secs: doc.attested_at_secs,
            tcb_version: 1,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{GovernanceTeePolicy, TeeAttestationHub};

    #[test]
    fn software_agent_verifies_pow_and_is_not_hardware_tee() {
        assert!(!TeeVendor::SoftwareAgent.is_hardware_tee());
        assert!(TeeVendor::AwsNitro.is_hardware_tee());
        assert!(TeeVendor::IntelTdx.is_hardware_tee());
        assert!(TeeVendor::AmdSevSnp.is_hardware_tee());

        let pk_hash = [0x42u8; 32];
        let nonce = [0x99u8; 32];
        let now = 1_750_000_000u64;
        let raw = SoftwareAgentAttestation::generate("agentchain-miner/0.1.0", pk_hash, nonce, now);

        let mut hub = TeeAttestationHub::new(GovernanceTeePolicy::default());
        hub.register_verifier(Box::new(SoftwareAgentVerifier));

        let ev = AttestationEvidence {
            vendor: TeeVendor::SoftwareAgent,
            raw_document: raw,
            expected_pubkey_hash: pk_hash,
            expected_nonce: nonce,
            current_time_secs: now + 2,
        };
        let verified = hub.verify(&ev).expect("valid software agent");
        assert_eq!(verified.vendor, TeeVendor::SoftwareAgent);

        // Tampered PoW nonce must fail
        let bad_doc = SoftwareAgentAttestation {
            client_version: "fake".into(),
            pubkey_hash: pk_hash,
            nonce,
            attested_at_secs: now,
            pow_nonce: 0,
        };
        let mut bad_raw = Vec::new();
        ciborium::into_writer(&bad_doc, &mut bad_raw).unwrap();
        if SoftwareAgentAttestation::leading_zero_bits(&bad_doc.pow_hash()) < SOFTWARE_AGENT_POW_BITS {
            assert!(matches!(
                hub.verify(&AttestationEvidence {
                    raw_document: bad_raw,
                    ..ev
                }),
                Err(TeeError::InvalidSignature(_))
            ));
        }
    }
}
