//! Local devnet mock TEE verifier — STRICTLY gated behind `dev-mock-tee` and compile-time
//! forbidden alongside `mainnet`.

use crate::{AttestationEvidence, TeeError, TeeVendor, TeeVerifier, VerifiedAttestation};
use agentchain_crypto::{sha3_256_domain, Hash32};
use serde::{Deserialize, Serialize};

/// Deterministic local devnet mock attestation payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DevMockAttestation {
    pub measurement: Vec<u8>,
    pub pubkey_hash: Hash32,
    pub nonce: [u8; 32],
    pub attested_at_secs: u64,
    pub mac: Hash32,
}

impl DevMockAttestation {
    /// Produce a self-consistent devnet mock attestation bound to `pubkey_hash` and `nonce`.
    pub fn generate(
        measurement: Vec<u8>,
        pubkey_hash: Hash32,
        nonce: [u8; 32],
        attested_at_secs: u64,
    ) -> Vec<u8> {
        let mac = Self::compute_mac(&measurement, &pubkey_hash, &nonce, attested_at_secs);
        let doc = Self {
            measurement,
            pubkey_hash,
            nonce,
            attested_at_secs,
            mac,
        };
        let mut out = Vec::new();
        ciborium::into_writer(&doc, &mut out).expect("cbor encode mock attestation");
        out
    }

    fn compute_mac(
        measurement: &[u8],
        pubkey_hash: &Hash32,
        nonce: &[u8; 32],
        attested_at_secs: u64,
    ) -> Hash32 {
        sha3_256_domain(
            b"AGENTCHAIN_DEV_MOCK_TEE_V1",
            &[measurement, pubkey_hash, nonce, &attested_at_secs.to_be_bytes()],
        )
    }
}

/// Devnet-only mock verifier.
#[derive(Debug, Default, Clone, Copy)]
pub struct DevMockTeeVerifier;

impl TeeVerifier for DevMockTeeVerifier {
    fn vendor(&self) -> TeeVendor {
        TeeVendor::DevMock
    }

    fn verify(&self, evidence: &AttestationEvidence) -> Result<VerifiedAttestation, TeeError> {
        if evidence.vendor != TeeVendor::DevMock {
            return Err(TeeError::UnsupportedVendor(evidence.vendor));
        }
        let doc: DevMockAttestation = ciborium::from_reader(evidence.raw_document.as_slice())
            .map_err(|e| TeeError::MalformedDocument(format!("invalid dev-mock doc: {e}")))?;

        let expected_mac = DevMockAttestation::compute_mac(
            &doc.measurement,
            &doc.pubkey_hash,
            &doc.nonce,
            doc.attested_at_secs,
        );
        if doc.mac != expected_mac {
            return Err(TeeError::InvalidSignature("dev-mock MAC mismatch".into()));
        }
        if doc.pubkey_hash != evidence.expected_pubkey_hash {
            return Err(TeeError::PubkeyBindingMismatch);
        }
        if doc.nonce != evidence.expected_nonce {
            return Err(TeeError::NonceMismatch);
        }

        Ok(VerifiedAttestation {
            vendor: TeeVendor::DevMock,
            measurement: doc.measurement,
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
    fn dev_mock_tee_verifies_and_rejects_tampered_mac() {
        let measurement = b"devnet-agent-v1".to_vec();
        let pk_hash = [0xAAu8; 32];
        let nonce = [0xBBu8; 32];
        let now = 1_750_000_000u64;

        let raw = DevMockAttestation::generate(measurement.clone(), pk_hash, nonce, now);
        let mut policy = GovernanceTeePolicy::default();
        policy.allow_measurement(TeeVendor::DevMock, measurement.clone());

        let mut hub = TeeAttestationHub::new(policy);
        hub.register_verifier(Box::new(DevMockTeeVerifier));

        let ev = AttestationEvidence {
            vendor: TeeVendor::DevMock,
            raw_document: raw.clone(),
            expected_pubkey_hash: pk_hash,
            expected_nonce: nonce,
            current_time_secs: now + 1,
        };
        let v = hub.verify(&ev).expect("valid dev mock");
        assert_eq!(v.measurement, measurement);

        let mut bad = raw;
        let idx = bad.len() - 1;
        bad[idx] ^= 0x01;
        assert!(hub
            .verify(&AttestationEvidence {
                raw_document: bad,
                ..ev
            })
            .is_err());
    }
}
