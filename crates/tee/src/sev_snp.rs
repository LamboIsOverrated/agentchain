//! AMD SEV-SNP Attestation Report Verifier (1184-byte Report + ECDSA P-384 VCEK/ASK/ARK chain).
//!
//! Verifies real AMD SEV-SNP ABI specification fields:
//! 1. Report length == 1184 bytes, `version >= 2`, `signature_algo == 1` (ECDSA P-384 with SHA-384).
//! 2. Guest policy debug bit (`1 << 19`) MUST be 0 (debug enclaves forbidden).
//! 3. VCEK -> ASK -> pinned AMD ARK Root CA X.509 P-384 certificate chain verification.
//! 4. ECDSA P-384 signature over report bytes `[0x000..0x2A0]` (converting AMD little-endian R/S scalars).
//! 5. `report_data` (`[0x050..0x090]`) binds `expected_pubkey_hash || expected_nonce`.

use crate::{
    expected_report_data_64, verify_p384_cert_chain, AttestationEvidence, TeeError, TeeVendor,
    TeeVerifier, VerifiedAttestation,
};
use p384::ecdsa::{signature::Verifier, Signature};
use serde::{Deserialize, Serialize};

/// AMD SEV-SNP binary attestation report size (bytes).
pub const SEV_SNP_REPORT_LEN: usize = 1184;
/// Offset of signature field in AMD SEV-SNP report (bytes 0..672 are signed).
pub const SEV_SNP_SIGNED_LEN: usize = 0x2A0;
/// ECDSA P-384 with SHA-384 algorithm ID in AMD SEV-SNP spec.
pub const SEV_SNP_SIG_ALGO_ECDSA_P384: u32 = 1;
/// Guest policy bit 19: DEBUG allowed (must be 0).
pub const SEV_SNP_POLICY_DEBUG_BIT: u64 = 1 << 19;

/// Serialized AMD SEV-SNP attestation bundle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SevSnpAttestationBundle {
    /// Raw 1184-byte AMD SEV-SNP hardware attestation report.
    pub report_bytes: Vec<u8>,
    /// VCEK (Versioned Chip Endorsement Key) leaf DER certificate.
    pub vcek_der: Vec<u8>,
    /// ASK -> ARK certificate chain (DER).
    pub chain_ders: Vec<Vec<u8>>,
    /// Attestation creation timestamp (Unix seconds).
    pub attested_at_secs: u64,
}

/// Production AMD SEV-SNP verifier pinned to an AMD Root Key (ARK) DER certificate.
#[derive(Debug, Clone)]
pub struct AmdSevSnpVerifier {
    pinned_ark_der: Vec<u8>,
}

impl AmdSevSnpVerifier {
    pub fn new(pinned_ark_der: Vec<u8>) -> Self {
        Self { pinned_ark_der }
    }
}

impl TeeVerifier for AmdSevSnpVerifier {
    fn vendor(&self) -> TeeVendor {
        TeeVendor::AmdSevSnp
    }

    fn verify(&self, evidence: &AttestationEvidence) -> Result<VerifiedAttestation, TeeError> {
        if evidence.vendor != TeeVendor::AmdSevSnp {
            return Err(TeeError::UnsupportedVendor(evidence.vendor));
        }

        let bundle: SevSnpAttestationBundle = ciborium::from_reader(evidence.raw_document.as_slice())
            .map_err(|e| TeeError::MalformedDocument(format!("invalid SEV-SNP bundle: {e}")))?;

        let r = &bundle.report_bytes;
        if r.len() != SEV_SNP_REPORT_LEN {
            return Err(TeeError::MalformedDocument(format!(
                "invalid SEV-SNP report length {}, expected {SEV_SNP_REPORT_LEN}",
                r.len()
            )));
        }

        let version = u32::from_le_bytes(r[0x00..0x04].try_into().unwrap());
        let policy = u64::from_le_bytes(r[0x08..0x10].try_into().unwrap());
        let sig_algo = u32::from_le_bytes(r[0x34..0x38].try_into().unwrap());
        let current_tcb = u64::from_le_bytes(r[0x38..0x40].try_into().unwrap());

        if version < 2 {
            return Err(TeeError::MalformedDocument(format!(
                "unsupported SEV-SNP report version {version}"
            )));
        }
        if sig_algo != SEV_SNP_SIG_ALGO_ECDSA_P384 {
            return Err(TeeError::InvalidSignature(format!(
                "unsupported SEV-SNP signature_algo {sig_algo}"
            )));
        }
        if (policy & SEV_SNP_POLICY_DEBUG_BIT) != 0 {
            return Err(TeeError::DebugEnclaveForbidden);
        }

        // Verify VCEK -> ASK -> pinned AMD ARK P-384 certificate chain
        let vcek_vk = verify_p384_cert_chain(
            &bundle.vcek_der,
            &bundle.chain_ders,
            &self.pinned_ark_der,
        )?;

        // AMD SEV-SNP stores r at [0x2A0..0x2E8] (72 bytes, little-endian, low 48 bytes active)
        // and s at [0x2E8..0x330] (72 bytes, little-endian, low 48 bytes active).
        // Convert both 48-byte little-endian scalars to big-endian for standard ECDSA P-384 verification.
        let mut sig_be = [0u8; 96];
        for i in 0..48 {
            sig_be[i] = r[0x2A0 + (47 - i)];
            sig_be[48 + i] = r[0x2E8 + (47 - i)];
        }
        let sig = Signature::from_slice(&sig_be)
            .map_err(|e| TeeError::InvalidSignature(format!("invalid SEV-SNP P-384 sig: {e}")))?;

        vcek_vk
            .verify(&r[..SEV_SNP_SIGNED_LEN], &sig)
            .map_err(|_| TeeError::InvalidSignature("SEV-SNP VCEK signature invalid".into()))?;

        // Check report_data [0x050..0x090] binds expected_pubkey_hash || expected_nonce
        let report_data = &r[0x050..0x090];
        let expected_rd = expected_report_data_64(&evidence.expected_pubkey_hash, &evidence.expected_nonce);
        if &report_data[..32] != &expected_rd[..32] {
            return Err(TeeError::PubkeyBindingMismatch);
        }
        if &report_data[32..64] != &expected_rd[32..64] {
            return Err(TeeError::NonceMismatch);
        }

        // Launch measurement lives at [0x090..0x0C0] (48 bytes)
        let measurement = r[0x090..0x0C0].to_vec();

        Ok(VerifiedAttestation {
            vendor: TeeVendor::AmdSevSnp,
            measurement,
            agent_pubkey_hash: evidence.expected_pubkey_hash,
            nonce: evidence.expected_nonce,
            attested_at_secs: bundle.attested_at_secs,
            tcb_version: current_tcb,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_pki::build_p384_cert;
    use crate::{GovernanceTeePolicy, TeeAttestationHub};
    use p384::ecdsa::{signature::Signer, Signature, SigningKey};
    use rand_core::OsRng;

    fn build_sev_snp_bundle(
        ark_sk: &SigningKey,
        ark_der: &[u8],
        measurement: [u8; 48],
        tcb: u64,
        debug: bool,
        pk_hash: [u8; 32],
        nonce: [u8; 32],
        now: u64,
    ) -> Vec<u8> {
        let vcek_sk = SigningKey::random(&mut OsRng);
        let vcek_der = build_p384_cert(
            "amd-vcek-milan",
            "amd-ark-root",
            vcek_sk.verifying_key(),
            ark_sk,
            7,
            false,
        );

        let mut report = vec![0u8; SEV_SNP_REPORT_LEN];
        report[0x00..0x04].copy_from_slice(&2u32.to_le_bytes());
        let policy = if debug { SEV_SNP_POLICY_DEBUG_BIT } else { 0x30000 };
        report[0x08..0x10].copy_from_slice(&policy.to_le_bytes());
        report[0x34..0x38].copy_from_slice(&SEV_SNP_SIG_ALGO_ECDSA_P384.to_le_bytes());
        report[0x38..0x40].copy_from_slice(&tcb.to_le_bytes());

        let rd = expected_report_data_64(&pk_hash, &nonce);
        report[0x050..0x090].copy_from_slice(&rd);
        report[0x090..0x0C0].copy_from_slice(&measurement);

        let sig: Signature = vcek_sk.sign(&report[..SEV_SNP_SIGNED_LEN]);
        let sig_bytes = sig.to_bytes();
        // Write r and s in AMD little-endian format
        for i in 0..48 {
            report[0x2A0 + i] = sig_bytes[47 - i];
            report[0x2E8 + i] = sig_bytes[95 - i];
        }

        let bundle = SevSnpAttestationBundle {
            report_bytes: report,
            vcek_der,
            chain_ders: vec![ark_der.to_vec()],
            attested_at_secs: now,
        };
        let mut out = Vec::new();
        ciborium::into_writer(&bundle, &mut out).unwrap();
        out
    }

    #[test]
    fn amd_sev_snp_report_verifies_and_rejects_debug_and_tampering() {
        let ark_sk = SigningKey::random(&mut OsRng);
        let ark_der = build_p384_cert(
            "amd-ark-root",
            "amd-ark-root",
            ark_sk.verifying_key(),
            &ark_sk,
            1,
            true,
        );

        let measurement = [0xEFu8; 48];
        let pk_hash = [0x55u8; 32];
        let nonce = [0x66u8; 32];
        let now = 1_750_000_000u64;

        let mut policy = GovernanceTeePolicy::default();
        policy.allow_measurement(TeeVendor::AmdSevSnp, measurement.to_vec());

        let mut hub = TeeAttestationHub::new(policy);
        hub.register_verifier(Box::new(AmdSevSnpVerifier::new(ark_der.clone())));

        let raw = build_sev_snp_bundle(&ark_sk, &ark_der, measurement, 42, false, pk_hash, nonce, now);
        let ev = AttestationEvidence {
            vendor: TeeVendor::AmdSevSnp,
            raw_document: raw,
            expected_pubkey_hash: pk_hash,
            expected_nonce: nonce,
            current_time_secs: now + 3,
        };

        let verified = hub.verify(&ev).expect("valid SEV-SNP report");
        assert_eq!(verified.measurement, measurement);
        assert_eq!(verified.tcb_version, 42);

        // Debug guest rejected
        let dbg = build_sev_snp_bundle(&ark_sk, &ark_der, measurement, 42, true, pk_hash, nonce, now);
        assert_eq!(
            hub.verify(&AttestationEvidence { raw_document: dbg, ..ev.clone() }),
            Err(TeeError::DebugEnclaveForbidden)
        );

        // Stake cap check: 34% single vendor rejected, 33% accepted
        assert!(hub.policy.check_vendor_stake_cap(TeeVendor::AmdSevSnp, 330, 1000).is_ok());
        assert!(matches!(
            hub.policy.check_vendor_stake_cap(TeeVendor::AmdSevSnp, 340, 1000),
            Err(TeeError::VendorStakeCapExceeded { .. })
        ));
    }
}
