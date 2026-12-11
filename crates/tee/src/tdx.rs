//! Intel TDX DCAP Quote v4 Verifier (ECDSA P-256 + PCK X.509 cert chain + TCB floor).
//!
//! Verifies real Intel TDX DCAP Quote v4 cryptographic structure:
//! 1. Header (`version == 4`, `attestation_key_type == 2` ECDSA-256, `tee_type == 0x0000_0081` TDX).
//! 2. TD Quote Body (584 bytes): extracts `tee_tcb_svn`, `mrtd` (48 bytes), `td_attributes` (rejects debug bit 0), and `report_data` (64 bytes).
//! 3. PCK X.509 P-256 certificate chain verified against pinned Intel Root CA.
//! 4. QE Report verified under PCK leaf key + `qe_report.report_data[..32] == SHA-256(attestation_pub_key || qe_auth_data)`.
//! 5. Quote signature (`Header || TD Body`) verified under the QE-attested ECDSA P-256 key.

use crate::{
    expected_report_data_64, verify_p256_cert_chain, AttestationEvidence, TeeError, TeeVendor,
    TeeVerifier, VerifiedAttestation,
};
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use p256::EncodedPoint;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Intel TDX TEE type constant in Quote v4 header.
pub const TDX_TEE_TYPE: u32 = 0x0000_0081;
/// Quote header length in bytes (v4).
pub const QUOTE_HEADER_LEN: usize = 48;
/// TDX TD10 Quote Body length in bytes (v4).
pub const TD_QUOTE_BODY_LEN: usize = 584;
/// SGX Enclave Report (QE Report) length in bytes.
pub const QE_REPORT_LEN: usize = 384;

/// Serialized Intel TDX DCAP Quote v4 attestation bundle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TdxQuoteBundle {
    /// 48-byte DCAP Quote v4 header.
    pub header: Vec<u8>,
    /// 584-byte TDX Quote Body v4.
    pub td_body: Vec<u8>,
    /// 64-byte raw ECDSA P-256 signature (`r || s`) over `header || td_body`.
    pub quote_signature: Vec<u8>,
    /// 64-byte raw uncompressed P-256 attestation public key (`x || y`).
    pub attestation_pub_key: Vec<u8>,
    /// 384-byte Quoting Enclave (QE) report body.
    pub qe_report: Vec<u8>,
    /// 64-byte raw ECDSA P-256 signature (`r || s`) over `qe_report` signed by PCK leaf cert.
    pub qe_report_signature: Vec<u8>,
    /// QE authentication data included in `SHA-256(attestation_pub_key || qe_auth_data)`.
    pub qe_auth_data: Vec<u8>,
    /// PCK leaf certificate (DER).
    pub pck_leaf_der: Vec<u8>,
    /// PCK intermediate CA chain (DER, ordered intermediate -> root).
    pub pck_chain_ders: Vec<Vec<u8>>,
    /// Attestation creation timestamp (Unix seconds).
    pub attested_at_secs: u64,
}

/// Production Intel TDX DCAP verifier pinned to an Intel SGX/TDX Root CA DER cert.
#[derive(Debug, Clone)]
pub struct IntelTdxVerifier {
    pinned_root_ca_der: Vec<u8>,
}

impl IntelTdxVerifier {
    pub fn new(pinned_root_ca_der: Vec<u8>) -> Self {
        Self { pinned_root_ca_der }
    }
}

fn p256_vk_from_raw_xy(xy: &[u8]) -> Result<VerifyingKey, TeeError> {
    if xy.len() != 64 {
        return Err(TeeError::MalformedDocument(format!(
            "expected 64-byte P-256 X||Y key, got {}",
            xy.len()
        )));
    }
    let mut sec1 = [0u8; 65];
    sec1[0] = 0x04;
    sec1[1..65].copy_from_slice(xy);
    let point = EncodedPoint::from_bytes(sec1)
        .map_err(|e| TeeError::MalformedDocument(format!("invalid P-256 point: {e}")))?;
    VerifyingKey::from_encoded_point(&point)
        .map_err(|e| TeeError::MalformedDocument(format!("invalid P-256 verifying key: {e}")))
}

impl TeeVerifier for IntelTdxVerifier {
    fn vendor(&self) -> TeeVendor {
        TeeVendor::IntelTdx
    }

    fn verify(&self, evidence: &AttestationEvidence) -> Result<VerifiedAttestation, TeeError> {
        if evidence.vendor != TeeVendor::IntelTdx {
            return Err(TeeError::UnsupportedVendor(evidence.vendor));
        }

        let bundle: TdxQuoteBundle = ciborium::from_reader(evidence.raw_document.as_slice())
            .map_err(|e| TeeError::MalformedDocument(format!("invalid TDX bundle: {e}")))?;

        // 1. Validate Quote v4 Header
        if bundle.header.len() != QUOTE_HEADER_LEN || bundle.td_body.len() != TD_QUOTE_BODY_LEN {
            return Err(TeeError::MalformedDocument(
                "invalid TDX Quote v4 header or TD body length".into(),
            ));
        }
        let version = u16::from_le_bytes([bundle.header[0], bundle.header[1]]);
        let att_key_type = u16::from_le_bytes([bundle.header[2], bundle.header[3]]);
        let tee_type = u32::from_le_bytes(bundle.header[4..8].try_into().unwrap());
        if version != 4 || att_key_type != 2 || tee_type != TDX_TEE_TYPE {
            return Err(TeeError::MalformedDocument(format!(
                "unsupported TDX header: version={version}, key_type={att_key_type}, tee_type={tee_type:#x}"
            )));
        }

        // 2. Reject debug TDs (TD attributes byte at offset 120 in TD Quote Body v4; bit 0 = DEBUG)
        let td_attributes = u64::from_le_bytes(bundle.td_body[120..128].try_into().unwrap());
        if (td_attributes & 0x01) != 0 {
            return Err(TeeError::DebugEnclaveForbidden);
        }

        // Extract TCB SVN (first 8 bytes interpreted as little-endian u64 floor) & MRTD (offset 136..184)
        let tcb_version = u64::from_le_bytes(bundle.td_body[0..8].try_into().unwrap());
        let mrtd = bundle.td_body[136..184].to_vec();
        let report_data = &bundle.td_body[520..584];

        // 3. Verify PCK X.509 P-256 certificate chain against pinned Intel Root CA
        let pck_vk = verify_p256_cert_chain(
            &bundle.pck_leaf_der,
            &bundle.pck_chain_ders,
            &self.pinned_root_ca_der,
        )?;

        // 4. Verify QE Report signed by PCK leaf key
        if bundle.qe_report.len() != QE_REPORT_LEN {
            return Err(TeeError::MalformedDocument("invalid QE report length".into()));
        }
        let qe_sig = Signature::from_slice(&bundle.qe_report_signature)
            .map_err(|e| TeeError::InvalidSignature(format!("invalid QE sig: {e}")))?;
        pck_vk
            .verify(&bundle.qe_report, &qe_sig)
            .map_err(|_| TeeError::InvalidSignature("TDX QE report signature invalid".into()))?;

        // Verify QE Report binds attestation_pub_key || qe_auth_data inside qe_report.report_data[0..32] (offset 320..352)
        let mut qe_hasher = Sha256::new();
        qe_hasher.update(&bundle.attestation_pub_key);
        qe_hasher.update(&bundle.qe_auth_data);
        let expected_qe_binding: [u8; 32] = qe_hasher.finalize().into();
        if &bundle.qe_report[320..352] != expected_qe_binding.as_slice() {
            return Err(TeeError::InvalidSignature(
                "TDX QE report does not bind attestation public key".into(),
            ));
        }

        // 5. Verify Quote signature over Header || TD Body using the QE-attested ECDSA P-256 key
        let att_vk = p256_vk_from_raw_xy(&bundle.attestation_pub_key)?;
        let quote_sig = Signature::from_slice(&bundle.quote_signature)
            .map_err(|e| TeeError::InvalidSignature(format!("invalid TDX quote sig: {e}")))?;
        let mut signed_quote_data = Vec::with_capacity(QUOTE_HEADER_LEN + TD_QUOTE_BODY_LEN);
        signed_quote_data.extend_from_slice(&bundle.header);
        signed_quote_data.extend_from_slice(&bundle.td_body);
        att_vk
            .verify(&signed_quote_data, &quote_sig)
            .map_err(|_| TeeError::InvalidSignature("TDX quote signature invalid".into()))?;

        // 6. Verify report_data binds expected_pubkey_hash || expected_nonce
        let expected_rd = expected_report_data_64(&evidence.expected_pubkey_hash, &evidence.expected_nonce);
        if &report_data[..32] != &expected_rd[..32] {
            return Err(TeeError::PubkeyBindingMismatch);
        }
        if &report_data[32..64] != &expected_rd[32..64] {
            return Err(TeeError::NonceMismatch);
        }

        Ok(VerifiedAttestation {
            vendor: TeeVendor::IntelTdx,
            measurement: mrtd,
            agent_pubkey_hash: evidence.expected_pubkey_hash,
            nonce: evidence.expected_nonce,
            attested_at_secs: bundle.attested_at_secs,
            tcb_version,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_pki::build_p256_cert;
    use crate::{GovernanceTeePolicy, TeeAttestationHub};
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};
    use rand_core::OsRng;

    fn build_tdx_bundle(
        root_sk: &SigningKey,
        root_der: &[u8],
        mrtd: [u8; 48],
        tcb_version: u64,
        debug_flag: bool,
        pubkey_hash: [u8; 32],
        nonce: [u8; 32],
        now: u64,
    ) -> Vec<u8> {
        let pck_sk = SigningKey::random(&mut OsRng);
        let pck_der = build_p256_cert(
            "intel-pck-leaf",
            "intel-tdx-root-ca",
            pck_sk.verifying_key(),
            root_sk,
            10,
            false,
        );

        let att_sk = SigningKey::random(&mut OsRng);
        let att_point = att_sk.verifying_key().to_encoded_point(false);
        let att_xy = att_point.as_bytes()[1..65].to_vec();
        let qe_auth_data = b"agentchain-tdx-qe".to_vec();

        // Build QE Report binding SHA-256(att_xy || qe_auth_data) at offset 320..352
        let mut qe_report = vec![0u8; QE_REPORT_LEN];
        let mut h = Sha256::new();
        h.update(&att_xy);
        h.update(&qe_auth_data);
        let binding: [u8; 32] = h.finalize().into();
        qe_report[320..352].copy_from_slice(&binding);
        let qe_sig: Signature = pck_sk.sign(&qe_report);

        // Build Quote v4 header
        let mut header = vec![0u8; QUOTE_HEADER_LEN];
        header[0..2].copy_from_slice(&4u16.to_le_bytes());
        header[2..4].copy_from_slice(&2u16.to_le_bytes());
        header[4..8].copy_from_slice(&TDX_TEE_TYPE.to_le_bytes());

        // Build TD Quote Body v4
        let mut td_body = vec![0u8; TD_QUOTE_BODY_LEN];
        td_body[0..8].copy_from_slice(&tcb_version.to_le_bytes());
        if debug_flag {
            td_body[120..128].copy_from_slice(&1u64.to_le_bytes());
        }
        td_body[136..184].copy_from_slice(&mrtd);
        let rd = expected_report_data_64(&pubkey_hash, &nonce);
        td_body[520..584].copy_from_slice(&rd);

        let mut tbs = Vec::new();
        tbs.extend_from_slice(&header);
        tbs.extend_from_slice(&td_body);
        let quote_sig: Signature = att_sk.sign(&tbs);

        let bundle = TdxQuoteBundle {
            header,
            td_body,
            quote_signature: quote_sig.to_bytes().to_vec(),
            attestation_pub_key: att_xy,
            qe_report,
            qe_report_signature: qe_sig.to_bytes().to_vec(),
            qe_auth_data,
            pck_leaf_der: pck_der,
            pck_chain_ders: vec![root_der.to_vec()],
            attested_at_secs: now,
        };
        let mut out = Vec::new();
        ciborium::into_writer(&bundle, &mut out).unwrap();
        out
    }

    #[test]
    fn intel_tdx_quote_v4_verifies_and_enforces_tcb_and_debug_guards() {
        let root_sk = SigningKey::random(&mut OsRng);
        let root_der = build_p256_cert(
            "intel-tdx-root-ca",
            "intel-tdx-root-ca",
            root_sk.verifying_key(),
            &root_sk,
            1,
            true,
        );
        let mrtd = [0xCDu8; 48];
        let pk_hash = [0x33u8; 32];
        let nonce = [0x44u8; 32];
        let now = 1_750_000_000u64;

        let mut policy = GovernanceTeePolicy::default();
        policy.set_min_tcb_version(TeeVendor::IntelTdx, 5);
        policy.allow_measurement(TeeVendor::IntelTdx, mrtd.to_vec());

        let mut hub = TeeAttestationHub::new(policy);
        hub.register_verifier(Box::new(IntelTdxVerifier::new(root_der.clone())));

        let good_raw = build_tdx_bundle(&root_sk, &root_der, mrtd, 7, false, pk_hash, nonce, now);
        let ev = AttestationEvidence {
            vendor: TeeVendor::IntelTdx,
            raw_document: good_raw,
            expected_pubkey_hash: pk_hash,
            expected_nonce: nonce,
            current_time_secs: now + 10,
        };
        let verified = hub.verify(&ev).expect("valid TDX quote");
        assert_eq!(verified.tcb_version, 7);
        assert_eq!(verified.measurement, mrtd);

        // Debug TD must be rejected
        let debug_raw = build_tdx_bundle(&root_sk, &root_der, mrtd, 7, true, pk_hash, nonce, now);
        assert_eq!(
            hub.verify(&AttestationEvidence { raw_document: debug_raw, ..ev.clone() }),
            Err(TeeError::DebugEnclaveForbidden)
        );

        // Low TCB must be rejected by collateral floor
        let old_tcb_raw = build_tdx_bundle(&root_sk, &root_der, mrtd, 3, false, pk_hash, nonce, now);
        assert!(matches!(
            hub.verify(&AttestationEvidence { raw_document: old_tcb_raw, ..ev }),
            Err(TeeError::TcbVersionTooLow { actual: 3, minimum: 5, .. })
        ));
    }
}
