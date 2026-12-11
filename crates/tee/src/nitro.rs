//! AWS Nitro Enclaves Attestation Verifier (`COSE_Sign1` + CBOR + X.509 P-384 chain).
//!
//! Performs real cryptographic verification:
//! 1. Decodes `COSE_Sign1` and verifies algorithm header is `ES384` (ECDSA P-384 + SHA-384).
//! 2. Decodes CBOR `NitroAttestationDocument` (`module_id`, `digest`, `timestamp`, `pcrs`, `certificate`, `cabundle`, `public_key`, `user_data`, `nonce`).
//! 3. Verifies the X.509 certificate chain (`certificate` -> `cabundle` reversed -> pinned AWS Nitro Root CA).
//! 4. Verifies the `COSE_Sign1` ES384 signature against the verified leaf certificate's P-384 public key.
//! 5. Enforces PCR0 presence, nonce match, and `public_key` / `user_data` binding to `expected_pubkey_hash`.

use crate::{verify_p384_cert_chain, AttestationEvidence, TeeError, TeeVendor, TeeVerifier, VerifiedAttestation};
use coset::{iana, CborSerializable, CoseSign1};
use p384::ecdsa::{signature::Verifier, Signature};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// AWS Nitro Enclave CBOR Attestation Document payload (per AWS Nitro specification).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NitroAttestationDocument {
    pub module_id: String,
    pub digest: String,
    /// Milliseconds since Unix epoch.
    pub timestamp: u64,
    /// Map of PCR index -> 48-byte SHA-384 measurement.
    pub pcrs: BTreeMap<u32, serde_bytes_vec::ByteBuf>,
    /// Leaf X.509 DER certificate.
    pub certificate: serde_bytes_vec::ByteBuf,
    /// CA bundle ordered from root to intermediate (per AWS Nitro spec).
    pub cabundle: Vec<serde_bytes_vec::ByteBuf>,
    /// Optional enclave public key / pubkey hash bound by hardware.
    #[serde(default)]
    pub public_key: Option<serde_bytes_vec::ByteBuf>,
    /// Optional user data bound by hardware.
    #[serde(default)]
    pub user_data: Option<serde_bytes_vec::ByteBuf>,
    /// Optional challenge nonce.
    #[serde(default)]
    pub nonce: Option<serde_bytes_vec::ByteBuf>,
}

/// Compact CBOR byte-string wrapper so `ciborium` encodes/decodes `Vec<u8>` as CBOR bytes (major type 2).
pub mod serde_bytes_vec {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ByteBuf(pub Vec<u8>);

    impl From<Vec<u8>> for ByteBuf {
        fn from(v: Vec<u8>) -> Self {
            Self(v)
        }
    }

    impl Serialize for ByteBuf {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_bytes(&self.0)
        }
    }

    impl<'de> Deserialize<'de> for ByteBuf {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct BytesVisitor;
            impl<'de> serde::de::Visitor<'de> for BytesVisitor {
                type Value = Vec<u8>;
                fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                    f.write_str("CBOR byte string")
                }
                fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                    Ok(v.to_vec())
                }
                fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                    Ok(v)
                }
            }
            deserializer.deserialize_byte_buf(BytesVisitor).map(ByteBuf)
        }
    }
}

/// Production AWS Nitro Enclaves verifier pinned to an AWS Nitro Root CA DER certificate.
#[derive(Debug, Clone)]
pub struct AwsNitroVerifier {
    pinned_root_ca_der: Vec<u8>,
}

impl AwsNitroVerifier {
    pub fn new(pinned_root_ca_der: Vec<u8>) -> Self {
        Self { pinned_root_ca_der }
    }
}

impl TeeVerifier for AwsNitroVerifier {
    fn vendor(&self) -> TeeVendor {
        TeeVendor::AwsNitro
    }

    fn verify(&self, evidence: &AttestationEvidence) -> Result<VerifiedAttestation, TeeError> {
        if evidence.vendor != TeeVendor::AwsNitro {
            return Err(TeeError::UnsupportedVendor(evidence.vendor));
        }

        // 1. Parse COSE_Sign1 envelope
        let cose = CoseSign1::from_slice(&evidence.raw_document)
            .map_err(|e| TeeError::MalformedDocument(format!("invalid COSE_Sign1: {e}")))?;

        // Enforce ES384 protected header
        let expected_alg = coset::RegisteredLabelWithPrivate::Assigned(iana::Algorithm::ES384);
        if cose.protected.header.alg.as_ref() != Some(&expected_alg) {
            return Err(TeeError::InvalidSignature(
                "AWS Nitro COSE_Sign1 must use ES384".into(),
            ));
        }

        let payload_bytes = cose
            .payload
            .as_deref()
            .ok_or_else(|| TeeError::MalformedDocument("missing COSE payload".into()))?;

        // 2. Decode CBOR Nitro attestation document
        let doc: NitroAttestationDocument = ciborium::from_reader(payload_bytes)
            .map_err(|e| TeeError::MalformedDocument(format!("invalid Nitro CBOR: {e}")))?;

        if doc.digest != "SHA384" {
            return Err(TeeError::MalformedDocument(format!(
                "unsupported Nitro digest '{}', expected SHA384",
                doc.digest
            )));
        }

        let pcr0 = doc
            .pcrs
            .get(&0)
            .ok_or_else(|| TeeError::MalformedDocument("missing PCR0".into()))?;
        if pcr0.0.len() != 48 {
            return Err(TeeError::MalformedDocument(format!(
                "invalid PCR0 length {}, expected 48",
                pcr0.0.len()
            )));
        }

        // 3. Verify X.509 P-384 cert chain against pinned AWS Nitro Root CA
        // AWS Nitro `cabundle` is ordered [root, inter1, ..., interN]; reverse to walk leaf -> interN -> root.
        let chain_leaf_to_root: Vec<Vec<u8>> =
            doc.cabundle.iter().rev().map(|b| b.0.clone()).collect();
        let leaf_vk = verify_p384_cert_chain(
            &doc.certificate.0,
            &chain_leaf_to_root,
            &self.pinned_root_ca_der,
        )?;

        // 4. Verify COSE_Sign1 ES384 signature (raw 96-byte R || S per RFC 8152)
        cose.verify_signature(&[], |sig_bytes, tbs_data| {
            let sig = Signature::from_slice(sig_bytes)
                .map_err(|e| TeeError::InvalidSignature(format!("invalid ES384 sig: {e}")))?;
            leaf_vk
                .verify(tbs_data, &sig)
                .map_err(|_| TeeError::InvalidSignature("COSE_Sign1 ES384 verify failed".into()))
        })?;

        // 5. Verify challenge nonce
        let doc_nonce = doc
            .nonce
            .as_ref()
            .ok_or(TeeError::NonceMismatch)?;
        if doc_nonce.0.as_slice() != evidence.expected_nonce.as_slice() {
            return Err(TeeError::NonceMismatch);
        }

        // 6. Verify enclave public key binding (either `public_key` or `user_data` carries the 32-byte pubkey hash)
        let pk_bound = doc
            .public_key
            .as_ref()
            .is_some_and(|pk| pk.0.as_slice() == evidence.expected_pubkey_hash.as_slice())
            || doc
                .user_data
                .as_ref()
                .is_some_and(|ud| ud.0.as_slice() == evidence.expected_pubkey_hash.as_slice());
        if !pk_bound {
            return Err(TeeError::PubkeyBindingMismatch);
        }

        Ok(VerifiedAttestation {
            vendor: TeeVendor::AwsNitro,
            measurement: pcr0.0.clone(),
            agent_pubkey_hash: evidence.expected_pubkey_hash,
            nonce: evidence.expected_nonce,
            attested_at_secs: doc.timestamp / 1_000,
            tcb_version: 1,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_pki::build_p384_cert;
    use crate::{GovernanceTeePolicy, TeeAttestationHub};
    use coset::{CoseSign1Builder, HeaderBuilder};
    use p384::ecdsa::{signature::Signer, Signature, SigningKey};
    use rand_core::OsRng;

    fn build_signed_nitro_doc(
        root_sk: &SigningKey,
        root_der: &[u8],
        pcr0: [u8; 48],
        pubkey_hash: [u8; 32],
        nonce: [u8; 32],
        timestamp_ms: u64,
    ) -> Vec<u8> {
        let leaf_sk = SigningKey::random(&mut OsRng);
        let leaf_der = build_p384_cert(
            "nitro-enclave-leaf",
            "aws-nitro-root-ca",
            leaf_sk.verifying_key(),
            root_sk,
            2,
            false,
        );

        let mut pcrs = BTreeMap::new();
        pcrs.insert(0, serde_bytes_vec::ByteBuf(pcr0.to_vec()));

        let doc = NitroAttestationDocument {
            module_id: "i-0123456789abcdef0-enc01".into(),
            digest: "SHA384".into(),
            timestamp: timestamp_ms,
            pcrs,
            certificate: serde_bytes_vec::ByteBuf(leaf_der),
            cabundle: vec![serde_bytes_vec::ByteBuf(root_der.to_vec())],
            public_key: Some(serde_bytes_vec::ByteBuf(pubkey_hash.to_vec())),
            user_data: None,
            nonce: Some(serde_bytes_vec::ByteBuf(nonce.to_vec())),
        };

        let mut payload = Vec::new();
        ciborium::into_writer(&doc, &mut payload).unwrap();

        let protected = HeaderBuilder::new().algorithm(iana::Algorithm::ES384).build();
        let cose = CoseSign1Builder::new()
            .protected(protected)
            .payload(payload)
            .create_signature(&[], |tbs| {
                let sig: Signature = leaf_sk.sign(tbs);
                sig.to_bytes().to_vec()
            })
            .build();

        cose.to_vec().unwrap()
    }

    #[test]
    fn aws_nitro_real_cose_p384_verification_and_quarantine() {
        let root_sk = SigningKey::random(&mut OsRng);
        let root_der = build_p384_cert(
            "aws-nitro-root-ca",
            "aws-nitro-root-ca",
            root_sk.verifying_key(),
            &root_sk,
            1,
            true,
        );

        let pcr0 = [0xABu8; 48];
        let pk_hash = [0x11u8; 32];
        let nonce = [0x22u8; 32];
        let now = 1_750_000_000u64;

        let raw = build_signed_nitro_doc(&root_sk, &root_der, pcr0, pk_hash, nonce, now * 1000);

        let mut policy = GovernanceTeePolicy::default();
        policy.allow_measurement(TeeVendor::AwsNitro, pcr0.to_vec());

        let mut hub = TeeAttestationHub::new(policy);
        hub.register_verifier(Box::new(AwsNitroVerifier::new(root_der.clone())));

        let ev = AttestationEvidence {
            vendor: TeeVendor::AwsNitro,
            raw_document: raw.clone(),
            expected_pubkey_hash: pk_hash,
            expected_nonce: nonce,
            current_time_secs: now + 5,
        };

        let verified = hub.verify(&ev).expect("valid Nitro COSE_Sign1 must verify");
        assert_eq!(verified.measurement, pcr0);
        assert_eq!(verified.agent_pubkey_hash, pk_hash);

        // Wrong root CA must fail
        let fake_root_sk = SigningKey::random(&mut OsRng);
        let fake_root_der = build_p384_cert(
            "fake-root",
            "fake-root",
            fake_root_sk.verifying_key(),
            &fake_root_sk,
            99,
            true,
        );
        let bad_verifier = AwsNitroVerifier::new(fake_root_der);
        assert!(matches!(
            bad_verifier.verify(&ev),
            Err(TeeError::CertChainInvalid(_))
        ));

        // Tampered COSE signature must fail
        let mut tampered = raw;
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        let bad_ev = AttestationEvidence {
            raw_document: tampered,
            ..ev.clone()
        };
        assert!(hub.verify(&bad_ev).is_err());

        // Vendor Quarantine Switch immediately blocks Nitro without panicking
        hub.policy.quarantine_vendor(TeeVendor::AwsNitro);
        assert_eq!(
            hub.verify(&ev),
            Err(TeeError::VendorQuarantined(TeeVendor::AwsNitro))
        );
    }
}
