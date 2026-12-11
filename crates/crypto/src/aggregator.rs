//! Block signature batch verification & STARK-ready aggregation interface.
//!
//! Phase 1 executes **full real `ML-DSA-87` verification** on every item in the batch — zero
//! pass-through shortcuts — while producing a deterministic transcript commitment so Phase 2
//! STARK proof aggregation plugs in cleanly behind `SignatureAggregator`.

use crate::signature::{
    verify_signature, PublicKey, Signature, SignatureAlgorithm, DEFAULT_CONTEXT,
};
use crate::{sha3_256, sha3_256_domain, CryptoError, Hash32};
use serde::{Deserialize, Serialize};

/// Single signed item inside a block batch.
#[derive(Debug, Clone)]
pub struct BatchItem<'a> {
    pub public_key: &'a PublicKey,
    pub message: &'a [u8],
    pub signature: &'a Signature,
}

/// Aggregated block signature bundle.
///
/// In Phase 1, `signatures` carries the full ML-DSA-87 signatures alongside `batch_commitment`.
/// In Phase 2, a STARK proof replaces `signatures` while keeping `batch_commitment` identical.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AggregatedBatch {
    pub scheme: String,
    pub count: u32,
    pub batch_commitment: Hash32,
    pub proof_bytes: Vec<u8>,
    pub signatures: Vec<Signature>,
}

/// Trait abstracting block-level signature aggregation and batch verification.
pub trait SignatureAggregator: Send + Sync {
    fn scheme_name(&self) -> &'static str;

    /// Verify every signature in `items` and produce an `AggregatedBatch`.
    fn aggregate_and_verify(&self, items: &[BatchItem<'_>]) -> Result<AggregatedBatch, CryptoError>;

    /// Verify an `AggregatedBatch` against the corresponding `(public_key, message)` pairs.
    fn verify_aggregated(
        &self,
        batch: &AggregatedBatch,
        public_keys_and_messages: &[(&PublicKey, &[u8])],
    ) -> Result<(), CryptoError>;
}

/// Deterministic SHA3-256 commitment over all `(pk, message_hash)` pairs in a batch.
pub fn compute_batch_commitment(public_keys_and_messages: &[(&PublicKey, &[u8])]) -> Hash32 {
    let mut running = sha3_256_domain(b"AGENTCHAIN_BATCH_INIT_V1", &[]);
    for (idx, (pk, msg)) in public_keys_and_messages.iter().enumerate() {
        let msg_hash = sha3_256(msg);
        let idx_bytes = (idx as u32).to_be_bytes();
        let algo = [pk.algorithm.tag()];
        running = sha3_256_domain(
            b"AGENTCHAIN_BATCH_STEP_V1",
            &[&running, &idx_bytes, &algo, &pk.bytes, &msg_hash],
        );
    }
    running
}

/// Phase 1 production aggregator: enforces real `ML-DSA-87` verification for every item.
#[derive(Debug, Default, Clone, Copy)]
pub struct Phase1MlDsaAggregator;

impl SignatureAggregator for Phase1MlDsaAggregator {
    fn scheme_name(&self) -> &'static str {
        "ml-dsa-87-full-batch-v1"
    }

    fn aggregate_and_verify(&self, items: &[BatchItem<'_>]) -> Result<AggregatedBatch, CryptoError> {
        let mut pairs = Vec::with_capacity(items.len());
        let mut signatures = Vec::with_capacity(items.len());

        for (index, item) in items.iter().enumerate() {
            if item.public_key.algorithm != SignatureAlgorithm::MlDsa87 {
                return Err(CryptoError::BatchVerificationFailed {
                    index,
                    reason: format!(
                        "hot L1 batch requires MlDsa87, found {:?}",
                        item.public_key.algorithm
                    ),
                });
            }
            verify_signature(item.public_key, item.message, item.signature, DEFAULT_CONTEXT)
                .map_err(|e| CryptoError::BatchVerificationFailed {
                    index,
                    reason: e.to_string(),
                })?;
            pairs.push((item.public_key, item.message));
            signatures.push(item.signature.clone());
        }

        let batch_commitment = compute_batch_commitment(&pairs);
        Ok(AggregatedBatch {
            scheme: self.scheme_name().to_string(),
            count: items.len() as u32,
            batch_commitment,
            proof_bytes: Vec::new(),
            signatures,
        })
    }

    fn verify_aggregated(
        &self,
        batch: &AggregatedBatch,
        public_keys_and_messages: &[(&PublicKey, &[u8])],
    ) -> Result<(), CryptoError> {
        if batch.scheme != self.scheme_name() {
            return Err(CryptoError::BatchVerificationFailed {
                index: 0,
                reason: format!("unexpected scheme '{}'", batch.scheme),
            });
        }
        if batch.count as usize != public_keys_and_messages.len()
            || batch.signatures.len() != public_keys_and_messages.len()
        {
            return Err(CryptoError::BatchVerificationFailed {
                index: 0,
                reason: "batch count/signature mismatch".into(),
            });
        }

        let expected_commitment = compute_batch_commitment(public_keys_and_messages);
        if expected_commitment != batch.batch_commitment {
            return Err(CryptoError::BatchVerificationFailed {
                index: 0,
                reason: "batch commitment mismatch".into(),
            });
        }

        for (index, ((pk, msg), sig)) in public_keys_and_messages
            .iter()
            .zip(batch.signatures.iter())
            .enumerate()
        {
            if pk.algorithm != SignatureAlgorithm::MlDsa87 {
                return Err(CryptoError::BatchVerificationFailed {
                    index,
                    reason: "hot L1 batch requires MlDsa87".into(),
                });
            }
            verify_signature(pk, msg, sig, DEFAULT_CONTEXT).map_err(|e| {
                CryptoError::BatchVerificationFailed {
                    index,
                    reason: e.to_string(),
                }
            })?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signature::{MlDsa87Scheme, SignatureScheme};

    #[test]
    fn phase1_aggregator_verifies_real_batch_and_catches_single_bad_sig() {
        let scheme = MlDsa87Scheme;
        let kps: Vec<_> = (0..4).map(|_| scheme.generate_keypair().unwrap()).collect();
        let msgs: Vec<Vec<u8>> = (0..4).map(|i| format!("tx-payload-{i}").into_bytes()).collect();
        let sigs: Vec<_> = kps
            .iter()
            .zip(msgs.iter())
            .map(|(kp, m)| scheme.sign(&kp.secret, m, DEFAULT_CONTEXT).unwrap())
            .collect();

        let items: Vec<_> = (0..4)
            .map(|i| BatchItem {
                public_key: &kps[i].public,
                message: &msgs[i],
                signature: &sigs[i],
            })
            .collect();

        let aggregator = Phase1MlDsaAggregator;
        let batch = aggregator.aggregate_and_verify(&items).expect("batch valid");

        let pairs: Vec<_> = (0..4).map(|i| (&kps[i].public, msgs[i].as_slice())).collect();
        aggregator.verify_aggregated(&batch, &pairs).expect("verify aggregated");

        // Corrupt 3rd signature -> must fail at index 2
        let mut bad_batch = batch.clone();
        bad_batch.signatures[2].bytes[0] ^= 0x80;
        let err = aggregator.verify_aggregated(&bad_batch, &pairs).unwrap_err();
        assert!(matches!(err, CryptoError::BatchVerificationFailed { index: 2, .. }));
    }
}
