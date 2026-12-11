//! AgentChain Three-Tier Post-Quantum Cryptography Stack.
//!
//! - **Tier 1 (Cold Root / Governance / Human Delegation Gate):** `SLH-DSA` (FIPS 205)
//! - **Tier 2 (Hot L1 Execution / Consensus / PoUAW):** `ML-DSA-87` (FIPS 204)
//! - **Tier 3 (Off-Chain Comms & Micropayments):** `ML-KEM-1024` (FIPS 203) + `ChaCha20-Poly1305` + `SHA3-256` reverse hash chains
//! - **Batch Verification:** `SignatureAggregator` performing full real `ML-DSA-87` verification in Phase 1.

pub mod aggregator;
pub mod hash_chain;
pub mod kem;
pub mod signature;

use sha3::{Digest, Sha3_256};
use thiserror::Error;

/// 32-byte SHA3-256 digest used across AgentChain.
pub type Hash32 = [u8; 32];

/// 32-byte canonical account / agent address derived via domain-separated SHA3-256.
pub type Address = [u8; 32];

/// Errors produced by cryptographic operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CryptoError {
    #[error("key generation failed: {0}")]
    KeyGenFailed(String),
    #[error("signing failed: {0}")]
    SigningFailed(String),
    #[error("invalid key length: expected {expected}, got {actual}")]
    InvalidKeyLength { expected: usize, actual: usize },
    #[error("invalid signature length: expected {expected}, got {actual}")]
    InvalidSignatureLength { expected: usize, actual: usize },
    #[error("invalid ciphertext length: expected {expected}, got {actual}")]
    InvalidCiphertextLength { expected: usize, actual: usize },
    #[error("malformed public or private key bytes: {0}")]
    MalformedKey(String),
    #[error("signature verification failed")]
    VerificationFailed,
    #[error("algorithm mismatch: expected {expected:?}, got {actual:?}")]
    AlgorithmMismatch {
        expected: signature::SignatureAlgorithm,
        actual: signature::SignatureAlgorithm,
    },
    #[error("encryption failed: {0}")]
    EncryptionFailed(String),
    #[error("decryption failed: authentication tag mismatch or invalid ciphertext")]
    DecryptionFailed,
    #[error("hash chain error: {0}")]
    HashChainError(String),
    #[error("batch verification failed at index {index}: {reason}")]
    BatchVerificationFailed { index: usize, reason: String },
}

/// Compute a `SHA3-256` digest of arbitrary bytes.
#[inline]
pub fn sha3_256(data: &[u8]) -> Hash32 {
    let mut hasher = Sha3_256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Compute a domain-separated `SHA3-256` digest over multiple slices.
pub fn sha3_256_domain(domain: &[u8], parts: &[&[u8]]) -> Hash32 {
    let mut hasher = Sha3_256::new();
    hasher.update((domain.len() as u32).to_be_bytes());
    hasher.update(domain);
    for part in parts {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// Derive a canonical 32-byte AgentChain address from a public key.
pub fn derive_address(pk: &signature::PublicKey) -> Address {
    let algo_tag = [pk.algorithm.tag()];
    sha3_256_domain(b"AGENTCHAIN_ADDR_V1", &[&algo_tag, &pk.bytes])
}
