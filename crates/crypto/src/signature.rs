//! Crypto-agile post-quantum digital signatures (FIPS 204 ML-DSA-87 & FIPS 205 SLH-DSA).

use crate::CryptoError;
use fips204::ml_dsa_87;
use fips204::traits::{SerDes as Fips204SerDes, Signer as Fips204Signer, Verifier as Fips204Verifier};
use fips205::{slh_dsa_shake_128s, slh_dsa_shake_256s};
use fips205::traits::{SerDes as Fips205SerDes, Signer as Fips205Signer, Verifier as Fips205Verifier};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Default NIST FIPS 204/205 context string for AgentChain L1 signatures.
pub const DEFAULT_CONTEXT: &[u8] = b"AGENTCHAIN-V1";

/// Supported post-quantum signature algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum SignatureAlgorithm {
    /// Tier 2: Hot L1 Execution (FIPS 204 ML-DSA-87 — 2592B pk, 4627B sig).
    MlDsa87 = 1,
    /// Tier 1: Cold Root / Human Delegation Gate (FIPS 205 SLH-DSA-SHAKE-128s — 32B pk, 7856B sig).
    SlhDsaShake128s = 2,
    /// Tier 1 Ultra-Cold Root: (FIPS 205 SLH-DSA-SHAKE-256s — 64B pk, 29792B sig).
    SlhDsaShake256s = 3,
}

impl SignatureAlgorithm {
    /// Unique wire tag for domain separation.
    #[inline]
    pub const fn tag(self) -> u8 {
        self as u8
    }

    /// True if this algorithm is allowed for Hot L1 agent execution transactions.
    #[inline]
    pub const fn is_hot_l1_tier(self) -> bool {
        matches!(self, Self::MlDsa87)
    }

    /// True if this algorithm is a Cold Root tier (Human Delegation Gate / ownership transfer).
    #[inline]
    pub const fn is_cold_root_tier(self) -> bool {
        matches!(self, Self::SlhDsaShake128s | Self::SlhDsaShake256s)
    }
}

/// Algorithm-tagged post-quantum public key.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PublicKey {
    pub algorithm: SignatureAlgorithm,
    pub bytes: Vec<u8>,
}

/// Algorithm-tagged post-quantum secret key (zeroized automatically on drop).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey {
    #[zeroize(skip)]
    pub algorithm: SignatureAlgorithm,
    pub bytes: Vec<u8>,
}

/// Algorithm-tagged post-quantum digital signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature {
    pub algorithm: SignatureAlgorithm,
    pub bytes: Vec<u8>,
}

/// Keypair bundle holding public and zeroizing secret keys.
pub struct Keypair {
    pub public: PublicKey,
    pub secret: SecretKey,
}

/// Crypto-agile signature scheme abstraction.
pub trait SignatureScheme: Send + Sync {
    fn algorithm(&self) -> SignatureAlgorithm;
    fn generate_keypair(&self) -> Result<Keypair, CryptoError>;
    fn sign(&self, secret: &SecretKey, message: &[u8], context: &[u8]) -> Result<Signature, CryptoError>;
    fn verify(
        &self,
        public: &PublicKey,
        message: &[u8],
        signature: &Signature,
        context: &[u8],
    ) -> Result<(), CryptoError>;
}

/// Tier 2 Hot L1 signature scheme: FIPS 204 `ML-DSA-87`.
#[derive(Debug, Default, Clone, Copy)]
pub struct MlDsa87Scheme;

impl SignatureScheme for MlDsa87Scheme {
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::MlDsa87
    }

    fn generate_keypair(&self) -> Result<Keypair, CryptoError> {
        let (pk, sk) = ml_dsa_87::try_keygen()
            .map_err(|e| CryptoError::KeyGenFailed(format!("{e:?}")))?;
        Ok(Keypair {
            public: PublicKey {
                algorithm: SignatureAlgorithm::MlDsa87,
                bytes: pk.into_bytes().to_vec(),
            },
            secret: SecretKey {
                algorithm: SignatureAlgorithm::MlDsa87,
                bytes: sk.into_bytes().to_vec(),
            },
        })
    }

    fn sign(&self, secret: &SecretKey, message: &[u8], context: &[u8]) -> Result<Signature, CryptoError> {
        if secret.algorithm != SignatureAlgorithm::MlDsa87 {
            return Err(CryptoError::AlgorithmMismatch {
                expected: SignatureAlgorithm::MlDsa87,
                actual: secret.algorithm,
            });
        }
        let sk_arr: [u8; ml_dsa_87::SK_LEN] = secret.bytes.as_slice().try_into().map_err(|_| {
            CryptoError::InvalidKeyLength {
                expected: ml_dsa_87::SK_LEN,
                actual: secret.bytes.len(),
            }
        })?;
        let sk = ml_dsa_87::PrivateKey::try_from_bytes(sk_arr)
            .map_err(|e| CryptoError::MalformedKey(format!("{e:?}")))?;
        let sig = sk
            .try_sign(message, context)
            .map_err(|e| CryptoError::SigningFailed(format!("{e:?}")))?;
        Ok(Signature {
            algorithm: SignatureAlgorithm::MlDsa87,
            bytes: sig.to_vec(),
        })
    }

    fn verify(
        &self,
        public: &PublicKey,
        message: &[u8],
        signature: &Signature,
        context: &[u8],
    ) -> Result<(), CryptoError> {
        if public.algorithm != SignatureAlgorithm::MlDsa87 {
            return Err(CryptoError::AlgorithmMismatch {
                expected: SignatureAlgorithm::MlDsa87,
                actual: public.algorithm,
            });
        }
        if signature.algorithm != SignatureAlgorithm::MlDsa87 {
            return Err(CryptoError::AlgorithmMismatch {
                expected: SignatureAlgorithm::MlDsa87,
                actual: signature.algorithm,
            });
        }
        let pk_arr: [u8; ml_dsa_87::PK_LEN] = public.bytes.as_slice().try_into().map_err(|_| {
            CryptoError::InvalidKeyLength {
                expected: ml_dsa_87::PK_LEN,
                actual: public.bytes.len(),
            }
        })?;
        let sig_arr: [u8; ml_dsa_87::SIG_LEN] =
            signature.bytes.as_slice().try_into().map_err(|_| {
                CryptoError::InvalidSignatureLength {
                    expected: ml_dsa_87::SIG_LEN,
                    actual: signature.bytes.len(),
                }
            })?;
        let pk = ml_dsa_87::PublicKey::try_from_bytes(pk_arr)
            .map_err(|e| CryptoError::MalformedKey(format!("{e:?}")))?;
        if pk.verify(message, &sig_arr, context) {
            Ok(())
        } else {
            Err(CryptoError::VerificationFailed)
        }
    }
}

/// Tier 1 Cold Root signature scheme: FIPS 205 `SLH-DSA-SHAKE-128s`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SlhDsa128sScheme;

impl SignatureScheme for SlhDsa128sScheme {
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::SlhDsaShake128s
    }

    fn generate_keypair(&self) -> Result<Keypair, CryptoError> {
        let (pk, sk) = slh_dsa_shake_128s::try_keygen()
            .map_err(|e| CryptoError::KeyGenFailed(format!("{e:?}")))?;
        Ok(Keypair {
            public: PublicKey {
                algorithm: SignatureAlgorithm::SlhDsaShake128s,
                bytes: pk.into_bytes().to_vec(),
            },
            secret: SecretKey {
                algorithm: SignatureAlgorithm::SlhDsaShake128s,
                bytes: sk.into_bytes().to_vec(),
            },
        })
    }

    fn sign(&self, secret: &SecretKey, message: &[u8], context: &[u8]) -> Result<Signature, CryptoError> {
        if secret.algorithm != SignatureAlgorithm::SlhDsaShake128s {
            return Err(CryptoError::AlgorithmMismatch {
                expected: SignatureAlgorithm::SlhDsaShake128s,
                actual: secret.algorithm,
            });
        }
        let sk_arr: [u8; slh_dsa_shake_128s::SK_LEN] =
            secret.bytes.as_slice().try_into().map_err(|_| CryptoError::InvalidKeyLength {
                expected: slh_dsa_shake_128s::SK_LEN,
                actual: secret.bytes.len(),
            })?;
        let sk = slh_dsa_shake_128s::PrivateKey::try_from_bytes(sk_arr)
            .map_err(|e| CryptoError::MalformedKey(format!("{e:?}")))?;
        let sig = sk
            .try_sign(message, context, true)
            .map_err(|e| CryptoError::SigningFailed(format!("{e:?}")))?;
        Ok(Signature {
            algorithm: SignatureAlgorithm::SlhDsaShake128s,
            bytes: sig.to_vec(),
        })
    }

    fn verify(
        &self,
        public: &PublicKey,
        message: &[u8],
        signature: &Signature,
        context: &[u8],
    ) -> Result<(), CryptoError> {
        if public.algorithm != SignatureAlgorithm::SlhDsaShake128s {
            return Err(CryptoError::AlgorithmMismatch {
                expected: SignatureAlgorithm::SlhDsaShake128s,
                actual: public.algorithm,
            });
        }
        if signature.algorithm != SignatureAlgorithm::SlhDsaShake128s {
            return Err(CryptoError::AlgorithmMismatch {
                expected: SignatureAlgorithm::SlhDsaShake128s,
                actual: signature.algorithm,
            });
        }
        let pk_arr: [u8; slh_dsa_shake_128s::PK_LEN] =
            public.bytes.as_slice().try_into().map_err(|_| CryptoError::InvalidKeyLength {
                expected: slh_dsa_shake_128s::PK_LEN,
                actual: public.bytes.len(),
            })?;
        let sig_arr: [u8; slh_dsa_shake_128s::SIG_LEN] =
            signature.bytes.as_slice().try_into().map_err(|_| {
                CryptoError::InvalidSignatureLength {
                    expected: slh_dsa_shake_128s::SIG_LEN,
                    actual: signature.bytes.len(),
                }
            })?;
        let pk = slh_dsa_shake_128s::PublicKey::try_from_bytes(pk_arr)
            .map_err(|e| CryptoError::MalformedKey(format!("{e:?}")))?;
        if pk.verify(message, &sig_arr, context) {
            Ok(())
        } else {
            Err(CryptoError::VerificationFailed)
        }
    }
}

/// Tier 1 Ultra-Cold Root signature scheme: FIPS 205 `SLH-DSA-SHAKE-256s`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SlhDsa256sScheme;

impl SignatureScheme for SlhDsa256sScheme {
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::SlhDsaShake256s
    }

    fn generate_keypair(&self) -> Result<Keypair, CryptoError> {
        let (pk, sk) = slh_dsa_shake_256s::try_keygen()
            .map_err(|e| CryptoError::KeyGenFailed(format!("{e:?}")))?;
        Ok(Keypair {
            public: PublicKey {
                algorithm: SignatureAlgorithm::SlhDsaShake256s,
                bytes: pk.into_bytes().to_vec(),
            },
            secret: SecretKey {
                algorithm: SignatureAlgorithm::SlhDsaShake256s,
                bytes: sk.into_bytes().to_vec(),
            },
        })
    }

    fn sign(&self, secret: &SecretKey, message: &[u8], context: &[u8]) -> Result<Signature, CryptoError> {
        if secret.algorithm != SignatureAlgorithm::SlhDsaShake256s {
            return Err(CryptoError::AlgorithmMismatch {
                expected: SignatureAlgorithm::SlhDsaShake256s,
                actual: secret.algorithm,
            });
        }
        let sk_arr: [u8; slh_dsa_shake_256s::SK_LEN] =
            secret.bytes.as_slice().try_into().map_err(|_| CryptoError::InvalidKeyLength {
                expected: slh_dsa_shake_256s::SK_LEN,
                actual: secret.bytes.len(),
            })?;
        let sk = slh_dsa_shake_256s::PrivateKey::try_from_bytes(sk_arr)
            .map_err(|e| CryptoError::MalformedKey(format!("{e:?}")))?;
        let sig = sk
            .try_sign(message, context, true)
            .map_err(|e| CryptoError::SigningFailed(format!("{e:?}")))?;
        Ok(Signature {
            algorithm: SignatureAlgorithm::SlhDsaShake256s,
            bytes: sig.to_vec(),
        })
    }

    fn verify(
        &self,
        public: &PublicKey,
        message: &[u8],
        signature: &Signature,
        context: &[u8],
    ) -> Result<(), CryptoError> {
        if public.algorithm != SignatureAlgorithm::SlhDsaShake256s {
            return Err(CryptoError::AlgorithmMismatch {
                expected: SignatureAlgorithm::SlhDsaShake256s,
                actual: public.algorithm,
            });
        }
        if signature.algorithm != SignatureAlgorithm::SlhDsaShake256s {
            return Err(CryptoError::AlgorithmMismatch {
                expected: SignatureAlgorithm::SlhDsaShake256s,
                actual: signature.algorithm,
            });
        }
        let pk_arr: [u8; slh_dsa_shake_256s::PK_LEN] =
            public.bytes.as_slice().try_into().map_err(|_| CryptoError::InvalidKeyLength {
                expected: slh_dsa_shake_256s::PK_LEN,
                actual: public.bytes.len(),
            })?;
        let sig_arr: [u8; slh_dsa_shake_256s::SIG_LEN] =
            signature.bytes.as_slice().try_into().map_err(|_| {
                CryptoError::InvalidSignatureLength {
                    expected: slh_dsa_shake_256s::SIG_LEN,
                    actual: signature.bytes.len(),
                }
            })?;
        let pk = slh_dsa_shake_256s::PublicKey::try_from_bytes(pk_arr)
            .map_err(|e| CryptoError::MalformedKey(format!("{e:?}")))?;
        if pk.verify(message, &sig_arr, context) {
            Ok(())
        } else {
            Err(CryptoError::VerificationFailed)
        }
    }
}

/// Dispatch signature verification based on the public key's declared algorithm.
pub fn verify_signature(
    public: &PublicKey,
    message: &[u8],
    signature: &Signature,
    context: &[u8],
) -> Result<(), CryptoError> {
    match public.algorithm {
        SignatureAlgorithm::MlDsa87 => MlDsa87Scheme.verify(public, message, signature, context),
        SignatureAlgorithm::SlhDsaShake128s => {
            SlhDsa128sScheme.verify(public, message, signature, context)
        }
        SignatureAlgorithm::SlhDsaShake256s => {
            SlhDsa256sScheme.verify(public, message, signature, context)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ml_dsa_87_sign_verify_and_reject_tampering() {
        let scheme = MlDsa87Scheme;
        let kp = scheme.generate_keypair().expect("keygen");
        assert_eq!(kp.public.bytes.len(), ml_dsa_87::PK_LEN);

        let msg = b"agentchain block header #1";
        let sig = scheme.sign(&kp.secret, msg, DEFAULT_CONTEXT).expect("sign");
        assert_eq!(sig.bytes.len(), ml_dsa_87::SIG_LEN);

        // Valid verification
        verify_signature(&kp.public, msg, &sig, DEFAULT_CONTEXT).expect("valid verify");

        // Wrong message fails
        assert_eq!(
            verify_signature(&kp.public, b"tampered", &sig, DEFAULT_CONTEXT),
            Err(CryptoError::VerificationFailed)
        );

        // Wrong context fails
        assert_eq!(
            verify_signature(&kp.public, msg, &sig, b"WRONG-CTX"),
            Err(CryptoError::VerificationFailed)
        );

        // Flipped bit in signature fails
        let mut bad_sig = sig.clone();
        bad_sig.bytes[10] ^= 0x01;
        assert_eq!(
            verify_signature(&kp.public, msg, &bad_sig, DEFAULT_CONTEXT),
            Err(CryptoError::VerificationFailed)
        );
    }

    #[test]
    fn slh_dsa_128s_cold_root_mandate_sign_verify() {
        let scheme = SlhDsa128sScheme;
        let kp = scheme.generate_keypair().expect("keygen");
        assert!(kp.public.algorithm.is_cold_root_tier());
        assert!(!kp.public.algorithm.is_hot_l1_tier());

        let mandate = b"AP2-MANDATE:cap=1000000:exp=1900000000";
        let sig = scheme.sign(&kp.secret, mandate, DEFAULT_CONTEXT).expect("sign");
        verify_signature(&kp.public, mandate, &sig, DEFAULT_CONTEXT).expect("valid slh-dsa");

        assert_eq!(
            verify_signature(&kp.public, b"forged mandate", &sig, DEFAULT_CONTEXT),
            Err(CryptoError::VerificationFailed)
        );
    }

    #[test]
    fn cross_algorithm_mismatch_is_rejected() {
        let ml_kp = MlDsa87Scheme.generate_keypair().expect("ml-dsa keygen");
        let slh_kp = SlhDsa128sScheme.generate_keypair().expect("slh-dsa keygen");
        let sig = MlDsa87Scheme
            .sign(&ml_kp.secret, b"payload", DEFAULT_CONTEXT)
            .expect("sign");

        let err = verify_signature(&slh_kp.public, b"payload", &sig, DEFAULT_CONTEXT).unwrap_err();
        assert!(matches!(err, CryptoError::AlgorithmMismatch { .. }));
    }
}
