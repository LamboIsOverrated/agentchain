//! Tier 3 Off-Chain Post-Quantum Key Encapsulation & AEAD Envelope (`ML-KEM-1024` + `ChaCha20-Poly1305`).

use crate::CryptoError;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use fips203::ml_kem_1024;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// ML-KEM-1024 public encapsulation key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KemPublicKey {
    pub bytes: Vec<u8>,
}

/// ML-KEM-1024 secret decapsulation key (zeroized on drop).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct KemSecretKey {
    pub bytes: Vec<u8>,
}

/// ML-KEM-1024 keypair for post-quantum agent-to-agent encrypted negotiations.
pub struct KemKeypair {
    pub public: KemPublicKey,
    pub secret: KemSecretKey,
}

/// Encrypted post-quantum envelope carrying KEM ciphertext + AEAD payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedEnvelope {
    pub kem_ciphertext: Vec<u8>,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

/// Generate a fresh `ML-KEM-1024` keypair.
pub fn generate_kem_keypair() -> Result<KemKeypair, CryptoError> {
    let (ek, dk) = ml_kem_1024::KG::try_keygen()
        .map_err(|e| CryptoError::KeyGenFailed(format!("{e:?}")))?;
    Ok(KemKeypair {
        public: KemPublicKey {
            bytes: ek.into_bytes().to_vec(),
        },
        secret: KemSecretKey {
            bytes: dk.into_bytes().to_vec(),
        },
    })
}

/// Derive a 32-byte ChaCha20-Poly1305 key and 12-byte nonce from ML-KEM shared secret + AAD.
fn derive_aead_key_and_nonce(shared_secret: &[u8; 32], aad: &[u8]) -> Result<([u8; 32], [u8; 12]), CryptoError> {
    let hk = Hkdf::<Sha256>::new(Some(b"AGENTCHAIN-MLKEM1024-ENVELOPE-V1"), shared_secret);
    let mut okm = [0u8; 44];
    hk.expand(aad, &mut okm)
        .map_err(|e| CryptoError::EncryptionFailed(format!("hkdf expand: {e:?}")))?;
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    key.copy_from_slice(&okm[..32]);
    nonce.copy_from_slice(&okm[32..44]);
    okm.zeroize();
    Ok((key, nonce))
}

/// Encrypt a message to a peer agent's `ML-KEM-1024` public key with associated data (`aad`).
/// Protects off-chain x402 negotiations against harvest-now-decrypt-later attacks.
pub fn seal_for_agent(
    recipient_pk: &KemPublicKey,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<EncryptedEnvelope, CryptoError> {
    let ek_arr: [u8; ml_kem_1024::EK_LEN] =
        recipient_pk.bytes.as_slice().try_into().map_err(|_| CryptoError::InvalidKeyLength {
            expected: ml_kem_1024::EK_LEN,
            actual: recipient_pk.bytes.len(),
        })?;
    let ek = ml_kem_1024::EncapsKey::try_from_bytes(ek_arr)
        .map_err(|e| CryptoError::MalformedKey(format!("{e:?}")))?;
    let (ssk, ct) = ek
        .try_encaps()
        .map_err(|e| CryptoError::EncryptionFailed(format!("{e:?}")))?;
    let mut ssk_bytes = ssk.into_bytes();
    let (mut aead_key, nonce_bytes) = derive_aead_key_and_nonce(&ssk_bytes, aad)?;
    ssk_bytes.zeroize();

    let cipher = ChaCha20Poly1305::new((&aead_key).into());
    aead_key.zeroize();
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload { msg: plaintext, aad },
        )
        .map_err(|e| CryptoError::EncryptionFailed(format!("{e:?}")))?;

    Ok(EncryptedEnvelope {
        kem_ciphertext: ct.into_bytes().to_vec(),
        nonce: nonce_bytes,
        ciphertext,
    })
}

/// Decrypt an `ML-KEM-1024` envelope using the recipient's decapsulation key.
pub fn open_as_agent(
    recipient_sk: &KemSecretKey,
    envelope: &EncryptedEnvelope,
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let dk_arr: [u8; ml_kem_1024::DK_LEN] =
        recipient_sk.bytes.as_slice().try_into().map_err(|_| CryptoError::InvalidKeyLength {
            expected: ml_kem_1024::DK_LEN,
            actual: recipient_sk.bytes.len(),
        })?;
    let ct_arr: [u8; ml_kem_1024::CT_LEN] = envelope.kem_ciphertext.as_slice().try_into().map_err(
        |_| CryptoError::InvalidCiphertextLength {
            expected: ml_kem_1024::CT_LEN,
            actual: envelope.kem_ciphertext.len(),
        },
    )?;
    let dk = ml_kem_1024::DecapsKey::try_from_bytes(dk_arr)
        .map_err(|e| CryptoError::MalformedKey(format!("{e:?}")))?;
    let ct = ml_kem_1024::CipherText::try_from_bytes(ct_arr)
        .map_err(|e| CryptoError::MalformedKey(format!("{e:?}")))?;
    let ssk = dk.try_decaps(&ct).map_err(|_| CryptoError::DecryptionFailed)?;
    let mut ssk_bytes = ssk.into_bytes();
    let (mut aead_key, expected_nonce) = derive_aead_key_and_nonce(&ssk_bytes, aad)?;
    ssk_bytes.zeroize();

    if expected_nonce != envelope.nonce {
        aead_key.zeroize();
        return Err(CryptoError::DecryptionFailed);
    }

    let cipher = ChaCha20Poly1305::new((&aead_key).into());
    aead_key.zeroize();
    cipher
        .decrypt(
            Nonce::from_slice(&envelope.nonce),
            Payload {
                msg: &envelope.ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ml_kem_1024_seal_open_roundtrip_and_aad_binding() {
        let bob = generate_kem_keypair().expect("kem keygen");
        let plaintext = b"x402 private inference payload: secret prompt & result";
        let aad = b"channel:0x42:agentA->agentB";

        let envelope = seal_for_agent(&bob.public, plaintext, aad).expect("seal");
        let decrypted = open_as_agent(&bob.secret, &envelope, aad).expect("open");
        assert_eq!(decrypted, plaintext);

        // Wrong AAD must fail
        assert_eq!(
            open_as_agent(&bob.secret, &envelope, b"wrong-aad"),
            Err(CryptoError::DecryptionFailed)
        );

        // Tampered ciphertext must fail
        let mut tampered = envelope.clone();
        tampered.ciphertext[0] ^= 0xFF;
        assert_eq!(
            open_as_agent(&bob.secret, &tampered, aad),
            Err(CryptoError::DecryptionFailed)
        );
    }
}
