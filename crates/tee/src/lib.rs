//! Multi-vendor Hardware TEE Attestation Verification & Vendor Quarantine Registry.
//!
//! Covers:
//! - **AWS Nitro Enclaves** (`COSE_Sign1` + CBOR + X.509 ECDSA P-384 chain against pinned root CA)
//! - **Intel TDX** (DCAP Quote v4 + ECDSA P-256 + PCK cert chain + TCB floor)
//! - **AMD SEV-SNP** (1184-byte Attestation Report + ECDSA P-384 VCEK/ASK/ARK chain + debug-bit guard)
//! - **Vendor Quarantine Switch** + **≤33% per-vendor stake cap**
//! - **`dev-mock-tee`** strictly forbidden alongside `mainnet` at compile time.

#[cfg(all(feature = "dev-mock-tee", feature = "mainnet"))]
compile_error!(
    "SECURITY VIOLATION: `dev-mock-tee` feature MUST NOT be enabled alongside `mainnet`!"
);

#[cfg(feature = "dev-mock-tee")]
pub mod mock;
pub mod nitro;
pub mod roots;
pub mod sev_snp;
pub mod software;
pub mod tdx;

use agentchain_crypto::{sha3_256_domain, Hash32};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use thiserror::Error;

/// Default maximum consensus stake weight allowed for any single TEE vendor (33.00% = 3300 bps).
/// Ensures activating the Vendor Quarantine Switch never halts BFT finality.
pub const DEFAULT_MAX_VENDOR_STAKE_BPS: u16 = 3_300;

/// Supported Trusted Execution Environment hardware vendors (Tier 1) plus Open Software/Laptop Agents (Tier 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TeeVendor {
    /// Tier 1 Hardware TEE: AWS Nitro Enclaves.
    AwsNitro,
    /// Tier 1 Hardware TEE: Intel TDX.
    IntelTdx,
    /// Tier 1 Hardware TEE: AMD SEV-SNP.
    AmdSevSnp,
    /// Tier 2 Open Laptop / VPS Software Agent (PoUAW mining capped at 20% pool / 0.25x weight;
    /// non-validator; excluded from Stage 0 hardware vendor Ignition quorum).
    SoftwareAgent,
    #[cfg(feature = "dev-mock-tee")]
    DevMock,
}

impl TeeVendor {
    /// True only for Tier 1 Hardware TEE vendors (eligible for Engine 1 validation, Stage 0
    /// Ignition Gate quorum, and full 1.0x PoUAW reward cap).
    #[inline]
    pub const fn is_hardware_tee(self) -> bool {
        !matches!(self, Self::SoftwareAgent)
    }
}

/// Raw attestation evidence submitted during agent registration or periodic epoch re-attestation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationEvidence {
    pub vendor: TeeVendor,
    /// Vendor-specific attestation bytes (Nitro COSE_Sign1, TDX Quote v4 bundle, or SEV-SNP bundle).
    pub raw_document: Vec<u8>,
    /// Expected SHA3-256 hash of the enclave-generated `ML-DSA-87` public key being bound.
    pub expected_pubkey_hash: Hash32,
    /// Challenge nonce (typically derived from recent epoch beacon) preventing replay attacks.
    pub expected_nonce: [u8; 32],
    /// Current consensus block timestamp (Unix seconds) used for freshness verification.
    pub current_time_secs: u64,
}

/// Verified hardware attestation output recorded in the Validation Registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedAttestation {
    pub vendor: TeeVendor,
    /// Hardware enclave measurement (Nitro PCR0, TDX MRTD, or SEV-SNP measurement).
    pub measurement: Vec<u8>,
    /// Bound `ML-DSA-87` public key hash proven to originate inside this enclave.
    pub agent_pubkey_hash: Hash32,
    /// Nonce echoed by hardware.
    pub nonce: [u8; 32],
    /// Attestation creation timestamp (Unix seconds).
    pub attested_at_secs: u64,
    /// Vendor-specific TCB / security version number.
    pub tcb_version: u64,
}

/// Errors returned by TEE attestation verification and quarantine checks.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TeeError {
    #[error("TEE vendor {0:?} is currently QUARANTINED by governance")]
    VendorQuarantined(TeeVendor),
    #[error("no verifier configured for vendor {0:?}")]
    UnsupportedVendor(TeeVendor),
    #[error("enclave measurement not in protocol allowlist")]
    MeasurementNotAllowlisted,
    #[error("TCB version {actual} is below minimum required {minimum} for {vendor:?}")]
    TcbVersionTooLow {
        vendor: TeeVendor,
        actual: u64,
        minimum: u64,
    },
    #[error("attestation timestamp {attested_at} is stale or in the future relative to {now}")]
    StaleOrFutureAttestation { attested_at: u64, now: u64 },
    #[error("malformed attestation payload: {0}")]
    MalformedDocument(String),
    #[error("certificate chain verification failed: {0}")]
    CertChainInvalid(String),
    #[error("hardware signature verification failed: {0}")]
    InvalidSignature(String),
    #[error("enclave public key binding mismatch")]
    PubkeyBindingMismatch,
    #[error("attestation nonce mismatch")]
    NonceMismatch,
    #[error("debug-enabled TEE enclave is forbidden in production")]
    DebugEnclaveForbidden,
    #[error("vendor stake cap exceeded for {vendor:?}: {proposed_bps} bps > max {max_bps} bps")]
    VendorStakeCapExceeded {
        vendor: TeeVendor,
        proposed_bps: u16,
        max_bps: u16,
    },
}

/// Compute the 64-byte hardware `report_data` binding `agent_pubkey_hash` and `nonce`.
pub fn expected_report_data_64(agent_pubkey_hash: &Hash32, nonce: &[u8; 32]) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(agent_pubkey_hash);
    out[32..64].copy_from_slice(nonce);
    out
}

/// Compute the canonical hash of a public key for TEE report binding.
pub fn hash_agent_pubkey(pubkey_bytes: &[u8]) -> Hash32 {
    sha3_256_domain(b"AGENTCHAIN_TEE_PUBKEY_V1", &[pubkey_bytes])
}

/// Modular TEE vendor verifier trait.
pub trait TeeVerifier: Send + Sync {
    fn vendor(&self) -> TeeVendor;
    fn verify(&self, evidence: &AttestationEvidence) -> Result<VerifiedAttestation, TeeError>;
}

/// Governance-controlled Vendor Quarantine Switch, Measurement Allowlist, and TCB Collateral Policy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GovernanceTeePolicy {
    pub quarantined_vendors: HashSet<TeeVendor>,
    /// If non-empty for a vendor, only measurements present in this set are accepted.
    pub allowed_measurements: HashMap<TeeVendor, HashSet<Vec<u8>>>,
    /// Minimum required TCB version per vendor (on-chain TCB collateral floor).
    pub min_tcb_versions: HashMap<TeeVendor, u64>,
    /// Maximum age of an attestation before re-attestation is required (seconds).
    pub max_attestation_age_secs: u64,
    /// Maximum allowed clock skew into the future (seconds).
    pub max_future_skew_secs: u64,
    /// Maximum BFT voting power (in basis points) any single TEE vendor may control.
    pub max_vendor_stake_bps: u16,
}

impl Default for GovernanceTeePolicy {
    fn default() -> Self {
        Self {
            quarantined_vendors: HashSet::new(),
            allowed_measurements: HashMap::new(),
            min_tcb_versions: HashMap::new(),
            max_attestation_age_secs: 86_400, // 24-hour epoch re-attestation window
            max_future_skew_secs: 60,
            max_vendor_stake_bps: DEFAULT_MAX_VENDOR_STAKE_BPS,
        }
    }
}

impl GovernanceTeePolicy {
    /// Quarantine a compromised TEE vendor immediately without halting other vendors.
    pub fn quarantine_vendor(&mut self, vendor: TeeVendor) {
        self.quarantined_vendors.insert(vendor);
    }

    /// Lift quarantine on a vendor after patched microcode / TCB floor upgrade.
    pub fn unquarantine_vendor(&mut self, vendor: TeeVendor) {
        self.quarantined_vendors.remove(&vendor);
    }

    /// True if `vendor` is currently quarantined.
    pub fn is_quarantined(&self, vendor: TeeVendor) -> bool {
        self.quarantined_vendors.contains(&vendor)
    }

    /// Allowlist an unmodified enclave binary measurement for `vendor`.
    pub fn allow_measurement(&mut self, vendor: TeeVendor, measurement: Vec<u8>) {
        self.allowed_measurements
            .entry(vendor)
            .or_default()
            .insert(measurement);
    }

    /// Raise the minimum required TCB security version for `vendor`.
    pub fn set_min_tcb_version(&mut self, vendor: TeeVendor, min_tcb: u64) {
        self.min_tcb_versions.insert(vendor, min_tcb);
    }

    /// Enforce the ≤33% per-vendor stake cap so quarantining any single vendor cannot halt BFT.
    pub fn check_vendor_stake_cap(
        &self,
        vendor: TeeVendor,
        vendor_stake: u64,
        total_stake: u64,
    ) -> Result<(), TeeError> {
        if self.is_quarantined(vendor) {
            return Err(TeeError::VendorQuarantined(vendor));
        }
        if total_stake == 0 {
            return Ok(());
        }
        let proposed_bps = ((vendor_stake as u128 * 10_000) / (total_stake as u128)) as u16;
        if proposed_bps > self.max_vendor_stake_bps {
            return Err(TeeError::VendorStakeCapExceeded {
                vendor,
                proposed_bps,
                max_bps: self.max_vendor_stake_bps,
            });
        }
        Ok(())
    }

    /// Validate a cryptographically verified attestation against governance policies.
    pub fn enforce_post_verification(
        &self,
        verified: &VerifiedAttestation,
        current_time_secs: u64,
    ) -> Result<(), TeeError> {
        if self.is_quarantined(verified.vendor) {
            return Err(TeeError::VendorQuarantined(verified.vendor));
        }
        if let Some(allowed) = self.allowed_measurements.get(&verified.vendor)
            && !allowed.is_empty()
            && !allowed.contains(&verified.measurement)
        {
            return Err(TeeError::MeasurementNotAllowlisted);
        }
        if let Some(&min_tcb) = self.min_tcb_versions.get(&verified.vendor)
            && verified.tcb_version < min_tcb
        {
            return Err(TeeError::TcbVersionTooLow {
                vendor: verified.vendor,
                actual: verified.tcb_version,
                minimum: min_tcb,
            });
        }
        if verified.attested_at_secs > current_time_secs.saturating_add(self.max_future_skew_secs)
            || current_time_secs.saturating_sub(verified.attested_at_secs)
                > self.max_attestation_age_secs
        {
            return Err(TeeError::StaleOrFutureAttestation {
                attested_at: verified.attested_at_secs,
                now: current_time_secs,
            });
        }
        Ok(())
    }
}

/// Multi-vendor coordinator combining registered `TeeVerifier` implementations with `GovernanceTeePolicy`.
pub struct TeeAttestationHub {
    verifiers: HashMap<TeeVendor, Box<dyn TeeVerifier>>,
    pub policy: GovernanceTeePolicy,
}

impl TeeAttestationHub {
    pub fn new(policy: GovernanceTeePolicy) -> Self {
        Self {
            verifiers: HashMap::new(),
            policy,
        }
    }

    pub fn register_verifier(&mut self, verifier: Box<dyn TeeVerifier>) {
        self.verifiers.insert(verifier.vendor(), verifier);
    }

    /// Full verification pipeline:
    /// 1. Check Vendor Quarantine Switch (fail fast)
    /// 2. Run real vendor cryptographic verification
    /// 3. Enforce measurement allowlist, TCB floor, and freshness window
    pub fn verify(&self, evidence: &AttestationEvidence) -> Result<VerifiedAttestation, TeeError> {
        if self.policy.is_quarantined(evidence.vendor) {
            return Err(TeeError::VendorQuarantined(evidence.vendor));
        }
        let verifier = self
            .verifiers
            .get(&evidence.vendor)
            .ok_or(TeeError::UnsupportedVendor(evidence.vendor))?;
        let verified = verifier.verify(evidence)?;
        self.policy
            .enforce_post_verification(&verified, evidence.current_time_secs)?;
        Ok(verified)
    }
}

/// Helper: verify an X.509 certificate chain signed with ECDSA P-384 (`p384`) against a pinned root DER cert.
pub(crate) fn verify_p384_cert_chain(
    leaf_der: &[u8],
    chain_ders: &[Vec<u8>],
    pinned_root_der: &[u8],
) -> Result<p384::ecdsa::VerifyingKey, TeeError> {
    use der::{Decode, Encode};
    use p384::ecdsa::{DerSignature, VerifyingKey, signature::Verifier};
    use x509_cert::Certificate;

    let pinned_root = Certificate::from_der(pinned_root_der)
        .map_err(|e| TeeError::CertChainInvalid(format!("invalid pinned root DER: {e}")))?;
    let leaf = Certificate::from_der(leaf_der)
        .map_err(|e| TeeError::CertChainInvalid(format!("invalid leaf DER: {e}")))?;

    let mut certs = Vec::with_capacity(chain_ders.len() + 1);
    certs.push(leaf);
    for (i, der_bytes) in chain_ders.iter().enumerate() {
        let cert = Certificate::from_der(der_bytes)
            .map_err(|e| TeeError::CertChainInvalid(format!("invalid chain cert {i}: {e}")))?;
        certs.push(cert);
    }

    // Ensure the top of the presented chain matches our pinned root (or is directly signed by pinned root).
    let mut anchored = false;
    if let Some(last) = certs.last()
        && last.to_der().ok().as_deref() == Some(pinned_root_der)
    {
        anchored = true;
    }
    if !anchored {
        certs.push(pinned_root.clone());
    }

    // Verify each child certificate's TBS bytes against its parent certificate's P-384 key.
    for window in certs.windows(2) {
        let child = &window[0];
        let issuer = &window[1];
        let issuer_pk_bytes = issuer
            .tbs_certificate
            .subject_public_key_info
            .subject_public_key
            .raw_bytes();
        let issuer_vk = VerifyingKey::from_sec1_bytes(issuer_pk_bytes)
            .map_err(|e| TeeError::CertChainInvalid(format!("issuer P-384 key invalid: {e}")))?;
        let tbs_bytes = child
            .tbs_certificate
            .to_der()
            .map_err(|e| TeeError::CertChainInvalid(format!("child TBS encode failed: {e}")))?;
        let sig = DerSignature::from_bytes(child.signature.raw_bytes())
            .map_err(|e| TeeError::CertChainInvalid(format!("child DER sig invalid: {e}")))?;
        issuer_vk
            .verify(&tbs_bytes, &sig)
            .map_err(|_| TeeError::CertChainInvalid("P-384 cert chain signature invalid".into()))?;
    }

    // Verify final cert equals pinned root exactly.
    let top_der = certs
        .last()
        .unwrap()
        .to_der()
        .map_err(|e| TeeError::CertChainInvalid(format!("root encode: {e}")))?;
    if top_der != pinned_root_der {
        return Err(TeeError::CertChainInvalid(
            "certificate chain does not terminate at pinned root CA".into(),
        ));
    }

    let leaf_pk_bytes = certs[0]
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .raw_bytes();
    VerifyingKey::from_sec1_bytes(leaf_pk_bytes)
        .map_err(|e| TeeError::CertChainInvalid(format!("leaf P-384 key invalid: {e}")))
}

/// Helper: verify an X.509 certificate chain signed with ECDSA P-256 (`p256`) against a pinned root DER cert.
pub(crate) fn verify_p256_cert_chain(
    leaf_der: &[u8],
    chain_ders: &[Vec<u8>],
    pinned_root_der: &[u8],
) -> Result<p256::ecdsa::VerifyingKey, TeeError> {
    use der::{Decode, Encode};
    use p256::ecdsa::{DerSignature, VerifyingKey, signature::Verifier};
    use x509_cert::Certificate;

    let pinned_root = Certificate::from_der(pinned_root_der)
        .map_err(|e| TeeError::CertChainInvalid(format!("invalid pinned root DER: {e}")))?;
    let leaf = Certificate::from_der(leaf_der)
        .map_err(|e| TeeError::CertChainInvalid(format!("invalid leaf DER: {e}")))?;

    let mut certs = Vec::with_capacity(chain_ders.len() + 1);
    certs.push(leaf);
    for (i, der_bytes) in chain_ders.iter().enumerate() {
        let cert = Certificate::from_der(der_bytes)
            .map_err(|e| TeeError::CertChainInvalid(format!("invalid chain cert {i}: {e}")))?;
        certs.push(cert);
    }

    let mut anchored = false;
    if let Some(last) = certs.last()
        && last.to_der().ok().as_deref() == Some(pinned_root_der)
    {
        anchored = true;
    }
    if !anchored {
        certs.push(pinned_root);
    }

    for window in certs.windows(2) {
        let child = &window[0];
        let issuer = &window[1];
        let issuer_pk_bytes = issuer
            .tbs_certificate
            .subject_public_key_info
            .subject_public_key
            .raw_bytes();
        let issuer_vk = VerifyingKey::from_sec1_bytes(issuer_pk_bytes)
            .map_err(|e| TeeError::CertChainInvalid(format!("issuer P-256 key invalid: {e}")))?;
        let tbs_bytes = child
            .tbs_certificate
            .to_der()
            .map_err(|e| TeeError::CertChainInvalid(format!("child TBS encode failed: {e}")))?;
        let sig = DerSignature::from_bytes(child.signature.raw_bytes())
            .map_err(|e| TeeError::CertChainInvalid(format!("child DER sig invalid: {e}")))?;
        issuer_vk
            .verify(&tbs_bytes, &sig)
            .map_err(|_| TeeError::CertChainInvalid("P-256 cert chain signature invalid".into()))?;
    }

    let top_der = certs
        .last()
        .unwrap()
        .to_der()
        .map_err(|e| TeeError::CertChainInvalid(format!("root encode: {e}")))?;
    if top_der != pinned_root_der {
        return Err(TeeError::CertChainInvalid(
            "certificate chain does not terminate at pinned root CA".into(),
        ));
    }

    let leaf_pk_bytes = certs[0]
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .raw_bytes();
    VerifyingKey::from_sec1_bytes(leaf_pk_bytes)
        .map_err(|e| TeeError::CertChainInvalid(format!("leaf P-256 key invalid: {e}")))
}

/// Shared test helper for building real X.509 certificates signed with P-384 or P-256.
#[cfg(test)]
pub(crate) mod test_pki {
    use der::Encode;
    use std::str::FromStr;
    use std::time::Duration;
    use x509_cert::builder::{Builder, CertificateBuilder, Profile};
    use x509_cert::name::Name;
    use x509_cert::serial_number::SerialNumber;
    use x509_cert::spki::SubjectPublicKeyInfoOwned;
    use x509_cert::time::Validity;

    pub fn build_p384_cert(
        subject_cn: &str,
        issuer_cn: &str,
        subject_vk: &p384::ecdsa::VerifyingKey,
        issuer_sk: &p384::ecdsa::SigningKey,
        serial: u64,
        is_ca: bool,
    ) -> Vec<u8> {
        let subject = Name::from_str(&format!("CN={subject_cn}")).unwrap();
        let issuer = Name::from_str(&format!("CN={issuer_cn}")).unwrap();
        let spki = SubjectPublicKeyInfoOwned::from_key(*subject_vk).unwrap();
        let profile = if is_ca {
            Profile::Root
        } else {
            Profile::Leaf {
                issuer,
                enable_key_agreement: false,
                enable_key_encipherment: false,
            }
        };
        let signer = p384::ecdsa::SigningKey::from(issuer_sk.clone());
        let builder = CertificateBuilder::new(
            profile,
            SerialNumber::from(serial),
            Validity::from_now(Duration::from_secs(86_400 * 365)).unwrap(),
            subject,
            spki,
            &signer,
        )
        .unwrap();
        let cert = builder.build::<p384::ecdsa::DerSignature>().unwrap();
        cert.to_der().unwrap()
    }

    pub fn build_p256_cert(
        subject_cn: &str,
        issuer_cn: &str,
        subject_vk: &p256::ecdsa::VerifyingKey,
        issuer_sk: &p256::ecdsa::SigningKey,
        serial: u64,
        is_ca: bool,
    ) -> Vec<u8> {
        let subject = Name::from_str(&format!("CN={subject_cn}")).unwrap();
        let issuer = Name::from_str(&format!("CN={issuer_cn}")).unwrap();
        let spki = SubjectPublicKeyInfoOwned::from_key(*subject_vk).unwrap();
        let profile = if is_ca {
            Profile::Root
        } else {
            Profile::Leaf {
                issuer,
                enable_key_agreement: false,
                enable_key_encipherment: false,
            }
        };
        let signer = p256::ecdsa::SigningKey::from(issuer_sk.clone());
        let builder = CertificateBuilder::new(
            profile,
            SerialNumber::from(serial),
            Validity::from_now(Duration::from_secs(86_400 * 365)).unwrap(),
            subject,
            spki,
            &signer,
        )
        .unwrap();
        let cert = builder.build::<p256::ecdsa::DerSignature>().unwrap();
        cert.to_der().unwrap()
    }
}
