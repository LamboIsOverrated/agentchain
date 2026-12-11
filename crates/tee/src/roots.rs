//! Production Hardware TEE Root CA Loader (PEM -> DER) & On-Chain TCB Collateral Registry.
//!
//! Supports pinning real AWS Nitro Root CA G1, Intel SGX/TDX Root CA, and AMD SEV-SNP ARK/ASK
//! PEM certificates, validating X.509 validity windows, and enforcing per-FMSPC / CPU-generation
//! TCB security floors on-chain.

use crate::{TeeError, TeeVendor};
use agentchain_crypto::{sha3_256, Hash32};
use der::DecodePem;
use der::Encode;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use x509_cert::Certificate;

/// Verified pinned hardware Root CA record stored on-chain in governance state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedRootCa {
    pub vendor: TeeVendor,
    pub label: String,
    pub der_bytes: Vec<u8>,
    pub sha3_fingerprint: Hash32,
    pub not_before_unix: u64,
    pub not_after_unix: u64,
}

/// On-chain TCB collateral floor entry (e.g. Intel FMSPC TCB Info / AMD Milan-Genoa-Turin TCB).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcbCollateralFloor {
    pub vendor: TeeVendor,
    /// Platform family identifier (e.g., `"intel-tdx-fmspc-00606a000000"`, `"amd-sev-snp-genoa"`).
    pub platform_id: String,
    pub min_tcb_version: u64,
    pub updated_at_secs: u64,
}

/// Parse an X.509 PEM certificate (e.g., AWS Nitro Root CA G1, Intel Root CA, AMD ARK),
/// extract its validity window, and compute its canonical SHA3-256 fingerprint.
pub fn parse_root_ca_pem(
    vendor: TeeVendor,
    label: impl Into<String>,
    pem_str: &str,
) -> Result<PinnedRootCa, TeeError> {
    let cert = Certificate::from_pem(pem_str)
        .map_err(|e| TeeError::CertChainInvalid(format!("invalid Root CA PEM: {e}")))?;
    let der_bytes = cert
        .to_der()
        .map_err(|e| TeeError::CertChainInvalid(format!("DER re-encode failed: {e}")))?;
    let not_before_unix = cert
        .tbs_certificate
        .validity
        .not_before
        .to_unix_duration()
        .as_secs();
    let not_after_unix = cert
        .tbs_certificate
        .validity
        .not_after
        .to_unix_duration()
        .as_secs();

    Ok(PinnedRootCa {
        vendor,
        label: label.into(),
        sha3_fingerprint: sha3_256(&der_bytes),
        der_bytes,
        not_before_unix,
        not_after_unix,
    })
}

/// Governance-managed on-chain Root CA & TCB Collateral Registry for multi-vendor TEEs.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct TcbCollateralRegistry {
    pub pinned_roots: HashMap<TeeVendor, Vec<PinnedRootCa>>,
    pub platform_tcb_floors: HashMap<(TeeVendor, String), TcbCollateralFloor>,
    pub revoked_cert_fingerprints: std::collections::HashSet<Hash32>,
}

impl TcbCollateralRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Pin a verified hardware Root CA certificate from PEM.
    pub fn pin_root_pem(
        &mut self,
        vendor: TeeVendor,
        label: impl Into<String>,
        pem_str: &str,
    ) -> Result<PinnedRootCa, TeeError> {
        let root = parse_root_ca_pem(vendor, label, pem_str)?;
        self.pinned_roots.entry(vendor).or_default().push(root.clone());
        Ok(root)
    }

    /// Register or raise the minimum required TCB version for a hardware platform family.
    pub fn set_platform_tcb_floor(
        &mut self,
        vendor: TeeVendor,
        platform_id: impl Into<String>,
        min_tcb_version: u64,
        updated_at_secs: u64,
    ) {
        let pid = platform_id.into();
        self.platform_tcb_floors.insert(
            (vendor, pid.clone()),
            TcbCollateralFloor {
                vendor,
                platform_id: pid,
                min_tcb_version,
                updated_at_secs,
            },
        );
    }

    /// Revoke a compromised intermediate or leaf certificate by SHA3-256 DER fingerprint.
    pub fn revoke_certificate(&mut self, cert_der: &[u8]) {
        self.revoked_cert_fingerprints.insert(sha3_256(cert_der));
    }

    /// Check that a pinned root CA is valid at `now_secs` and not revoked.
    pub fn validate_root_active(
        &self,
        vendor: TeeVendor,
        root_der: &[u8],
        now_secs: u64,
    ) -> Result<(), TeeError> {
        let fp = sha3_256(root_der);
        if self.revoked_cert_fingerprints.contains(&fp) {
            return Err(TeeError::CertChainInvalid("root certificate is revoked".into()));
        }
        let roots = self
            .pinned_roots
            .get(&vendor)
            .ok_or_else(|| TeeError::CertChainInvalid(format!("no pinned roots for {vendor:?}")))?;
        let found = roots
            .iter()
            .find(|r| r.sha3_fingerprint == fp)
            .ok_or_else(|| TeeError::CertChainInvalid("root CA not in pinned registry".into()))?;
        if now_secs < found.not_before_unix || now_secs > found.not_after_unix {
            return Err(TeeError::CertChainInvalid(
                "pinned root CA is expired or not yet valid".into(),
            ));
        }
        Ok(())
    }

    /// Check platform TCB floor for a specific hardware platform family.
    pub fn check_platform_tcb(
        &self,
        vendor: TeeVendor,
        platform_id: &str,
        actual_tcb: u64,
    ) -> Result<(), TeeError> {
        if let Some(floor) = self
            .platform_tcb_floors
            .get(&(vendor, platform_id.to_string()))
            && actual_tcb < floor.min_tcb_version
        {
            return Err(TeeError::TcbVersionTooLow {
                vendor,
                actual: actual_tcb,
                minimum: floor.min_tcb_version,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_pki::build_p384_cert;
    use der::pem::LineEnding;
    use der::{Decode, EncodePem};
    use p384::ecdsa::SigningKey;
    use rand_core::OsRng;

    #[test]
    fn root_ca_pem_pinning_revocation_and_platform_tcb_floor() {
        let sk = SigningKey::random(&mut OsRng);
        let der = build_p384_cert("aws-nitro-root-g1", "aws-nitro-root-g1", sk.verifying_key(), &sk, 1, true);
        let cert = Certificate::from_der(&der).unwrap();
        let pem = cert.to_pem(LineEnding::LF).unwrap();

        let mut reg = TcbCollateralRegistry::new();
        let pinned = reg
            .pin_root_pem(TeeVendor::AwsNitro, "AWS Nitro Root G1", &pem)
            .unwrap();
        assert_eq!(pinned.der_bytes, der);

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        reg.validate_root_active(TeeVendor::AwsNitro, &der, now + 60)
            .unwrap();

        // Platform TCB enforcement
        reg.set_platform_tcb_floor(TeeVendor::AmdSevSnp, "amd-genoa", 15, now);
        assert!(reg.check_platform_tcb(TeeVendor::AmdSevSnp, "amd-genoa", 15).is_ok());
        assert!(matches!(
            reg.check_platform_tcb(TeeVendor::AmdSevSnp, "amd-genoa", 12),
            Err(TeeError::TcbVersionTooLow { actual: 12, minimum: 15, .. })
        ));

        // Revocation immediately invalidates the pinned root
        reg.revoke_certificate(&der);
        assert!(matches!(
            reg.validate_root_active(TeeVendor::AwsNitro, &der, now + 60),
            Err(TeeError::CertChainInvalid(_))
        ));
    }
}
