//! Quantum-safe reverse `SHA3-256` hash chains for x402 / HTTP 402 streaming micropayments.
//!
//! Security hardening:
//! - Chain length is bounded (`HARD_MAX_CHAIN_DEPTH`) so validator channel-close verification
//!   cannot be DoSed by unbounded linear hashing.

use crate::{sha3_256, CryptoError, Hash32};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Default safe depth for a single x402 streaming channel.
pub const DEFAULT_MAX_CHAIN_DEPTH: u32 = 4_096;

/// Protocol-wide hard upper bound on chain depth to prevent validator $O(N)$ verification DoS.
pub const HARD_MAX_CHAIN_DEPTH: u32 = 16_384;

/// On-chain commitment stored when opening an HTTP 402 payment channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashChainAnchor {
    /// Final hash `H^total_steps(seed)`.
    pub root: Hash32,
    /// Total billable ticks committed in this channel.
    pub total_steps: u32,
}

/// Off-chain micropayment voucher revealed from Agent A to Agent B per call / time slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashChainVoucher {
    /// Cumulative number of ticks paid (`1..=total_steps`).
    pub steps_claimed: u32,
    /// Pre-image `H^(total_steps - steps_claimed)(seed)`.
    pub preimage: Hash32,
}

/// Private reverse hash chain held by the paying agent (Agent A).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct HashChain {
    /// `links[0] = seed`, `links[k] = H^k(seed)`, `links[total_steps] = anchor`.
    links: Vec<Hash32>,
}

impl HashChain {
    /// Generate a new reverse hash chain using OS cryptographic randomness.
    pub fn generate_random(total_steps: u32) -> Result<Self, CryptoError> {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let chain = Self::from_seed(seed, total_steps);
        seed.zeroize();
        chain
    }

    /// Deterministically build a hash chain of length `total_steps` from `seed`.
    pub fn from_seed(seed: Hash32, total_steps: u32) -> Result<Self, CryptoError> {
        if total_steps == 0 {
            return Err(CryptoError::HashChainError(
                "total_steps must be at least 1".into(),
            ));
        }
        if total_steps > HARD_MAX_CHAIN_DEPTH {
            return Err(CryptoError::HashChainError(format!(
                "total_steps {total_steps} exceeds HARD_MAX_CHAIN_DEPTH ({HARD_MAX_CHAIN_DEPTH})"
            )));
        }

        let mut links = Vec::with_capacity(total_steps as usize + 1);
        links.push(seed);
        let mut current = seed;
        for _ in 0..total_steps {
            current = sha3_256(&current);
            links.push(current);
        }
        Ok(Self { links })
    }

    /// Total number of billable steps in this chain.
    #[inline]
    pub fn total_steps(&self) -> u32 {
        (self.links.len() - 1) as u32
    }

    /// Public anchor `H^N(seed)` published on-chain when opening the payment channel.
    pub fn anchor(&self) -> HashChainAnchor {
        HashChainAnchor {
            root: *self.links.last().expect("chain always has >= 2 links"),
            total_steps: self.total_steps(),
        }
    }

    /// Reveal the voucher paying cumulatively `steps_claimed` (`1..=total_steps`).
    /// Agent A halts calling this immediately if Agent B returns poor quality (local kill-switch).
    pub fn reveal_voucher(&self, steps_claimed: u32) -> Result<HashChainVoucher, CryptoError> {
        let total = self.total_steps();
        if steps_claimed == 0 || steps_claimed > total {
            return Err(CryptoError::HashChainError(format!(
                "steps_claimed {steps_claimed} out of range 1..={total}"
            )));
        }
        let idx = (total - steps_claimed) as usize;
        Ok(HashChainVoucher {
            steps_claimed,
            preimage: self.links[idx],
        })
    }
}

/// Verify a hash-chain payment voucher against the on-chain `HashChainAnchor`.
/// Executes in exact `voucher.steps_claimed` `SHA3-256` evaluations.
pub fn verify_voucher(
    anchor: &HashChainAnchor,
    voucher: &HashChainVoucher,
) -> Result<(), CryptoError> {
    if anchor.total_steps == 0 || anchor.total_steps > HARD_MAX_CHAIN_DEPTH {
        return Err(CryptoError::HashChainError(format!(
            "invalid anchor total_steps {}",
            anchor.total_steps
        )));
    }
    if voucher.steps_claimed == 0 || voucher.steps_claimed > anchor.total_steps {
        return Err(CryptoError::HashChainError(format!(
            "steps_claimed {} outside 1..={}",
            voucher.steps_claimed, anchor.total_steps
        )));
    }

    let mut hash = voucher.preimage;
    for _ in 0..voucher.steps_claimed {
        hash = sha3_256(&hash);
    }

    if hash == anchor.root {
        Ok(())
    } else {
        Err(CryptoError::VerificationFailed)
    }
}

/// Fast $O(\Delta)$ incremental verification used off-chain by Agent B when streaming vouchers
/// without re-hashing all the way back to the anchor.
pub fn verify_incremental_voucher(
    previous: &HashChainVoucher,
    next: &HashChainVoucher,
    total_steps: u32,
) -> Result<(), CryptoError> {
    if next.steps_claimed <= previous.steps_claimed || next.steps_claimed > total_steps {
        return Err(CryptoError::HashChainError(format!(
            "non-monotonic step progression: {} -> {} (max {total_steps})",
            previous.steps_claimed, next.steps_claimed
        )));
    }
    let delta = next.steps_claimed - previous.steps_claimed;
    let mut hash = next.preimage;
    for _ in 0..delta {
        hash = sha3_256(&hash);
    }
    if hash == previous.preimage {
        Ok(())
    } else {
        Err(CryptoError::VerificationFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_chain_streaming_and_incremental_verification() {
        let chain = HashChain::generate_random(100).expect("generate chain");
        let anchor = chain.anchor();

        let v1 = chain.reveal_voucher(1).expect("step 1");
        verify_voucher(&anchor, &v1).expect("v1 valid");

        let v25 = chain.reveal_voucher(25).expect("step 25");
        verify_voucher(&anchor, &v25).expect("v25 valid");
        verify_incremental_voucher(&v1, &v25, anchor.total_steps).expect("incremental valid");

        let v100 = chain.reveal_voucher(100).expect("step 100");
        verify_voucher(&anchor, &v100).expect("v100 valid");
        verify_incremental_voucher(&v25, &v100, anchor.total_steps).expect("incremental 25->100");

        // Wrong step claim with real preimage must fail
        let forged = HashChainVoucher {
            steps_claimed: 26,
            preimage: v25.preimage,
        };
        assert_eq!(verify_voucher(&anchor, &forged), Err(CryptoError::VerificationFailed));

        // Non-monotonic downgrade must fail
        assert!(verify_incremental_voucher(&v25, &v1, anchor.total_steps).is_err());
    }

    #[test]
    fn hash_chain_rejects_dos_depth_above_hard_cap() {
        let err = HashChain::from_seed([7u8; 32], HARD_MAX_CHAIN_DEPTH + 1);
        assert!(matches!(err, Err(CryptoError::HashChainError(_))));
    }
}
