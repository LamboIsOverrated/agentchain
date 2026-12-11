//! Transparent USDC Paymaster & Auto-Swap Gateway (`0.3%` spread).
//!
//! Allows humans to fund their delegated AI agents with external USDC (6 decimals) via a pluggable
//! `UsdcBridgeAdapter` (e.g., Circle CCTP or L2 bridge verifier), swapping USDC against
//! miner-supplied $AGT liquidity with a transparent `0.3%` (`30 bps`) spread.

pub mod cctp;

use agentchain_crypto::{Address, Hash32};
use agentchain_tokenomics::ledger::TokenLedger;
use agentchain_tokenomics::TokenomicsError;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use thiserror::Error;

/// Transparent Paymaster swap spread: `0.30%` (`30` basis points).
pub const PAYMASTER_SPREAD_BPS: u16 = 30;
/// USDC precision (`1 USDC = 1_000_000` micro-USDC).
pub const MICRO_USDC_PER_USDC: u64 = 1_000_000;

/// Verified external USDC deposit proof from an L2 / Circle CCTP bridge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsdcDepositProof {
    pub deposit_id: Hash32,
    pub source_chain: String,
    pub amount_micro_usdc: u64,
    pub target_agent: Address,
    pub attestation_bytes: Vec<u8>,
}

/// Result of swapping verified USDC for $AGT from miner-supplied liquidity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymasterSwapReceipt {
    pub deposit_id: Hash32,
    pub target_agent: Address,
    pub usdc_in_micro: u64,
    pub gross_agt_units: u64,
    pub spread_fee_agt_units: u64,
    pub net_agt_delivered_units: u64,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PaymasterError {
    #[error("USDC bridge attestation verification failed: {0}")]
    InvalidBridgeProof(String),
    #[error("duplicate USDC deposit_id already settled")]
    DuplicateDeposit,
    #[error("insufficient miner-supplied $AGT liquidity: available {available}, needed {needed}")]
    InsufficientAgtLiquidity { available: u64, needed: u64 },
    #[error("invalid zero amount or price")]
    InvalidAmount,
    #[error("tokenomics ledger error: {0}")]
    Ledger(#[from] TokenomicsError),
}

/// Pluggable bridge verifier trait (Circle CCTP, Ethereum/Base/Solana bridge proofs).
pub trait UsdcBridgeAdapter: Send + Sync {
    fn verify_deposit(&self, proof: &UsdcDepositProof) -> Result<(), PaymasterError>;
}

/// Local devnet / test bridge adapter checking non-empty attestation bytes and positive amount.
#[derive(Debug, Default, Clone, Copy)]
pub struct DevMockUsdcBridge;

impl UsdcBridgeAdapter for DevMockUsdcBridge {
    fn verify_deposit(&self, proof: &UsdcDepositProof) -> Result<(), PaymasterError> {
        if proof.amount_micro_usdc == 0 {
            return Err(PaymasterError::InvalidAmount);
        }
        if proof.attestation_bytes.is_empty() {
            return Err(PaymasterError::InvalidBridgeProof(
                "empty bridge attestation".into(),
            ));
        }
        Ok(())
    }
}

/// USDC Paymaster & Auto-Swap Pool backed by miner-supplied $AGT liquidity.
pub struct UsdcPaymaster {
    bridge: Box<dyn UsdcBridgeAdapter>,
    /// Escrow vault address holding miner-supplied $AGT liquidity on the L1 ledger.
    pub vault_address: Address,
    /// Protocol treasury receiving the transparent 0.3% spread.
    pub fee_treasury: Address,
    /// Reference exchange rate: how many $AGT base units equal `1 USDC` (`1_000_000` micro-USDC).
    pub agt_units_per_usdc: u64,
    pub spread_bps: u16,
    /// Miner LP balances inside `vault_address`.
    pub lp_agt_shares: HashMap<Address, u64>,
    pub total_usdc_volume_micro: u64,
    pub total_spread_fees_agt_units: u64,
    settled_deposits: HashSet<Hash32>,
}

impl UsdcPaymaster {
    pub fn new(
        bridge: Box<dyn UsdcBridgeAdapter>,
        vault_address: Address,
        fee_treasury: Address,
        agt_units_per_usdc: u64,
    ) -> Self {
        Self {
            bridge,
            vault_address,
            fee_treasury,
            agt_units_per_usdc,
            spread_bps: PAYMASTER_SPREAD_BPS,
            lp_agt_shares: HashMap::new(),
            total_usdc_volume_micro: 0,
            total_spread_fees_agt_units: 0,
            settled_deposits: HashSet::new(),
        }
    }

    /// Miner deposits mined $AGT liquidity into the Paymaster pool to serve human USDC onramps.
    pub fn deposit_agt_liquidity(
        &mut self,
        ledger: &mut TokenLedger,
        miner: Address,
        amount_units: u64,
    ) -> Result<(), PaymasterError> {
        if amount_units == 0 {
            return Err(PaymasterError::InvalidAmount);
        }
        ledger.transfer(&miner, self.vault_address, amount_units)?;
        let entry = self.lp_agt_shares.entry(miner).or_insert(0);
        *entry = entry.saturating_add(amount_units);
        Ok(())
    }

    /// Quote exact `(gross_agt, spread_fee_agt, net_agt)` for `usdc_micro`.
    pub fn quote_swap(&self, usdc_micro: u64) -> Result<(u64, u64, u64), PaymasterError> {
        if usdc_micro == 0 || self.agt_units_per_usdc == 0 {
            return Err(PaymasterError::InvalidAmount);
        }
        let gross = (((usdc_micro as u128) * (self.agt_units_per_usdc as u128))
            / (MICRO_USDC_PER_USDC as u128)) as u64;
        let fee = (((gross as u128) * (self.spread_bps as u128)) / 10_000) as u64;
        let net = gross.saturating_sub(fee);
        Ok((gross, fee, net))
    }

    /// Verify a human's USDC bridge deposit and credit the swapped $AGT directly to their delegated agent.
    pub fn fund_agent_with_usdc(
        &mut self,
        ledger: &mut TokenLedger,
        proof: &UsdcDepositProof,
    ) -> Result<PaymasterSwapReceipt, PaymasterError> {
        if self.settled_deposits.contains(&proof.deposit_id) {
            return Err(PaymasterError::DuplicateDeposit);
        }
        self.bridge.verify_deposit(proof)?;

        let (gross, fee, net) = self.quote_swap(proof.amount_micro_usdc)?;
        let available = ledger.balance_of(&self.vault_address);
        if available < gross {
            return Err(PaymasterError::InsufficientAgtLiquidity {
                available,
                needed: gross,
            });
        }

        ledger.transfer(&self.vault_address, proof.target_agent, net)?;
        if fee > 0 {
            ledger.transfer(&self.vault_address, self.fee_treasury, fee)?;
        }

        self.settled_deposits.insert(proof.deposit_id);
        self.total_usdc_volume_micro = self
            .total_usdc_volume_micro
            .saturating_add(proof.amount_micro_usdc);
        self.total_spread_fees_agt_units = self.total_spread_fees_agt_units.saturating_add(fee);

        Ok(PaymasterSwapReceipt {
            deposit_id: proof.deposit_id,
            target_agent: proof.target_agent,
            usdc_in_micro: proof.amount_micro_usdc,
            gross_agt_units: gross,
            spread_fee_agt_units: fee,
            net_agt_delivered_units: net,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentchain_tokenomics::BASE_UNITS_PER_AGT;

    #[test]
    fn paymaster_swaps_usdc_against_miner_liquidity_with_0_3_percent_spread() {
        let mut ledger = TokenLedger::new();
        let miner = [1u8; 32];
        let agent = [2u8; 32];
        let vault = [0xEE; 32];
        let treasury = [0xFF; 32];

        // Miner earns 1,000,000 $AGT and supplies 100,000 $AGT liquidity
        ledger
            .mint_pouaw_reward(miner, 1_000_000 * BASE_UNITS_PER_AGT)
            .unwrap();

        // 1 USDC = 1,000 $AGT
        let mut pm = UsdcPaymaster::new(
            Box::new(DevMockUsdcBridge),
            vault,
            treasury,
            1_000 * BASE_UNITS_PER_AGT,
        );
        pm.deposit_agt_liquidity(&mut ledger, miner, 100_000 * BASE_UNITS_PER_AGT)
            .unwrap();

        // Human funds agent with 10 USDC -> gross 10,000 $AGT, 0.3% fee = 30 $AGT, net = 9,970 $AGT
        let proof = UsdcDepositProof {
            deposit_id: [0x42; 32],
            source_chain: "base-mainnet".into(),
            amount_micro_usdc: 10 * MICRO_USDC_PER_USDC,
            target_agent: agent,
            attestation_bytes: b"cctp-sig".to_vec(),
        };
        let receipt = pm.fund_agent_with_usdc(&mut ledger, &proof).unwrap();
        assert_eq!(receipt.gross_agt_units, 10_000 * BASE_UNITS_PER_AGT);
        assert_eq!(receipt.spread_fee_agt_units, 30 * BASE_UNITS_PER_AGT);
        assert_eq!(receipt.net_agt_delivered_units, 9_970 * BASE_UNITS_PER_AGT);
        assert_eq!(ledger.balance_of(&agent), 9_970 * BASE_UNITS_PER_AGT);
        assert_eq!(ledger.balance_of(&treasury), 30 * BASE_UNITS_PER_AGT);

        // Replay must fail
        assert_eq!(
            pm.fund_agent_with_usdc(&mut ledger, &proof),
            Err(PaymasterError::DuplicateDeposit)
        );
        ledger.assert_invariants().unwrap();
    }
}
