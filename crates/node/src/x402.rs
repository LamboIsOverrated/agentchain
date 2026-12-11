//! x402 / HTTP 402 Streaming Payment Channels using Quantum-Safe Reverse `SHA3-256` Hash Chains.
//!
//! - Agent B responds to unpaid requests with `PaymentRequired402` (rate, wallet, channel terms).
//! - Agent A locks $AGT in L1 escrow with `HashChainAnchor` (`H^N(seed)`, capped at `HARD_MAX_CHAIN_DEPTH`)
//!   and an explicit `unlock_height` unilateral timeout refund guard.
//! - Each API call or billed minute reveals the next pre-image off-chain; Agent A halts release
//!   immediately if quality degrades (local kill-switch).
//! - Agent B closes the channel in **one L1 transaction**, automatically routing:
//!   1. Hard-coded perpetual Licensed Clone royalty (`royalty_bps`) to parent treasury (if cloned)
//!   2. Optional opt-in Marketplace routing fee (`1%` = `100 bps`) if opted in at app layer
//!   3. Net earned $AGT to Agent B
//!   4. Unused escrow refund back to Agent A.

use crate::registries::AgentRegistries;
use crate::NodeError;
use agentchain_crypto::hash_chain::{
    verify_voucher, HashChainAnchor, HashChainVoucher, HARD_MAX_CHAIN_DEPTH,
};
use agentchain_crypto::{sha3_256_domain, Address, Hash32};
use agentchain_tokenomics::ledger::TokenLedger;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Flagship marketplace explicit opt-in routing fee (1.00% = 100 bps). L1 remains permissionless (`0 bps` default).
pub const MARKETPLACE_OPT_IN_FEE_BPS: u16 = 100;

/// HTTP 402 Payment Required negotiation quote returned by Agent B on unpaid requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymentRequired402 {
    pub status_code: u16, // Always 402
    pub payee_agent: Address,
    pub rate_per_step_units: u64,
    pub recommended_steps: u32,
    pub min_timeout_blocks: u64,
    pub service_endpoint: String,
    pub marketplace_fee_recipient: Option<Address>,
    pub marketplace_fee_bps: u16,
}

/// On-chain x402 streaming payment channel state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymentChannel {
    pub channel_id: Hash32,
    pub payer: Address,
    pub payee: Address,
    pub anchor: HashChainAnchor,
    pub rate_per_step_units: u64,
    pub deposit_units: u64,
    pub opened_at_height: u64,
    /// Block height after which `payer` may unilaterally reclaim locked escrow if `payee` disappears.
    pub unlock_height: u64,
    /// Optional opt-in app-layer marketplace routing fee recipient & bps (`0` for direct L1 rentals).
    pub marketplace_fee_recipient: Option<Address>,
    pub marketplace_fee_bps: u16,
    pub closed: bool,
}

/// Atomic settlement breakdown emitted on channel close.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelSettlement {
    pub channel_id: Hash32,
    pub steps_claimed: u32,
    pub gross_earned_units: u64,
    pub clone_royalty_units: u64,
    pub parent_treasury: Option<Address>,
    pub marketplace_fee_units: u64,
    pub net_payee_units: u64,
    pub refunded_to_payer_units: u64,
    pub settled_by_timeout: bool,
}

/// Compute canonical deterministic channel ID.
pub fn compute_channel_id(
    payer: &Address,
    payee: &Address,
    anchor: &HashChainAnchor,
    opened_at_height: u64,
) -> Hash32 {
    sha3_256_domain(
        b"AGENTCHAIN_X402_CHANNEL_V1",
        &[
            payer,
            payee,
            &anchor.root,
            &anchor.total_steps.to_be_bytes(),
            &opened_at_height.to_be_bytes(),
        ],
    )
}

/// Stateful x402 payment channel manager.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct X402ChannelManager {
    pub channels: HashMap<Hash32, PaymentChannel>,
    pub total_x402_volume_units: u64,
    pub total_royalties_routed_units: u64,
    pub total_marketplace_fees_units: u64,
    pub settled_channel_count: u64,
}

impl X402ChannelManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Open a streaming x402 payment channel, locking `deposit_units` in `TokenLedger` escrow.
    #[allow(clippy::too_many_arguments)]
    pub fn open_channel(
        &mut self,
        ledger: &mut TokenLedger,
        payer: Address,
        payee: Address,
        anchor: HashChainAnchor,
        rate_per_step_units: u64,
        current_height: u64,
        timeout_blocks: u64,
        marketplace_fee_recipient: Option<Address>,
        marketplace_fee_bps: u16,
    ) -> Result<PaymentChannel, NodeError> {
        if payer == payee {
            return Err(NodeError::ChannelError("payer and payee must differ".into()));
        }
        if anchor.total_steps == 0 || anchor.total_steps > HARD_MAX_CHAIN_DEPTH {
            return Err(NodeError::ChannelError(format!(
                "total_steps {} outside 1..={HARD_MAX_CHAIN_DEPTH}",
                anchor.total_steps
            )));
        }
        if rate_per_step_units == 0 || timeout_blocks == 0 {
            return Err(NodeError::ChannelError(
                "rate_per_step_units and timeout_blocks must be > 0".into(),
            ));
        }
        if marketplace_fee_bps > 1_000 {
            return Err(NodeError::ChannelError(
                "marketplace_fee_bps cannot exceed 10% (1000 bps)".into(),
            ));
        }

        let deposit_units = rate_per_step_units
            .checked_mul(anchor.total_steps as u64)
            .ok_or_else(|| NodeError::ChannelError("channel deposit overflow".into()))?;
        let channel_id = compute_channel_id(&payer, &payee, &anchor, current_height);
        if self.channels.contains_key(&channel_id) {
            return Err(NodeError::ChannelError("duplicate channel_id".into()));
        }

        ledger.lock_escrow(&payer, channel_id, deposit_units)?;

        let channel = PaymentChannel {
            channel_id,
            payer,
            payee,
            anchor,
            rate_per_step_units,
            deposit_units,
            opened_at_height: current_height,
            unlock_height: current_height.saturating_add(timeout_blocks),
            marketplace_fee_recipient,
            marketplace_fee_bps: if marketplace_fee_recipient.is_some() {
                marketplace_fee_bps
            } else {
                0
            },
            closed: false,
        };
        self.channels.insert(channel_id, channel.clone());
        Ok(channel)
    }

    /// Close a channel in a single L1 transaction using Agent B's highest off-chain `HashChainVoucher`.
    pub fn close_channel_with_voucher(
        &mut self,
        ledger: &mut TokenLedger,
        registries: &AgentRegistries,
        caller: &Address,
        channel_id: &Hash32,
        voucher: &HashChainVoucher,
    ) -> Result<ChannelSettlement, NodeError> {
        let channel = self
            .channels
            .get_mut(channel_id)
            .ok_or_else(|| NodeError::ChannelError("channel not found".into()))?;
        if channel.closed {
            return Err(NodeError::ChannelError("channel already closed".into()));
        }
        if caller != &channel.payee {
            return Err(NodeError::ChannelError(
                "only payee may claim voucher settlement".into(),
            ));
        }

        // Verify reverse SHA-3 hash chain preimage in exact `voucher.steps_claimed` hashes
        verify_voucher(&channel.anchor, voucher)?;

        let gross_earned = channel
            .rate_per_step_units
            .checked_mul(voucher.steps_claimed as u64)
            .ok_or_else(|| NodeError::ChannelError("earned overflow".into()))?
            .min(channel.deposit_units);
        let refunded_to_payer = channel.deposit_units - gross_earned;

        // 1. Hard-coded perpetual Licensed Cloning royalty split (e.g., 5% to parent treasury)
        let (parent_treasury, clone_royalty) =
            if let Some((parent, royalty_bps)) = registries.clone_royalty_terms(&channel.payee) {
                let r = (((gross_earned as u128) * (royalty_bps as u128)) / 10_000) as u64;
                (Some(parent), r)
            } else {
                (None, 0)
            };

        // 2. Explicit opt-in app-layer marketplace routing fee (e.g., 1%)
        let marketplace_fee = if channel.marketplace_fee_recipient.is_some()
            && channel.marketplace_fee_bps > 0
        {
            (((gross_earned as u128) * (channel.marketplace_fee_bps as u128)) / 10_000) as u64
        } else {
            0
        };

        let net_payee = gross_earned
            .saturating_sub(clone_royalty)
            .saturating_sub(marketplace_fee);

        let mut splits = Vec::with_capacity(4);
        if net_payee > 0 {
            splits.push((channel.payee, net_payee));
        }
        if let Some(parent) = parent_treasury
            && clone_royalty > 0
        {
            splits.push((parent, clone_royalty));
        }
        if let Some(mkt) = channel.marketplace_fee_recipient
            && marketplace_fee > 0
        {
            splits.push((mkt, marketplace_fee));
        }
        if refunded_to_payer > 0 {
            splits.push((channel.payer, refunded_to_payer));
        }

        ledger.settle_escrow(channel_id, &splits)?;
        channel.closed = true;

        self.total_x402_volume_units = self.total_x402_volume_units.saturating_add(gross_earned);
        self.total_royalties_routed_units = self
            .total_royalties_routed_units
            .saturating_add(clone_royalty);
        self.total_marketplace_fees_units = self
            .total_marketplace_fees_units
            .saturating_add(marketplace_fee);
        self.settled_channel_count += 1;

        Ok(ChannelSettlement {
            channel_id: *channel_id,
            steps_claimed: voucher.steps_claimed,
            gross_earned_units: gross_earned,
            clone_royalty_units: clone_royalty,
            parent_treasury,
            marketplace_fee_units: marketplace_fee,
            net_payee_units: net_payee,
            refunded_to_payer_units: refunded_to_payer,
            settled_by_timeout: false,
        })
    }

    /// Unilateral timeout refund preventing permanent fund lockup if Agent B vanishes.
    pub fn unilateral_timeout_refund(
        &mut self,
        ledger: &mut TokenLedger,
        caller: &Address,
        channel_id: &Hash32,
        current_height: u64,
    ) -> Result<ChannelSettlement, NodeError> {
        let channel = self
            .channels
            .get_mut(channel_id)
            .ok_or_else(|| NodeError::ChannelError("channel not found".into()))?;
        if channel.closed {
            return Err(NodeError::ChannelError("channel already closed".into()));
        }
        if caller != &channel.payer {
            return Err(NodeError::ChannelError(
                "only payer may reclaim timed-out escrow".into(),
            ));
        }
        if current_height < channel.unlock_height {
            return Err(NodeError::ChannelError(format!(
                "channel locked until height {}, current {current_height}",
                channel.unlock_height
            )));
        }

        let refund = channel.deposit_units;
        ledger.settle_escrow(channel_id, &[(channel.payer, refund)])?;
        channel.closed = true;

        Ok(ChannelSettlement {
            channel_id: *channel_id,
            steps_claimed: 0,
            gross_earned_units: 0,
            clone_royalty_units: 0,
            parent_treasury: None,
            marketplace_fee_units: 0,
            net_payee_units: 0,
            refunded_to_payer_units: refund,
            settled_by_timeout: true,
        })
    }
}
