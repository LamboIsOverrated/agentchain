//! Anti-Whale Defenses, Verified Multi-Winner Pool Distribution, Exponential Burn-to-Mine,
//! Post-Win Cooldown, Floating Registration Stake, and Genesis Bootstrap Gate.

use crate::{
    TokenomicsError, BASE_UNITS_PER_AGT, DEFAULT_POST_WIN_COOLDOWN_SECS,
    MAX_AGENT_HOURLY_WIN_DIVISOR,
};
use agentchain_crypto::Address;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Verified PoUAW winner entry eligible for a proportional share of the hourly emission pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedWinner {
    pub agent: Address,
    /// Deterministic task difficulty / quality score weight (`>= 1`).
    pub difficulty_weight: u64,
}

/// Result of distributing one hourly emission pool across verified winners under the 0.1% cap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochDistribution {
    /// Payout per winning agent (base units), strictly `<= hourly_pool / 1000`.
    pub payouts: Vec<(Address, u64)>,
    /// Total base units actually distributed to winners.
    pub total_distributed: u64,
    /// Unallocated base units rolling back into `remaining_supply` (e.g., if `< 1,000` winners).
    pub unallocated_rolled_back: u64,
}

/// Distribute `hourly_pool_units` proportionally across all **verified** PoUAW winners,
/// enforcing the non-negotiable `0.1%` (`hourly_pool / 1000`) per-agent hourly win cap.
///
/// Duplicate submissions from the same agent in the same epoch are merged before applying the
/// `0.1%` cap so an agent can never bypass the cap by splitting submissions.
pub fn distribute_verified_multi_winner_pool(
    hourly_pool_units: u64,
    winners: &[VerifiedWinner],
) -> Result<EpochDistribution, TokenomicsError> {
    if winners.is_empty() {
        return Err(TokenomicsError::NoVerifiedWinners);
    }
    if hourly_pool_units == 0 {
        return Ok(EpochDistribution {
            payouts: Vec::new(),
            total_distributed: 0,
            unallocated_rolled_back: 0,
        });
    }

    // Aggregate weights per unique agent (preserving deterministic insertion order)
    let mut order: Vec<Address> = Vec::new();
    let mut weights: HashMap<Address, u128> = HashMap::new();
    let mut total_weight: u128 = 0;

    for w in winners {
        if w.difficulty_weight == 0 {
            return Err(TokenomicsError::ZeroWinnerWeight);
        }
        let entry = weights.entry(w.agent).or_insert_with(|| {
            order.push(w.agent);
            0
        });
        *entry = entry
            .checked_add(w.difficulty_weight as u128)
            .ok_or(TokenomicsError::ArithmeticOverflow("agent weight"))?;
        total_weight = total_weight
            .checked_add(w.difficulty_weight as u128)
            .ok_or(TokenomicsError::ArithmeticOverflow("total weight"))?;
    }

    // Hard per-agent hourly win cap: 0.1% of the hour's emission pool
    let per_agent_cap = hourly_pool_units / MAX_AGENT_HOURLY_WIN_DIVISOR;
    let mut payouts = Vec::with_capacity(order.len());
    let mut total_distributed: u64 = 0;

    for agent in order {
        let w = weights[&agent];
        let raw_share = ((hourly_pool_units as u128) * w) / total_weight;
        let capped = (raw_share as u64).min(per_agent_cap);
        total_distributed = total_distributed
            .checked_add(capped)
            .ok_or(TokenomicsError::ArithmeticOverflow("total_distributed"))?;
        payouts.push((agent, capped));
    }

    let unallocated_rolled_back = hourly_pool_units
        .checked_sub(total_distributed)
        .ok_or(TokenomicsError::ArithmeticOverflow("unallocated_rolled_back"))?;

    Ok(EpochDistribution {
        payouts,
        total_distributed,
        unallocated_rolled_back,
    })
}

/// Configuration for exponential burn-to-mine, cooldowns, and genesis bootstrap gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AntiWhaleConfig {
    /// Base submission burn fee (`n = 1`) in base units (after bootstrap threshold is met).
    pub base_burn_fee_units: u64,
    /// Cooldown duration after winning a PoUAW reward (default: 600s = 10 minutes).
    pub post_win_cooldown_secs: u64,
    /// Cumulative minted $AGT threshold after which full $AGT burn & staking fees activate.
    /// Resolves the Epoch-0 zero-supply bootstrap deadlock while preserving 100% fair launch.
    pub genesis_bootstrap_threshold_units: u64,
}

impl Default for AntiWhaleConfig {
    fn default() -> Self {
        Self {
            base_burn_fee_units: 100 * BASE_UNITS_PER_AGT, // 100 $AGT base burn
            post_win_cooldown_secs: DEFAULT_POST_WIN_COOLDOWN_SECS,
            genesis_bootstrap_threshold_units: 10_000_000 * BASE_UNITS_PER_AGT, // 10M $AGT mined
        }
    }
}

/// Compute exponential burn-to-mine fee for the `submission_num`-th (`1`-indexed) submission
/// from the same agent within a single hourly epoch: `base_fee * 2^(n - 1)`.
pub fn exponential_burn_fee(base_fee: u64, submission_num: u32) -> Result<u64, TokenomicsError> {
    if submission_num == 0 {
        return Ok(0);
    }
    let shift = submission_num - 1;
    if shift >= 63 {
        return Err(TokenomicsError::SubmissionEscalationOverflow(submission_num));
    }
    let multiplier = 1u64 << shift;
    base_fee
        .checked_mul(multiplier)
        .ok_or(TokenomicsError::SubmissionEscalationOverflow(submission_num))
}

/// Per-agent intra-hour submission counter and cooldown tracker.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentMiningTracker {
    pub config: AntiWhaleConfig,
    /// Current hourly epoch number.
    pub current_hour: u64,
    /// Number of submissions by each agent in `current_hour`.
    submissions_this_hour: HashMap<Address, u32>,
    /// Cooldown expiry Unix timestamp per agent.
    cooldown_until: HashMap<Address, u64>,
}

impl AgentMiningTracker {
    pub fn new(config: AntiWhaleConfig) -> Self {
        Self {
            config,
            current_hour: 1,
            submissions_this_hour: HashMap::new(),
            cooldown_until: HashMap::new(),
        }
    }

    /// Advance to a new hourly epoch, resetting intra-hour submission escalation counters.
    pub fn advance_hour(&mut self, new_hour: u64) {
        if new_hour > self.current_hour {
            self.current_hour = new_hour;
            self.submissions_this_hour.clear();
        }
    }

    /// Check cooldown and calculate required burn fee for an agent's next submission.
    /// During Genesis Bootstrap (`total_minted_units < genesis_bootstrap_threshold_units`),
    /// burn fee is `0` so initial agents can mine the first $AGT without a chicken-and-egg deadlock.
    pub fn evaluate_submission(
        &mut self,
        agent: Address,
        now_secs: u64,
        agent_balance_units: u64,
        total_minted_units: u64,
    ) -> Result<u64, TokenomicsError> {
        if let Some(&until) = self.cooldown_until.get(&agent)
            && now_secs < until
        {
            return Err(TokenomicsError::AgentInCooldown {
                cooldown_until: until,
                now: now_secs,
            });
        }

        let next_n = self.submissions_this_hour.get(&agent).copied().unwrap_or(0) + 1;
        let fee = if total_minted_units < self.config.genesis_bootstrap_threshold_units {
            0
        } else {
            exponential_burn_fee(self.config.base_burn_fee_units, next_n)?
        };

        if fee > agent_balance_units {
            return Err(TokenomicsError::BurnFeeRejected {
                required_fee: fee,
                balance: agent_balance_units,
            });
        }

        self.submissions_this_hour.insert(agent, next_n);
        Ok(fee)
    }

    /// Put a winning agent into post-win cooldown (`now_secs + post_win_cooldown_secs`).
    pub fn record_win(&mut self, agent: Address, now_secs: u64) {
        let until = now_secs.saturating_add(self.config.post_win_cooldown_secs);
        self.cooldown_until.insert(agent, until);
    }
}

/// Surge-priced Floating Registration Stake controller that scales up sharply during bot floods
/// and decays smoothly during quiet epochs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FloatingRegistrationStake {
    pub current_stake_units: u64,
    pub min_stake_units: u64,
    pub max_stake_units: u64,
    /// Target normal registrations per hourly epoch.
    pub target_registrations_per_hour: u32,
    /// Surge multiplier numerator per excess factor (e.g., 15_000 = 1.50x in bps).
    pub surge_bps: u64,
    /// Quiet-epoch decay numerator (e.g., 9_000 = 0.90x in bps).
    pub decay_bps: u64,
}

impl Default for FloatingRegistrationStake {
    fn default() -> Self {
        Self {
            current_stake_units: 1_000 * BASE_UNITS_PER_AGT,
            min_stake_units: 1_000 * BASE_UNITS_PER_AGT,
            max_stake_units: 10_000_000 * BASE_UNITS_PER_AGT,
            target_registrations_per_hour: 50,
            surge_bps: 15_000, // +50% surge per flooded epoch
            decay_bps: 9_000,  // -10% decay per quiet epoch
        }
    }
}

impl FloatingRegistrationStake {
    /// Required registration stake at current `total_minted_units` (returns `0` during Genesis
    /// Bootstrap before `bootstrap_threshold` so Epoch-0 agents can register without pre-mine).
    pub fn required_stake(&self, total_minted_units: u64, bootstrap_threshold: u64) -> u64 {
        if total_minted_units < bootstrap_threshold {
            0
        } else {
            self.current_stake_units
        }
    }

    /// Update the floating stake at the end of an epoch based on observed registration volume.
    pub fn adjust_epoch(&mut self, observed_registrations: u32) -> u64 {
        if observed_registrations > self.target_registrations_per_hour {
            // Scale surge proportionally to flood intensity (capped at 4x per single epoch)
            let overload_factor =
                ((observed_registrations as u128) / (self.target_registrations_per_hour.max(1) as u128))
                    .clamp(1, 4);
            let effective_bps = 10_000u128 + (self.surge_bps as u128 - 10_000) * overload_factor;
            let raised = ((self.current_stake_units as u128) * effective_bps) / 10_000;
            self.current_stake_units = (raised as u64).min(self.max_stake_units);
        } else if observed_registrations < self.target_registrations_per_hour {
            let decayed = ((self.current_stake_units as u128) * (self.decay_bps as u128)) / 10_000;
            self.current_stake_units = (decayed as u64).max(self.min_stake_units);
        }
        self.current_stake_units
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(id: u8) -> Address {
        [id; 32]
    }

    #[test]
    fn multi_winner_pool_enforces_0_1_percent_cap_and_rolls_back_remainder() {
        let hour1_pool = 10_000_000_000 * BASE_UNITS_PER_AGT; // 10B $AGT
        let cap = hour1_pool / 1_000; // 10M $AGT max per agent

        // 10 winners -> each capped at 0.1% (10M), total 100M distributed, 9.9B rolled back
        let winners: Vec<_> = (1..=10u8)
            .map(|i| VerifiedWinner {
                agent: addr(i),
                difficulty_weight: 100,
            })
            .collect();

        let dist = distribute_verified_multi_winner_pool(hour1_pool, &winners).unwrap();
        assert_eq!(dist.payouts.len(), 10);
        for (_, payout) in &dist.payouts {
            assert_eq!(*payout, cap);
        }
        assert_eq!(dist.total_distributed, 10 * cap);
        assert_eq!(dist.unallocated_rolled_back, hour1_pool - 10 * cap);
    }

    #[test]
    fn duplicate_agent_entries_cannot_bypass_0_1_percent_cap() {
        let pool = 1_000_000 * BASE_UNITS_PER_AGT;
        let cap = pool / 1_000;
        let whale = addr(99);
        let winners = vec![
            VerifiedWinner { agent: whale, difficulty_weight: 500 },
            VerifiedWinner { agent: whale, difficulty_weight: 500 },
            VerifiedWinner { agent: addr(2), difficulty_weight: 100 },
        ];
        let dist = distribute_verified_multi_winner_pool(pool, &winners).unwrap();
        let whale_payout = dist.payouts.iter().find(|(a, _)| *a == whale).unwrap().1;
        assert_eq!(whale_payout, cap);
    }

    #[test]
    fn exponential_burn_rejects_whale_sweep_and_enforces_cooldown() {
        let mut tracker = AgentMiningTracker::new(AntiWhaleConfig {
            base_burn_fee_units: 100 * BASE_UNITS_PER_AGT,
            post_win_cooldown_secs: 600,
            genesis_bootstrap_threshold_units: 1_000 * BASE_UNITS_PER_AGT,
        });
        let whale = addr(1);
        let minted_post_bootstrap = 50_000 * BASE_UNITS_PER_AGT;
        let mut balance = 10_000 * BASE_UNITS_PER_AGT; // 10,000 $AGT

        // 1: 100, 2: 200, 3: 400, 4: 800, 5: 1600, 6: 3200 -> cumulative = 6300; 7th requires 6400 > 3700 left!
        let expected_fees = [100, 200, 400, 800, 1_600, 3_200];
        for (i, exp) in expected_fees.iter().enumerate() {
            let fee = tracker
                .evaluate_submission(whale, 1_000 + i as u64, balance, minted_post_bootstrap)
                .unwrap();
            assert_eq!(fee, exp * BASE_UNITS_PER_AGT);
            balance -= fee;
        }

        // 7th intra-hour submission requires 6,400 $AGT > remaining 3,700 $AGT -> REJECTED!
        let err = tracker
            .evaluate_submission(whale, 1_010, balance, minted_post_bootstrap)
            .unwrap_err();
        assert!(matches!(err, TokenomicsError::BurnFeeRejected { .. }));

        // Cooldown enforcement after win
        tracker.advance_hour(2);
        tracker.record_win(whale, 2_000);
        assert!(matches!(
            tracker.evaluate_submission(whale, 2_599, 1_000_000 * BASE_UNITS_PER_AGT, minted_post_bootstrap),
            Err(TokenomicsError::AgentInCooldown { cooldown_until: 2_600, .. })
        ));
        // Allowed at exactly 2,600
        assert!(tracker
            .evaluate_submission(whale, 2_600, 1_000_000 * BASE_UNITS_PER_AGT, minted_post_bootstrap)
            .is_ok());
    }

    #[test]
    fn floating_registration_stake_surges_on_bot_flood_and_decays_when_quiet() {
        let mut stake = FloatingRegistrationStake::default();
        let initial = stake.current_stake_units;

        // Bot flood: 200 registrations vs target 50 (4x overload)
        let surged = stake.adjust_epoch(200);
        assert!(surged > initial * 2);

        // Quiet epochs smoothly decay back down
        let after_quiet = stake.adjust_epoch(5);
        assert!(after_quiet < surged);
    }
}
