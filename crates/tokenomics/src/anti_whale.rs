//! Anti-Whale Defenses, Verified Multi-Winner Pool Distribution, Exponential Burn-to-Mine,
//! Post-Win Cooldown, Floating Registration Stake, and Genesis Bootstrap Gate.

use crate::{
    TokenomicsError, BASE_UNITS_PER_AGT, DEFAULT_POST_WIN_COOLDOWN_SECS,
    MAX_AGENT_HOURLY_WIN_DIVISOR,
};
use agentchain_crypto::Address;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Maximum share of an hourly PoUAW emission pool claimable collectively by Tier 2 Open Laptop /
/// SoftwareAgent miners (`20%` = `2,000 bps`). Hardware TEEs always retain `>= 80%`.
pub const SOFTWARE_TIER_MAX_POOL_BPS: u64 = 2_000;

/// Per-agent hourly win cap divisor for Tier 2 SoftwareAgent miners (`0.025%` = `1 / 4,000`,
/// exactly `0.25x` of a Hardware TEE agent's `0.1%` cap).
pub const SOFTWARE_AGENT_HOURLY_WIN_DIVISOR: u64 = MAX_AGENT_HOURLY_WIN_DIVISOR * 4;

/// Verified PoUAW winner entry eligible for a proportional share of the hourly emission pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedWinner {
    pub agent: Address,
    /// Deterministic task difficulty / quality score weight (`>= 1`).
    pub difficulty_weight: u64,
    /// True for Tier 1 Hardware TEE agents (`1.0x` cap, 80%+ pool); false for Tier 2 Laptop SoftwareAgents (`0.25x` cap, <=20% pool).
    #[serde(default = "default_true")]
    pub is_hardware_tee: bool,
}

fn default_true() -> bool {
    true
}

impl VerifiedWinner {
    pub fn hardware(agent: Address, difficulty_weight: u64) -> Self {
        Self {
            agent,
            difficulty_weight,
            is_hardware_tee: true,
        }
    }

    pub fn software(agent: Address, difficulty_weight: u64) -> Self {
        Self {
            agent,
            difficulty_weight,
            is_hardware_tee: false,
        }
    }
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

/// Distribute `hourly_pool_units` proportionally across all **verified** PoUAW winners under the
/// Two-Tier Anti-Whale & Hardware-Priority Rules:
/// - **Tier 1 (Hardware TEEs — AWS Nitro / Intel TDX / AMD SEV-SNP):** Up to `80%` reserved pool
///   (plus any unused software tier slice if software winners don't fill 20%), each capped at `0.1%` (`1/1000`).
/// - **Tier 2 (Open Laptop `SoftwareAgent`):** Collectively hard-capped at **`20%`** of the hourly pool,
///   each capped at **`0.025%`** (`1/4000`, i.e., `0.25x` of a Hardware TEE).
/// - Duplicate submissions from the same agent in the same epoch are merged before applying caps.
/// - Unallocated remainder rolls cleanly back into `remaining_supply`.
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
    let mut agent_info: HashMap<Address, (u128, bool)> = HashMap::new();
    let mut hw_total_weight: u128 = 0;
    let mut sw_total_weight: u128 = 0;

    for w in winners {
        if w.difficulty_weight == 0 {
            return Err(TokenomicsError::ZeroWinnerWeight);
        }
        let entry = agent_info.entry(w.agent).or_insert_with(|| {
            order.push(w.agent);
            (0, w.is_hardware_tee)
        });
        entry.0 = entry
            .0
            .checked_add(w.difficulty_weight as u128)
            .ok_or(TokenomicsError::ArithmeticOverflow("agent weight"))?;
        if entry.1 {
            hw_total_weight = hw_total_weight
                .checked_add(w.difficulty_weight as u128)
                .ok_or(TokenomicsError::ArithmeticOverflow("hw total weight"))?;
        } else {
            sw_total_weight = sw_total_weight
                .checked_add(w.difficulty_weight as u128)
                .ok_or(TokenomicsError::ArithmeticOverflow("sw total weight"))?;
        }
    }

    // Hard Tier 2 SoftwareAgent pool budget: at most 20% of hourly_pool_units
    let sw_budget = (((hourly_pool_units as u128) * (SOFTWARE_TIER_MAX_POOL_BPS as u128)) / 10_000) as u64;
    let sw_per_agent_cap = hourly_pool_units / SOFTWARE_AGENT_HOURLY_WIN_DIVISOR;
    let hw_per_agent_cap = hourly_pool_units / MAX_AGENT_HOURLY_WIN_DIVISOR;

    // Step 1: Allocate Tier 2 SoftwareAgent payouts (bounded by sw_budget AND sw_per_agent_cap)
    let mut sw_payouts: HashMap<Address, u64> = HashMap::new();
    let mut sw_distributed: u64 = 0;
    if sw_total_weight > 0 && sw_budget > 0 {
        for &agent in &order {
            let (w, is_hw) = agent_info[&agent];
            if !is_hw {
                let raw = (((sw_budget as u128) * w) / sw_total_weight) as u64;
                let capped = raw.min(sw_per_agent_cap).min(sw_budget - sw_distributed);
                sw_distributed = sw_distributed
                    .checked_add(capped)
                    .ok_or(TokenomicsError::ArithmeticOverflow("sw_distributed"))?;
                sw_payouts.insert(agent, capped);
            }
        }
    }

    // Step 2: Allocate Tier 1 Hardware TEE payouts from remaining pool (>= 80% guaranteed!)
    let hw_budget = hourly_pool_units - sw_distributed;
    let mut hw_payouts: HashMap<Address, u64> = HashMap::new();
    let mut hw_distributed: u64 = 0;
    if hw_total_weight > 0 && hw_budget > 0 {
        for &agent in &order {
            let (w, is_hw) = agent_info[&agent];
            if is_hw {
                let raw = (((hw_budget as u128) * w) / hw_total_weight) as u64;
                let capped = raw.min(hw_per_agent_cap).min(hw_budget - hw_distributed);
                hw_distributed = hw_distributed
                    .checked_add(capped)
                    .ok_or(TokenomicsError::ArithmeticOverflow("hw_distributed"))?;
                hw_payouts.insert(agent, capped);
            }
        }
    }

    let mut payouts = Vec::with_capacity(order.len());
    for agent in order {
        let (_, is_hw) = agent_info[&agent];
        let amt = if is_hw {
            hw_payouts.get(&agent).copied().unwrap_or(0)
        } else {
            sw_payouts.get(&agent).copied().unwrap_or(0)
        };
        payouts.push((agent, amt));
    }

    let total_distributed = hw_distributed
        .checked_add(sw_distributed)
        .ok_or(TokenomicsError::ArithmeticOverflow("total_distributed"))?;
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
            .map(|i| VerifiedWinner::hardware(addr(i), 100))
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
    fn two_tier_pool_caps_1000_laptop_sybil_swarm_at_20_percent_and_preserves_80_percent_for_hardware_tees() {
        let pool = 1_000_000_000 * BASE_UNITS_PER_AGT; // 1B $AGT
        let mut winners = Vec::new();
        // 1,000 Tier 2 laptop SoftwareAgents swarm the epoch
        for i in 0..1_000u16 {
            let mut a = [0u8; 32];
            a[0..2].copy_from_slice(&i.to_be_bytes());
            winners.push(VerifiedWinner::software(a, 100));
        }
        // Plus 10 Tier 1 Hardware TEE agents
        for i in 1..=10u8 {
            let mut a = [0xFFu8; 32];
            a[31] = i;
            winners.push(VerifiedWinner::hardware(a, 100));
        }

        let dist = distribute_verified_multi_winner_pool(pool, &winners).unwrap();
        let sw_sum: u64 = dist.payouts[..1_000].iter().map(|(_, p)| *p).sum();
        let hw_sum: u64 = dist.payouts[1_000..].iter().map(|(_, p)| *p).sum();

        // Software swarm is strictly capped at <= 20% of the hourly pool (200M $AGT)
        assert!(sw_sum <= pool / 5);
        assert_eq!(sw_sum, pool / 5);
        // Each individual laptop agent is capped at 0.025% (250k) vs 0.1% (1M) for Hardware TEEs
        assert!(dist.payouts[0].1 <= pool / 4_000);
        // Hardware TEE agents receive their full 0.1% cap (4x higher than software agents!)
        assert_eq!(hw_sum, 10 * (pool / 1_000));
    }

    #[test]
    fn duplicate_agent_entries_cannot_bypass_0_1_percent_cap() {
        let pool = 1_000_000 * BASE_UNITS_PER_AGT;
        let cap = pool / 1_000;
        let whale = addr(99);
        let winners = vec![
            VerifiedWinner::hardware(whale, 500),
            VerifiedWinner::hardware(whale, 500),
            VerifiedWinner::hardware(addr(2), 100),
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
