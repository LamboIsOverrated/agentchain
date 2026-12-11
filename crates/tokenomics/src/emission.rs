//! 3-Stage Deterministic Integer-Exact Fair-Launch Emission Engine.
//!
//! - **Stage 0 — Ignition Gate (`0%` → `≤ 1%` / `10B $AGT` max warmup):**
//!   Emits a tiny flat warmup drip (`1M $AGT/hr`) until **both** quorum (`>= 1,000` verified TEE
//!   agents across `>= 3` hardware vendors) AND a **public 48-hour countdown** complete — blocking
//!   Day-1 stealth mining while building public launch momentum.
//! - **Stage 1 — 30-Day Genesis Sprint (`1%` → exact `95%` / `950B $AGT`):**
//!   Decays exponentially by **`0.415%` per hour (`~10%` every 24 hours)** across **~720 hours (30 days)**,
//!   clamping cleanly at exact `950B $AGT` so Stage 2 always receives its exact `50B $AGT`.
//!   (Also supports optional `enable_30d_bridge` and configurable `decay_num / decay_den`.)
//! - **Stage 2 — ~1,000-Year Scarcity Tail (Final `5%` / `50B $AGT`):**
//!   Binary halving every **27 years (`236,520` hours)** across **37 active eras (36 halvings, ~999 years)**
//!   until hourly issuance reaches `0` base units — never exceeding `10^18` base units (`u64` safe).

use crate::{
    TokenomicsError, BRIDGE_DURATION_HOURS, DEFAULT_IGNITION_AGENT_QUORUM,
    DEFAULT_IGNITION_COUNTDOWN_HOURS, DEFAULT_IGNITION_VENDOR_QUORUM, GEAR1_TARGET_MINED_UNITS,
    GEAR2_ERA1_HOURLY_RATE_UNITS, GEAR2_HALVING_INTERVAL_HOURS, IGNITION_WARMUP_CAP_UNITS,
    IGNITION_WARMUP_HOURLY_RATE_UNITS, MAX_SUPPLY_UNITS, STAGE1_30D_DECAY_DEN,
    STAGE1_30D_DECAY_NUM,
};
use serde::{Deserialize, Serialize};

/// Remaining Gear 1 budget threshold for the optional 30-day bridge (~79.8% mined).
const BRIDGE_START_GEAR1_REMAINING: u64 = 152_400_000_000_000_000;
const BRIDGE_DECAY_NUM: u128 = 98_632;
const BRIDGE_DECAY_DEN: u128 = 100_000;

/// Active emission stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EmissionGear {
    /// Stage 0: Warmup drip (<=1% supply) waiting for multi-vendor TEE agent quorum.
    Stage0IgnitionWaiting {
        active_agents: u32,
        required_agents: u32,
        distinct_vendors: u32,
        required_vendors: u32,
    },
    /// Stage 0 Armed: Quorum reached — public countdown ticking down to Stage 1 Ignition!
    Stage0IgnitionCountdown { hours_remaining: u64 },
    /// Stage 1: 30-Day Genesis Sprint (`-0.415%/hr` ≈ `-10%/day`, 1% -> exact 95%).
    Gear1GenesisSprint,
    /// Optional 30-day smooth exponential transition inside Stage 1 before 95%.
    Gear1Bridge30d { bridge_hour: u64 },
    /// Stage 2: 27-year halving scarcity tail (final 5% / 50B $AGT, ~999 years).
    Gear2ScarcityTail { era: u32, era_hour: u64 },
    /// All eras exhausted (`0` hourly issuance).
    Exhausted,
}

/// Genesis emission configuration supporting the 3-Stage Fair-Launch Curve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmissionConfig {
    /// Enable Stage 0 Ignition Gate (recommended `true` for mainnet & public testnet).
    pub enable_ignition_gate: bool,
    /// Verified TEE agents required to arm Stage 1 Ignition (default: `1,000`).
    pub ignition_required_agents: u32,
    /// Distinct hardware TEE vendors required to arm Ignition (default: `3`).
    pub ignition_required_vendors: u32,
    /// Public countdown hours after hitting quorum before Stage 1 fires (default: `48`).
    pub ignition_countdown_hours: u64,
    /// Flat warmup hourly emission during Stage 0 (default: `1M $AGT/hr`).
    pub ignition_warmup_hourly_units: u64,
    /// Hard cap on cumulative Stage 0 warmup issuance (default: `10B $AGT` = 1% of supply).
    pub ignition_warmup_cap_units: u64,
    /// Stage 1 hourly emission fraction numerator (default: `415` out of `100_000` = `0.415%/hr` ≈ `-10%/day`).
    pub stage1_decay_num: u64,
    /// Stage 1 hourly emission fraction denominator (default: `100_000`).
    pub stage1_decay_den: u64,
    /// Optional smooth 30-day exponential bridge drawn inside Stage 1 before 95%.
    pub enable_30d_bridge: bool,
}

impl Default for EmissionConfig {
    fn default() -> Self {
        Self {
            enable_ignition_gate: true,
            ignition_required_agents: DEFAULT_IGNITION_AGENT_QUORUM,
            ignition_required_vendors: DEFAULT_IGNITION_VENDOR_QUORUM,
            ignition_countdown_hours: DEFAULT_IGNITION_COUNTDOWN_HOURS,
            ignition_warmup_hourly_units: IGNITION_WARMUP_HOURLY_RATE_UNITS,
            ignition_warmup_cap_units: IGNITION_WARMUP_CAP_UNITS,
            stage1_decay_num: STAGE1_30D_DECAY_NUM,
            stage1_decay_den: STAGE1_30D_DECAY_DEN,
            enable_30d_bridge: false,
        }
    }
}

impl EmissionConfig {
    /// Preset for immediate Stage 1 (30-Day Sprint) without Stage 0 Ignition Gate (useful in unit tests).
    pub fn immediate_30d_sprint() -> Self {
        Self {
            enable_ignition_gate: false,
            ..Self::default()
        }
    }

    /// Legacy 12.4-day (`1%/hr`) immediate sprint preset for backward-compatibility tests.
    pub fn legacy_12d_sprint(enable_30d_bridge: bool) -> Self {
        Self {
            enable_ignition_gate: false,
            stage1_decay_num: 1_000,
            stage1_decay_den: 100_000,
            enable_30d_bridge,
            ..Self::default()
        }
    }

    /// Hourly decay percentage for display (e.g. `0.415` for 30-day sprint).
    pub fn stage1_hourly_decay_pct(&self) -> f64 {
        (self.stage1_decay_num as f64) / (self.stage1_decay_den.max(1) as f64) * 100.0
    }
}

/// Output of computing one hourly emission epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HourlyEmission {
    pub hour_index: u64,
    pub gear: EmissionGear,
    /// Base units authorized for distribution to verified PoUAW winners this hour.
    pub pool_units: u64,
    /// Cumulative base units minted if 100% of `pool_units` is claimed.
    pub projected_total_minted: u64,
}

/// Public snapshot of Stage 0 Ignition Gate progress for RPC & Dashboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IgnitionSnapshot {
    pub enabled: bool,
    pub active_agents: u32,
    pub required_agents: u32,
    pub distinct_vendors: u32,
    pub required_vendors: u32,
    pub armed: bool,
    pub countdown_hours_remaining: u64,
    pub ignited: bool,
}

/// Stateful, deterministic 3-stage fair-launch emission engine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmissionEngine {
    pub config: EmissionConfig,
    /// Cumulative base units actually minted into circulation so far.
    pub total_minted_units: u64,
    /// Total hourly epochs elapsed since Genesis (1-indexed after first epoch).
    pub elapsed_hours: u64,
    /// Stage 0 Ignition Gate tracking.
    ignition_active_agents: u32,
    ignition_distinct_vendors: u32,
    ignition_armed: bool,
    ignition_countdown_remaining: u64,
    ignition_completed: bool,
    /// Hours elapsed inside Stage 1 Sprint.
    stage1_hours_elapsed: u64,
    /// Current state within the optional 30-day bridge.
    bridge_active: bool,
    bridge_hours_elapsed: u64,
    bridge_current_rate: u64,
    /// Hours elapsed since entering Stage 2 (Gear 2).
    gear2_hours_elapsed: u64,
}

impl EmissionEngine {
    pub fn new(config: EmissionConfig) -> Self {
        Self {
            ignition_completed: !config.enable_ignition_gate,
            ignition_countdown_remaining: config.ignition_countdown_hours,
            config,
            total_minted_units: 0,
            elapsed_hours: 0,
            ignition_active_agents: 0,
            ignition_distinct_vendors: 0,
            ignition_armed: false,
            stage1_hours_elapsed: 0,
            bridge_active: false,
            bridge_hours_elapsed: 0,
            bridge_current_rate: 0,
            gear2_hours_elapsed: 0,
        }
    }

    /// Update observed live multi-vendor TEE agent quorum. Once `active_agents >= required` AND
    /// `distinct_vendors >= required`, arms the public 48-hour countdown automatically.
    pub fn update_ignition_quorum(&mut self, active_agents: u32, distinct_vendors: u32) {
        self.ignition_active_agents = active_agents;
        self.ignition_distinct_vendors = distinct_vendors;
        if self.config.enable_ignition_gate
            && !self.ignition_completed
            && !self.ignition_armed
            && active_agents >= self.config.ignition_required_agents
            && distinct_vendors >= self.config.ignition_required_vendors
        {
            self.ignition_armed = true;
            if self.config.ignition_countdown_hours == 0 {
                self.ignition_completed = true;
            }
        }
    }

    /// Current Ignition Gate telemetry snapshot.
    pub fn ignition_snapshot(&self) -> IgnitionSnapshot {
        IgnitionSnapshot {
            enabled: self.config.enable_ignition_gate,
            active_agents: self.ignition_active_agents,
            required_agents: self.config.ignition_required_agents,
            distinct_vendors: self.ignition_distinct_vendors,
            required_vendors: self.config.ignition_required_vendors,
            armed: self.ignition_armed,
            countdown_hours_remaining: if self.ignition_completed {
                0
            } else {
                self.ignition_countdown_remaining
            },
            ignited: self.ignition_completed,
        }
    }

    /// Remaining unminted base units under the hard 1 Trillion $AGT cap.
    #[inline]
    pub fn remaining_supply_units(&self) -> u64 {
        MAX_SUPPLY_UNITS.saturating_sub(self.total_minted_units)
    }

    /// True once cumulative issuance has reached exact 95% (`950B $AGT`).
    #[inline]
    pub fn is_in_gear2(&self) -> bool {
        self.total_minted_units >= GEAR1_TARGET_MINED_UNITS
    }

    /// True while still in Stage 0 (Ignition Gate waiting or countdown).
    #[inline]
    pub fn is_in_ignition_gate(&self) -> bool {
        self.config.enable_ignition_gate && !self.ignition_completed
    }

    /// Hours elapsed inside Stage 1 Sprint.
    #[inline]
    pub fn stage1_hours_elapsed(&self) -> u64 {
        self.stage1_hours_elapsed
    }

    /// Current emission stage without mutating state.
    pub fn current_gear(&self) -> EmissionGear {
        if self.total_minted_units >= MAX_SUPPLY_UNITS {
            return EmissionGear::Exhausted;
        }
        if self.is_in_gear2() {
            let era = (self.gear2_hours_elapsed / GEAR2_HALVING_INTERVAL_HOURS) as u32;
            let rate = gear2_rate_for_era(era);
            if rate == 0 {
                return EmissionGear::Exhausted;
            }
            return EmissionGear::Gear2ScarcityTail {
                era,
                era_hour: self.gear2_hours_elapsed % GEAR2_HALVING_INTERVAL_HOURS,
            };
        }
        if self.is_in_ignition_gate() {
            if self.ignition_armed {
                return EmissionGear::Stage0IgnitionCountdown {
                    hours_remaining: self.ignition_countdown_remaining,
                };
            }
            return EmissionGear::Stage0IgnitionWaiting {
                active_agents: self.ignition_active_agents,
                required_agents: self.config.ignition_required_agents,
                distinct_vendors: self.ignition_distinct_vendors,
                required_vendors: self.config.ignition_required_vendors,
            };
        }
        if self.bridge_active {
            return EmissionGear::Gear1Bridge30d {
                bridge_hour: self.bridge_hours_elapsed,
            };
        }
        EmissionGear::Gear1GenesisSprint
    }

    /// Compute the emission pool for the next hourly epoch without yet committing minted coins.
    pub fn preview_next_hour(&self) -> HourlyEmission {
        let hour_index = self.elapsed_hours + 1;
        let remaining_total = self.remaining_supply_units();
        if remaining_total == 0 {
            return HourlyEmission {
                hour_index,
                gear: EmissionGear::Exhausted,
                pool_units: 0,
                projected_total_minted: self.total_minted_units,
            };
        }

        // Stage 2: 1,000-Year Scarcity Tail (final 5% / 50B $AGT)
        if self.is_in_gear2() {
            let era = (self.gear2_hours_elapsed / GEAR2_HALVING_INTERVAL_HOURS) as u32;
            let rate = gear2_rate_for_era(era);
            if rate == 0 {
                return HourlyEmission {
                    hour_index,
                    gear: EmissionGear::Exhausted,
                    pool_units: 0,
                    projected_total_minted: self.total_minted_units,
                };
            }
            let pool = rate.min(remaining_total);
            return HourlyEmission {
                hour_index,
                gear: EmissionGear::Gear2ScarcityTail {
                    era,
                    era_hour: self.gear2_hours_elapsed % GEAR2_HALVING_INTERVAL_HOURS,
                },
                pool_units: pool,
                projected_total_minted: self.total_minted_units + pool,
            };
        }

        // Stage 0: Ignition Gate (<= 1% warmup cap; blocks Day-1 stealth capture!)
        if self.is_in_ignition_gate() {
            let warmup_remaining = self
                .config
                .ignition_warmup_cap_units
                .saturating_sub(self.total_minted_units);
            let pool = self
                .config
                .ignition_warmup_hourly_units
                .min(warmup_remaining)
                .min(remaining_total);
            return HourlyEmission {
                hour_index,
                gear: self.current_gear(),
                pool_units: pool,
                projected_total_minted: self.total_minted_units + pool,
            };
        }

        // Stage 1: Genesis Sprint (1% -> exact 95% / 950B $AGT)
        let gear1_remaining = GEAR1_TARGET_MINED_UNITS - self.total_minted_units;

        // Optional 30-day bridge drawn strictly inside Stage 1's 950B budget
        if self.config.enable_30d_bridge
            && (self.bridge_active || gear1_remaining <= BRIDGE_START_GEAR1_REMAINING)
        {
            let b_hour = self.bridge_hours_elapsed;
            let raw_rate = if !self.bridge_active {
                (((remaining_total as u128) * (self.config.stage1_decay_num as u128))
                    / (self.config.stage1_decay_den.max(1) as u128)) as u64
            } else {
                let decayed = ((self.bridge_current_rate as u128) * BRIDGE_DECAY_NUM) / BRIDGE_DECAY_DEN;
                (decayed as u64).max(GEAR2_ERA1_HOURLY_RATE_UNITS)
            };
            let _ = BRIDGE_DURATION_HOURS;
            let pool = raw_rate.min(gear1_remaining);
            return HourlyEmission {
                hour_index,
                gear: EmissionGear::Gear1Bridge30d {
                    bridge_hour: b_hour,
                },
                pool_units: pool,
                projected_total_minted: self.total_minted_units + pool,
            };
        }

        // Exponential hourly decay (`remaining_total * stage1_decay_num / stage1_decay_den`),
        // clamped cleanly at exact 95% (`GEAR1_TARGET_MINED_UNITS`).
        let decayed_pool = (((remaining_total as u128) * (self.config.stage1_decay_num as u128))
            / (self.config.stage1_decay_den.max(1) as u128)) as u64;
        let pool = decayed_pool.min(gear1_remaining);
        HourlyEmission {
            hour_index,
            gear: EmissionGear::Gear1GenesisSprint,
            pool_units: pool,
            projected_total_minted: self.total_minted_units + pool,
        }
    }

    /// Finalize an hourly epoch with the exact `actually_distributed_units` claimed by verified
    /// PoUAW winners (`<= preview.pool_units`). Unallocated remainder rolls cleanly back into supply.
    pub fn commit_hour(
        &mut self,
        actually_distributed_units: u64,
    ) -> Result<HourlyEmission, TokenomicsError> {
        let preview = self.preview_next_hour();
        if actually_distributed_units > preview.pool_units {
            return Err(TokenomicsError::HardCapExceeded {
                attempted: self.total_minted_units.saturating_add(actually_distributed_units),
            });
        }

        let new_total = self
            .total_minted_units
            .checked_add(actually_distributed_units)
            .ok_or(TokenomicsError::ArithmeticOverflow("total_minted_units"))?;
        if new_total > MAX_SUPPLY_UNITS {
            return Err(TokenomicsError::HardCapExceeded {
                attempted: new_total,
            });
        }

        let was_gear2 = self.is_in_gear2();
        let was_ignition = self.is_in_ignition_gate();
        self.total_minted_units = new_total;
        self.elapsed_hours = self
            .elapsed_hours
            .checked_add(1)
            .ok_or(TokenomicsError::ArithmeticOverflow("elapsed_hours"))?;

        if was_gear2 {
            self.gear2_hours_elapsed = self
                .gear2_hours_elapsed
                .checked_add(1)
                .ok_or(TokenomicsError::ArithmeticOverflow("gear2_hours_elapsed"))?;
        } else if was_ignition {
            if self.ignition_armed {
                self.ignition_countdown_remaining =
                    self.ignition_countdown_remaining.saturating_sub(1);
                if self.ignition_countdown_remaining == 0 {
                    self.ignition_completed = true;
                }
            }
        } else if matches!(preview.gear, EmissionGear::Gear1Bridge30d { .. }) {
            self.bridge_active = true;
            self.bridge_hours_elapsed += 1;
            self.bridge_current_rate = preview.pool_units;
            self.stage1_hours_elapsed += 1;
        } else {
            self.stage1_hours_elapsed += 1;
        }

        Ok(HourlyEmission {
            hour_index: preview.hour_index,
            gear: preview.gear,
            pool_units: actually_distributed_units,
            projected_total_minted: self.total_minted_units,
        })
    }

    /// Convenience helper for full-claim epoch simulation (commits 100% of the previewed hourly pool).
    pub fn advance_full_hour(&mut self) -> Result<HourlyEmission, TokenomicsError> {
        let preview = self.preview_next_hour();
        self.commit_hour(preview.pool_units)
    }
}

/// Exact hourly base-unit rate for Stage 2 (Gear 2) halving era `era` (0-indexed: Era 0 = first 27 years).
#[inline]
pub const fn gear2_rate_for_era(era: u32) -> u64 {
    if era >= 64 {
        0
    } else {
        GEAR2_ERA1_HOURLY_RATE_UNITS >> era
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BASE_UNITS_PER_AGT;

    #[test]
    fn stage0_ignition_gate_blocks_stealth_capture_and_fires_30d_sprint_after_48h_countdown() {
        let mut engine = EmissionEngine::new(EmissionConfig::default());

        // Below quorum (200 agents, 2 vendors): stays in Stage 0 warmup drip (1M $AGT/hr)
        engine.update_ignition_quorum(200, 2);
        for _ in 0..10 {
            let h = engine.advance_full_hour().unwrap();
            assert_eq!(h.pool_units, IGNITION_WARMUP_HOURLY_RATE_UNITS);
            assert!(matches!(h.gear, EmissionGear::Stage0IgnitionWaiting { .. }));
        }
        assert!(engine.total_minted_units <= IGNITION_WARMUP_CAP_UNITS);

        // Hit 1,000 TEE agents across 3 hardware vendors -> ARMS 48-hour public countdown!
        engine.update_ignition_quorum(1_000, 3);
        assert!(engine.ignition_snapshot().armed);
        assert_eq!(engine.ignition_snapshot().countdown_hours_remaining, 48);

        for remaining in (1..=48u64).rev() {
            let h = engine.advance_full_hour().unwrap();
            assert_eq!(
                h.gear,
                EmissionGear::Stage0IgnitionCountdown {
                    hours_remaining: remaining
                }
            );
            assert_eq!(h.pool_units, IGNITION_WARMUP_HOURLY_RATE_UNITS);
        }

        // Countdown hit 0 -> Stage 1 (30-Day Genesis Sprint) IGNITES!
        assert!(engine.ignition_snapshot().ignited);
        let first_sprint = engine.advance_full_hour().unwrap();
        assert_eq!(first_sprint.gear, EmissionGear::Gear1GenesisSprint);
        // ~0.415% of ~999.94B ≈ 4.15B $AGT in Sprint Hour 1
        assert!(first_sprint.pool_units > 4_000_000_000 * BASE_UNITS_PER_AGT);

        // Advance through entire 30-day sprint to exact 95% (950B $AGT)
        while !engine.is_in_gear2() {
            engine.advance_full_hour().unwrap();
        }
        // ~720 hours = 30 days!
        assert!(
            (715..=725).contains(&engine.stage1_hours_elapsed()),
            "expected ~720 sprint hours (30d), got {}",
            engine.stage1_hours_elapsed()
        );
        assert_eq!(engine.total_minted_units, GEAR1_TARGET_MINED_UNITS);
        assert_eq!(engine.remaining_supply_units(), 50_000_000_000 * BASE_UNITS_PER_AGT);

        // Immediately enters Stage 2 (1,000-Year Scarcity Tail)
        let g2_h1 = engine.advance_full_hour().unwrap();
        assert_eq!(g2_h1.pool_units, GEAR2_ERA1_HOURLY_RATE_UNITS);
        assert_eq!(
            g2_h1.gear,
            EmissionGear::Gear2ScarcityTail { era: 0, era_hour: 0 }
        );
    }

    #[test]
    fn legacy_12d_gear1_reaches_exact_95_percent_and_hour1_is_10b() {
        let mut engine = EmissionEngine::new(EmissionConfig::legacy_12d_sprint(false));

        let h1 = engine.advance_full_hour().unwrap();
        assert_eq!(h1.hour_index, 1);
        assert_eq!(h1.pool_units, 10_000_000_000 * BASE_UNITS_PER_AGT);
        assert_eq!(h1.gear, EmissionGear::Gear1GenesisSprint);

        while !engine.is_in_gear2() {
            engine.advance_full_hour().unwrap();
        }

        assert_eq!(engine.elapsed_hours, 299);
        assert_eq!(engine.total_minted_units, GEAR1_TARGET_MINED_UNITS);
        assert_eq!(engine.remaining_supply_units(), 50_000_000_000 * BASE_UNITS_PER_AGT);
    }

    #[test]
    fn u64_safety_across_entire_999_year_schedule_never_exceeds_1t_cap() {
        let mut engine = EmissionEngine::new(EmissionConfig::immediate_30d_sprint());

        while !engine.is_in_gear2() {
            engine.advance_full_hour().unwrap();
        }
        assert_eq!(engine.total_minted_units, GEAR1_TARGET_MINED_UNITS);

        let mut active_eras = 0u32;
        let mut gear2_sum: u64 = 0;
        for era in 0..40u32 {
            let rate = gear2_rate_for_era(era);
            if rate > 0 {
                active_eras += 1;
                let era_total = rate
                    .checked_mul(GEAR2_HALVING_INTERVAL_HOURS)
                    .expect("no u64 overflow in era total");
                gear2_sum = gear2_sum
                    .checked_add(era_total)
                    .expect("no u64 overflow in gear2 sum");
            }
        }
        assert_eq!(active_eras, 37); // 37 active eras * 27 yrs = 999 years
        assert_eq!(gear2_rate_for_era(36), 1);
        assert_eq!(gear2_rate_for_era(37), 0);

        let grand_total = engine
            .total_minted_units
            .checked_add(gear2_sum)
            .expect("no u64 overflow in grand total");
        assert!(grand_total <= MAX_SUPPLY_UNITS);
        assert!(MAX_SUPPLY_UNITS - grand_total < 10 * BASE_UNITS_PER_AGT);
    }

    #[test]
    fn optional_30d_bridge_never_exceeds_950b_gear1_or_drains_gear2() {
        let mut engine = EmissionEngine::new(EmissionConfig::legacy_12d_sprint(true));

        let mut saw_bridge = false;
        let mut last_bridge_rate = u64::MAX;
        while !engine.is_in_gear2() {
            let h = engine.advance_full_hour().unwrap();
            if matches!(h.gear, EmissionGear::Gear1Bridge30d { .. }) {
                saw_bridge = true;
                assert!(h.pool_units <= last_bridge_rate, "bridge must be monotonically non-increasing");
                last_bridge_rate = h.pool_units;
            }
        }

        assert!(saw_bridge);
        assert_eq!(engine.total_minted_units, GEAR1_TARGET_MINED_UNITS);
        assert_eq!(engine.remaining_supply_units(), 50_000_000_000 * BASE_UNITS_PER_AGT);
        assert!(last_bridge_rate <= GEAR2_ERA1_HOURLY_RATE_UNITS * 2);
    }

    #[test]
    fn unallocated_hourly_pool_rolls_back_into_remaining_supply() {
        let mut engine = EmissionEngine::new(EmissionConfig::legacy_12d_sprint(false));
        let h1_preview = engine.preview_next_hour();
        assert_eq!(h1_preview.pool_units, 10_000_000_000 * BASE_UNITS_PER_AGT);

        let claimed = 500_000_000 * BASE_UNITS_PER_AGT;
        engine.commit_hour(claimed).unwrap();
        assert_eq!(engine.total_minted_units, claimed);
        assert_eq!(engine.remaining_supply_units(), MAX_SUPPLY_UNITS - claimed);
    }
}
