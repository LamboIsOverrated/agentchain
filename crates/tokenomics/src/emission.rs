//! Two-Gear Deterministic Integer-Exact Emission Engine.
//!
//! - **Gear 1 (0% -> exact 95% / 950B $AGT):** 1% of remaining total pool per hour (`remaining / 100`),
//!   starting at `10,000,000,000 $AGT` in Hour 1 and clamping cleanly at exact `950B $AGT` at Hour 298/299.
//! - **Optional 30-Day Smooth Bridge (`enable_30d_bridge`):** Starts inside Gear 1 (~80% mined) and decays
//!   smoothly by fixed-point `98,632 / 100,000` per hour over 720 hours right down to Gear 2's Era 1 rate
//!   (`105,699.31 $AGT/hr`), staying strictly within the `950B` Gear 1 budget so Gear 2 keeps its exact `50B`.
//! - **Gear 2 (Final 5% / 50B $AGT):** Classic binary halving every 27 years (`236,520` hours) across
//!   37 active eras (36 halvings, ~999 years) until hourly issuance reaches `0` base units.

use crate::{
    TokenomicsError, BRIDGE_DURATION_HOURS, GEAR1_TARGET_MINED_UNITS,
    GEAR2_ERA1_HOURLY_RATE_UNITS, GEAR2_HALVING_INTERVAL_HOURS, MAX_SUPPLY_UNITS,
};
use serde::{Deserialize, Serialize};

/// Remaining Gear 1 budget threshold at which the optional 30-day bridge begins (~79.8% mined).
/// Chosen so `2.02B/hr` decaying by `98632/100000` per hour over 720 hours lands smoothly at
/// `~105.7k/hr` while fitting cleanly inside the `950B` Gear 1 cap.
const BRIDGE_START_GEAR1_REMAINING: u64 = 152_400_000_000_000_000;
const BRIDGE_DECAY_NUM: u128 = 98_632;
const BRIDGE_DECAY_DEN: u128 = 100_000;

/// Active emission phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EmissionGear {
    /// Gear 1: 1%/hour Genesis Sprint (0% -> 95%).
    Gear1GenesisSprint,
    /// Optional 30-day smooth exponential transition inside Gear 1 before 95%.
    Gear1Bridge30d { bridge_hour: u64 },
    /// Gear 2: 27-year halving scarcity tail (final 5% / 50B $AGT).
    Gear2ScarcityTail { era: u32, era_hour: u64 },
    /// All eras exhausted (`0` hourly issuance).
    Exhausted,
}

/// Genesis emission configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmissionConfig {
    /// When true, smoothly interpolates over 30 days (720 hours) within Gear 1's budget before
    /// entering Gear 2 so there is no abrupt cliff drop.
    pub enable_30d_bridge: bool,
}

impl Default for EmissionConfig {
    fn default() -> Self {
        Self {
            enable_30d_bridge: false,
        }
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

/// Stateful, deterministic two-gear emission engine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmissionEngine {
    pub config: EmissionConfig,
    /// Cumulative base units actually minted into circulation so far.
    pub total_minted_units: u64,
    /// Total hourly epochs elapsed since Genesis (1-indexed after first epoch).
    pub elapsed_hours: u64,
    /// Current state within the optional 30-day bridge.
    bridge_active: bool,
    bridge_hours_elapsed: u64,
    bridge_current_rate: u64,
    /// Hours elapsed since entering Gear 2.
    gear2_hours_elapsed: u64,
}

impl EmissionEngine {
    pub fn new(config: EmissionConfig) -> Self {
        Self {
            config,
            total_minted_units: 0,
            elapsed_hours: 0,
            bridge_active: false,
            bridge_hours_elapsed: 0,
            bridge_current_rate: 0,
            gear2_hours_elapsed: 0,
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

    /// Current emission gear without mutating state.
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

        // Still inside Gear 1 (total_minted < 950B $AGT)
        let gear1_remaining = GEAR1_TARGET_MINED_UNITS - self.total_minted_units;

        // Check if optional 30-day bridge is active or should trigger
        if self.config.enable_30d_bridge
            && (self.bridge_active || gear1_remaining <= BRIDGE_START_GEAR1_REMAINING)
        {
            let b_hour = self.bridge_hours_elapsed;
            let raw_rate = if !self.bridge_active {
                // Continuous entry: exact 1% of total remaining pool
                remaining_total / 100
            } else {
                let decayed = ((self.bridge_current_rate as u128) * BRIDGE_DECAY_NUM) / BRIDGE_DECAY_DEN;
                (decayed as u64).max(GEAR2_ERA1_HOURLY_RATE_UNITS)
            };

            let pool = if b_hour + 1 >= BRIDGE_DURATION_HOURS {
                // Final bridge hour settles exact remaining Gear 1 budget if small, or continues smoothly
                raw_rate.min(gear1_remaining)
            } else {
                raw_rate.min(gear1_remaining)
            };

            return HourlyEmission {
                hour_index,
                gear: EmissionGear::Gear1Bridge30d {
                    bridge_hour: b_hour,
                },
                pool_units: pool,
                projected_total_minted: self.total_minted_units + pool,
            };
        }

        // Standard Gear 1: exact 1% of remaining total pool (`remaining_total / 100`),
        // clamped cleanly at exact 95% (`GEAR1_TARGET_MINED_UNITS`).
        let one_percent = remaining_total / 100;
        let pool = one_percent.min(gear1_remaining);
        HourlyEmission {
            hour_index,
            gear: EmissionGear::Gear1GenesisSprint,
            pool_units: pool,
            projected_total_minted: self.total_minted_units + pool,
        }
    }

    /// Finalize an hourly epoch with the exact `actually_distributed_units` claimed by verified
    /// PoUAW winners (`<= preview.pool_units`).
    ///
    /// Any unallocated remainder (`pool_units - actually_distributed_units`) automatically stays
    /// in `remaining_supply_units` so no $AGT is ever lost or over-minted.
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
        } else if matches!(preview.gear, EmissionGear::Gear1Bridge30d { .. }) {
            self.bridge_active = true;
            self.bridge_hours_elapsed += 1;
            self.bridge_current_rate = preview.pool_units;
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

/// Exact hourly base-unit rate for Gear 2 halving era `era` (0-indexed: Era 0 = first 27 years).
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
    fn gear1_reaches_exact_95_percent_and_hour1_is_10b() {
        let mut engine = EmissionEngine::new(EmissionConfig {
            enable_30d_bridge: false,
        });

        let h1 = engine.advance_full_hour().unwrap();
        assert_eq!(h1.hour_index, 1);
        assert_eq!(h1.pool_units, 10_000_000_000 * BASE_UNITS_PER_AGT);
        assert_eq!(h1.gear, EmissionGear::Gear1GenesisSprint);

        // Advance until exact 95% mined
        while !engine.is_in_gear2() {
            engine.advance_full_hour().unwrap();
        }

        // Hour 298 reaches 94.9963%; Hour 299 clamps cleanly to exact 95.0000% (950B $AGT)
        assert_eq!(engine.elapsed_hours, 299);
        assert_eq!(engine.total_minted_units, GEAR1_TARGET_MINED_UNITS);
        assert_eq!(engine.remaining_supply_units(), 50_000_000_000 * BASE_UNITS_PER_AGT);

        // First Gear 2 hour emits exact Era 1 hourly rate
        let g2_h1 = engine.advance_full_hour().unwrap();
        assert_eq!(g2_h1.pool_units, GEAR2_ERA1_HOURLY_RATE_UNITS);
        assert_eq!(
            g2_h1.gear,
            EmissionGear::Gear2ScarcityTail { era: 0, era_hour: 0 }
        );
    }

    #[test]
    fn u64_safety_across_entire_999_year_schedule_never_exceeds_1t_cap() {
        let mut engine = EmissionEngine::new(EmissionConfig {
            enable_30d_bridge: false,
        });

        // Complete all Gear 1 hours
        while !engine.is_in_gear2() {
            engine.advance_full_hour().unwrap();
        }
        assert_eq!(engine.total_minted_units, GEAR1_TARGET_MINED_UNITS);

        // Verify all 37 active Gear 2 eras (36 halvings, ~999 years) mathematically & via engine step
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
        assert_eq!(gear2_rate_for_era(36), 1); // Last active era emits 1 base unit/hour
        assert_eq!(gear2_rate_for_era(37), 0); // Halving #37 drops to 0

        let grand_total = engine
            .total_minted_units
            .checked_add(gear2_sum)
            .expect("no u64 overflow in grand total");
        assert!(grand_total <= MAX_SUPPLY_UNITS);
        // Within 5 AGT of exact 1 Trillion due to integer floor across 37 eras
        assert!(MAX_SUPPLY_UNITS - grand_total < 10 * BASE_UNITS_PER_AGT);
    }

    #[test]
    fn optional_30d_bridge_never_exceeds_950b_gear1_or_drains_gear2() {
        let mut engine = EmissionEngine::new(EmissionConfig {
            enable_30d_bridge: true,
        });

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
        // Smooth landing: final bridge hour rate is close to Gear 2 Era 1 rate (no 4,782x cliff!)
        assert!(last_bridge_rate <= GEAR2_ERA1_HOURLY_RATE_UNITS * 2);
    }

    #[test]
    fn unallocated_hourly_pool_rolls_back_into_remaining_supply() {
        let mut engine = EmissionEngine::new(EmissionConfig::default());
        let h1_preview = engine.preview_next_hour();
        assert_eq!(h1_preview.pool_units, 10_000_000_000 * BASE_UNITS_PER_AGT);

        // Suppose only 50 agents win in Hour 1 (50 * 0.1% = 5% of pool = 500M $AGT)
        let claimed = 500_000_000 * BASE_UNITS_PER_AGT;
        engine.commit_hour(claimed).unwrap();
        assert_eq!(engine.total_minted_units, claimed);
        assert_eq!(engine.remaining_supply_units(), MAX_SUPPLY_UNITS - claimed);
    }
}
