//! AgentChain ($AGT) Deterministic `u64` Tokenomics & Two-Gear Emission Engine.
//!
//! Protocol Laws enforced with checked integer arithmetic:
//! - Hard supply cap: `1,000,000,000,000` $AGT (`10^18` base units at 6 decimals), fitting safely in `u64`.
//! - 100% Fair-Launch Mining Only (0 pre-mine, 0 founder allocation, 0 airdrops).
//! - Gear 1 (0% -> exact 95% / 950B $AGT): 1% of remaining pool per hour (~298 hours / 12.4 days),
//!   with optional `enable_30d_bridge` tapering smoothly *within* Gear 1 before 95%.
//! - Gear 2 (Final 5% / 50B $AGT): 27-year halvings (`236,520` hours) across 37 active eras (~999 years).
//! - Verified Multi-Winner Pool + `0.1%` per-agent hourly win cap + `2^(n-1)` exponential burn +
//!   10-minute cooldown + surge-priced Floating Registration Stake + Genesis Bootstrap Gate.

pub mod anti_whale;
pub mod emission;
pub mod ledger;

use thiserror::Error;

/// Decimal places for $AGT (`1 AGT = 1_000_000` base units).
pub const AGT_DECIMALS: u32 = 6;
/// Base units per 1 $AGT (`10^6`).
pub const BASE_UNITS_PER_AGT: u64 = 1_000_000;
/// Hard supply cap in whole $AGT: 1 Trillion (`10^12`).
pub const MAX_SUPPLY_AGT: u64 = 1_000_000_000_000;
/// Hard supply cap in base units (`10^18`, safely `< u64::MAX ≈ 1.84467 × 10^19`).
pub const MAX_SUPPLY_UNITS: u64 = MAX_SUPPLY_AGT * BASE_UNITS_PER_AGT;

/// Stage 0 Ignition Gate hard warmup ceiling: max 1% of total supply (`10B` $AGT).
pub const IGNITION_WARMUP_CAP_UNITS: u64 = 10_000_000_000 * BASE_UNITS_PER_AGT;
/// Stage 0 flat warmup emission per hourly epoch (`1M` $AGT/hr) so early agents test & bootstrap.
pub const IGNITION_WARMUP_HOURLY_RATE_UNITS: u64 = 1_000_000 * BASE_UNITS_PER_AGT;
/// Default Stage 0 quorum: 1,000 verified TEE agents online.
pub const DEFAULT_IGNITION_AGENT_QUORUM: u32 = 1_000;
/// Default Stage 0 hardware diversity quorum: >= 3 distinct TEE vendors (AWS Nitro, Intel TDX, AMD SEV-SNP).
pub const DEFAULT_IGNITION_VENDOR_QUORUM: u32 = 3;
/// Default Stage 0 public countdown after hitting quorum: 48 hourly epochs (48 hours).
pub const DEFAULT_IGNITION_COUNTDOWN_HOURS: u64 = 48;

/// Stage 1 (30-Day Genesis Sprint) hourly decay fixed-point fraction: `415 / 100_000` (`0.415%/hr` ≈ `-10%/day`).
/// Reaches exact 95% (`950B $AGT`) in ~720 hours (30 days).
pub const STAGE1_30D_DECAY_NUM: u64 = 415;
pub const STAGE1_30D_DECAY_DEN: u64 = 100_000;

/// Gear 1 target cumulative issuance: exact 95% (`950B` $AGT = `9.5 × 10^17` base units).
pub const GEAR1_TARGET_MINED_UNITS: u64 = 950_000_000_000 * BASE_UNITS_PER_AGT;
/// Gear 2 scarcity tail allocation: exact 5% (`50B` $AGT = `5 × 10^16` base units).
pub const GEAR2_ALLOCATION_UNITS: u64 = 50_000_000_000 * BASE_UNITS_PER_AGT;

/// Gear 2 halving interval: 27 years × 365 days × 24 hours = `236,520` hourly epochs.
pub const GEAR2_HALVING_INTERVAL_HOURS: u64 = 236_520;
/// Gear 2 Era 1 hourly emission (`25B $AGT / 236,520 hrs` = `105,699,306,612` base units/hr).
pub const GEAR2_ERA1_HOURLY_RATE_UNITS: u64 =
    (GEAR2_ALLOCATION_UNITS / 2) / GEAR2_HALVING_INTERVAL_HOURS;

/// Optional 30-day smooth transition bridge duration (30 × 24 = 720 hourly epochs).
pub const BRIDGE_DURATION_HOURS: u64 = 720;

/// Per-agent hourly win cap: `0.1%` (`1 / 1,000`) of that hour's emission pool.
pub const MAX_AGENT_HOURLY_WIN_DIVISOR: u64 = 1_000;

/// Default post-win cooldown in seconds (10 minutes).
pub const DEFAULT_POST_WIN_COOLDOWN_SECS: u64 = 600;

/// Errors produced by tokenomics, emission, anti-whale, or ledger operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TokenomicsError {
    #[error("arithmetic overflow in {0}")]
    ArithmeticOverflow(&'static str),
    #[error("hard supply cap exceeded: attempted {attempted}, max {MAX_SUPPLY_UNITS}")]
    HardCapExceeded { attempted: u64 },
    #[error("insufficient balance: available {available}, required {required}")]
    InsufficientBalance { available: u64, required: u64 },
    #[error("insufficient staked balance: available {available}, required {required}")]
    InsufficientStake { available: u64, required: u64 },
    #[error("agent is in post-win cooldown until timestamp {cooldown_until}, current {now}")]
    AgentInCooldown { cooldown_until: u64, now: u64 },
    #[error("exponential burn fee {required_fee} exceeds maximum allowed or agent balance {balance}")]
    BurnFeeRejected { required_fee: u64, balance: u64 },
    #[error("submission count {0} exceeds intra-hour escalation limit")]
    SubmissionEscalationOverflow(u32),
    #[error("registration stake {provided} below current floating minimum {required}")]
    InsufficientRegistrationStake { provided: u64, required: u64 },
    #[error("no verified winners provided for epoch distribution")]
    NoVerifiedWinners,
    #[error("invalid zero weight for verified winner")]
    ZeroWinnerWeight,
}
