//! Native `u64` Checked Supply & Balance Ledger.
//!
//! Enforces the global supply invariant at every mutation:
//! `sum(balances) + sum(stakes) + total_burned == total_minted <= MAX_SUPPLY_UNITS (10^18)`.

use crate::{TokenomicsError, MAX_SUPPLY_UNITS};
use agentchain_crypto::Address;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Checked `u64` native $AGT ledger.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TokenLedger {
    balances: HashMap<Address, u64>,
    stakes: HashMap<Address, u64>,
    escrows: HashMap<[u8; 32], u64>,
    pub total_minted: u64,
    pub total_burned: u64,
}

impl TokenLedger {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn balance_of(&self, account: &Address) -> u64 {
        self.balances.get(account).copied().unwrap_or(0)
    }

    #[inline]
    pub fn stake_of(&self, account: &Address) -> u64 {
        self.stakes.get(account).copied().unwrap_or(0)
    }

    #[inline]
    pub fn escrow_of(&self, escrow_id: &[u8; 32]) -> u64 {
        self.escrows.get(escrow_id).copied().unwrap_or(0)
    }

    /// Lock liquid $AGT from `payer` into an isolated escrow bucket (e.g., HTTP 402 payment channel).
    pub fn lock_escrow(
        &mut self,
        payer: &Address,
        escrow_id: [u8; 32],
        amount: u64,
    ) -> Result<(), TokenomicsError> {
        let bal = self.balance_of(payer);
        if bal < amount {
            return Err(TokenomicsError::InsufficientBalance {
                available: bal,
                required: amount,
            });
        }
        let existing = self.escrow_of(&escrow_id);
        let next_escrow = existing
            .checked_add(amount)
            .ok_or(TokenomicsError::ArithmeticOverflow("escrow lock"))?;
        self.balances.insert(*payer, bal - amount);
        self.escrows.insert(escrow_id, next_escrow);
        Ok(())
    }

    /// Release an escrow bucket atomically across `(recipient, amount)` splits (royalty, fee, payee, refund).
    /// Total of splits MUST exactly equal the locked escrow balance so conservation is preserved.
    pub fn settle_escrow(
        &mut self,
        escrow_id: &[u8; 32],
        payouts: &[(Address, u64)],
    ) -> Result<(), TokenomicsError> {
        let locked = self.escrow_of(escrow_id);
        let mut total_out: u64 = 0;
        for &(_, amt) in payouts {
            total_out = total_out
                .checked_add(amt)
                .ok_or(TokenomicsError::ArithmeticOverflow("escrow split sum"))?;
        }
        if total_out != locked {
            return Err(TokenomicsError::InsufficientBalance {
                available: locked,
                required: total_out,
            });
        }
        self.escrows.remove(escrow_id);
        for &(recipient, amt) in payouts {
            if amt > 0 {
                let bal = self.balance_of(&recipient);
                let next = bal
                    .checked_add(amt)
                    .ok_or(TokenomicsError::ArithmeticOverflow("escrow credit"))?;
                self.balances.insert(recipient, next);
            }
        }
        Ok(())
    }

    /// Mint newly mined PoUAW $AGT directly into an agent's balance (ONLY allowed path for issuance).
    pub fn mint_pouaw_reward(
        &mut self,
        recipient: Address,
        amount: u64,
    ) -> Result<(), TokenomicsError> {
        let new_minted = self
            .total_minted
            .checked_add(amount)
            .ok_or(TokenomicsError::ArithmeticOverflow("total_minted"))?;
        if new_minted > MAX_SUPPLY_UNITS {
            return Err(TokenomicsError::HardCapExceeded {
                attempted: new_minted,
            });
        }
        let bal = self.balance_of(&recipient);
        let new_bal = bal
            .checked_add(amount)
            .ok_or(TokenomicsError::ArithmeticOverflow("recipient balance"))?;
        self.balances.insert(recipient, new_bal);
        self.total_minted = new_minted;
        Ok(())
    }

    /// Transfer liquid $AGT between two accounts with checked `u64` math.
    pub fn transfer(
        &mut self,
        from: &Address,
        to: Address,
        amount: u64,
    ) -> Result<(), TokenomicsError> {
        let from_bal = self.balance_of(from);
        if from_bal < amount {
            return Err(TokenomicsError::InsufficientBalance {
                available: from_bal,
                required: amount,
            });
        }
        let to_bal = self.balance_of(&to);
        let new_to = to_bal
            .checked_add(amount)
            .ok_or(TokenomicsError::ArithmeticOverflow("transfer recipient"))?;
        self.balances.insert(*from, from_bal - amount);
        self.balances.insert(to, new_to);
        Ok(())
    }

    /// Permanently burn $AGT (e.g., exponential burn-to-mine fee).
    pub fn burn(&mut self, account: &Address, amount: u64) -> Result<(), TokenomicsError> {
        let bal = self.balance_of(account);
        if bal < amount {
            return Err(TokenomicsError::InsufficientBalance {
                available: bal,
                required: amount,
            });
        }
        let new_burned = self
            .total_burned
            .checked_add(amount)
            .ok_or(TokenomicsError::ArithmeticOverflow("total_burned"))?;
        self.balances.insert(*account, bal - amount);
        self.total_burned = new_burned;
        Ok(())
    }

    /// Lock liquid $AGT into staked collateral.
    pub fn lock_stake(&mut self, account: Address, amount: u64) -> Result<(), TokenomicsError> {
        let bal = self.balance_of(&account);
        if bal < amount {
            return Err(TokenomicsError::InsufficientBalance {
                available: bal,
                required: amount,
            });
        }
        let staked = self.stake_of(&account);
        let new_staked = staked
            .checked_add(amount)
            .ok_or(TokenomicsError::ArithmeticOverflow("stake_of"))?;
        self.balances.insert(account, bal - amount);
        self.stakes.insert(account, new_staked);
        Ok(())
    }

    /// Slash a percentage (in basis points, `0..=10_000`) of an offending agent's stake,
    /// routing `bounty_bps` of the slash to the validator/whistleblower and burning the rest.
    pub fn slash_stake(
        &mut self,
        offender: &Address,
        slash_bps: u16,
        bounty_recipient: Option<Address>,
        bounty_share_bps: u16,
    ) -> Result<(u64, u64), TokenomicsError> {
        let staked = self.stake_of(offender);
        let slash_amt = (((staked as u128) * (slash_bps.min(10_000) as u128)) / 10_000) as u64;
        self.stakes.insert(*offender, staked - slash_amt);

        let bounty_amt = if let Some(recipient) = bounty_recipient {
            let b = (((slash_amt as u128) * (bounty_share_bps.min(10_000) as u128)) / 10_000) as u64;
            let rec_bal = self.balance_of(&recipient);
            self.balances.insert(
                recipient,
                rec_bal
                    .checked_add(b)
                    .ok_or(TokenomicsError::ArithmeticOverflow("bounty recipient"))?,
            );
            b
        } else {
            0
        };

        let burned_amt = slash_amt - bounty_amt;
        self.total_burned = self
            .total_burned
            .checked_add(burned_amt)
            .ok_or(TokenomicsError::ArithmeticOverflow("slash burn"))?;
        Ok((bounty_amt, burned_amt))
    }

    /// Verify global conservation law: `sum(balances) + sum(stakes) + total_burned == total_minted <= MAX_SUPPLY_UNITS`.
    pub fn assert_invariants(&self) -> Result<(), TokenomicsError> {
        let mut sum: u64 = self.total_burned;
        for &b in self.balances.values() {
            sum = sum
                .checked_add(b)
                .ok_or(TokenomicsError::ArithmeticOverflow("invariant balances"))?;
        }
        for &s in self.stakes.values() {
            sum = sum
                .checked_add(s)
                .ok_or(TokenomicsError::ArithmeticOverflow("invariant stakes"))?;
        }
        for &e in self.escrows.values() {
            sum = sum
                .checked_add(e)
                .ok_or(TokenomicsError::ArithmeticOverflow("invariant escrows"))?;
        }
        if sum != self.total_minted || self.total_minted > MAX_SUPPLY_UNITS {
            return Err(TokenomicsError::HardCapExceeded { attempted: sum });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ledger_enforces_hard_cap_and_conservation_invariants() {
        let mut ledger = TokenLedger::new();
        let a = [1u8; 32];
        let b = [2u8; 32];

        // Mint full 1T cap in two chunks
        ledger.mint_pouaw_reward(a, MAX_SUPPLY_UNITS - 100).unwrap();
        ledger.mint_pouaw_reward(b, 100).unwrap();

        // Even +1 base unit over 1T MUST fail
        assert!(matches!(
            ledger.mint_pouaw_reward(a, 1),
            Err(TokenomicsError::HardCapExceeded { .. })
        ));

        ledger.lock_stake(a, 1_000_000).unwrap();
        let (bounty, burned) = ledger.slash_stake(&a, 2_500, Some(b), 2_000).unwrap();
        assert_eq!(bounty, 50_000);
        assert_eq!(burned, 200_000);
        ledger.burn(&b, 50).unwrap();
        ledger.assert_invariants().unwrap();
    }
}
