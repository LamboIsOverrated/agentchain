//! Beacon-Seeded Task Mempool, Public-Good Fallback Queue, and Adaptive Difficulty Controller.

use crate::verifiers::generate_public_good_routing_task;
use crate::{ChallengeTask, PouawError, TaskId};
use agentchain_crypto::{sha3_256_domain, Hash32};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};

/// Pluggable randomness beacon trait preventing single-proposer block-hash grinding.
pub trait RandomnessBeacon: Send + Sync {
    fn derive_epoch_seed(&self, epoch: u64, prev_block_hash: &Hash32, validator_entropy: &[Hash32]) -> Hash32;
}

/// Default Epoch VRF/RANDAO-style beacon combining previous block hash and validator contributions.
#[derive(Debug, Default, Clone, Copy)]
pub struct EpochVrfBeacon;

impl RandomnessBeacon for EpochVrfBeacon {
    fn derive_epoch_seed(
        &self,
        epoch: u64,
        prev_block_hash: &Hash32,
        validator_entropy: &[Hash32],
    ) -> Hash32 {
        let mut combined = sha3_256_domain(
            b"AGENTCHAIN_BEACON_INIT_V1",
            &[&epoch.to_be_bytes(), prev_block_hash],
        );
        for contrib in validator_entropy {
            combined = sha3_256_domain(b"AGENTCHAIN_BEACON_MIX_V1", &[&combined, contrib]);
        }
        combined
    }
}

/// Adaptive Difficulty Controller: adjusts puzzle size, deterministic WASM fuel ceilings, and
/// multi-task bundle count strictly from **observed solve speed and valid submission volume**
/// (never raw registered agent count).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdaptiveDifficultyController {
    /// Current difficulty tier (`1..=1000`).
    pub difficulty_level: u32,
    /// Target valid solutions per epoch.
    pub target_valid_solutions_per_epoch: u32,
    /// Target average blocks between epoch start and valid solution reveal.
    pub target_solve_blocks: u64,
    /// Deterministic WASM fuel ceiling (tightens as difficulty increases).
    pub wasm_fuel_ceiling: u64,
    /// Routing problem size (`node_count`) for Public-Good Fallback tasks.
    pub routing_node_count: usize,
    /// Multi-task bundle size required at higher difficulty levels.
    pub tasks_per_epoch: usize,
}

impl Default for AdaptiveDifficultyController {
    fn default() -> Self {
        Self {
            difficulty_level: 1,
            target_valid_solutions_per_epoch: 25,
            target_solve_blocks: 30,
            wasm_fuel_ceiling: 200_000,
            routing_node_count: 8,
            tasks_per_epoch: 4,
        }
    }
}

impl AdaptiveDifficultyController {
    /// Recalibrate difficulty at the end of an epoch from observed valid submissions and solve speed.
    pub fn adjust_epoch(&mut self, valid_submissions: u32, avg_solve_blocks: u64) {
        let overloaded = valid_submissions > self.target_valid_solutions_per_epoch
            || (valid_submissions > 0 && avg_solve_blocks < self.target_solve_blocks / 2);
        let underloaded = valid_submissions < self.target_valid_solutions_per_epoch / 2
            && avg_solve_blocks > self.target_solve_blocks;

        if overloaded {
            self.difficulty_level = (self.difficulty_level + 1).min(1_000);
        } else if underloaded && self.difficulty_level > 1 {
            self.difficulty_level -= 1;
        }

        // Tighten deterministic fuel ceiling smoothly with difficulty (never below 25_000 fuel)
        let fuel_reduction = (self.difficulty_level.saturating_sub(1) as u64).saturating_mul(2_500);
        self.wasm_fuel_ceiling = 200_000u64.saturating_sub(fuel_reduction).max(25_000);

        // Grow routing graph size & multi-task bundle size as difficulty climbs
        self.routing_node_count = (8 + (self.difficulty_level as usize / 2)).min(48);
        self.tasks_per_epoch = (4 + (self.difficulty_level as usize / 5)).min(24);
    }
}

/// Beacon-seeded PoUAW Task Mempool with mandatory posting-fee spam guard and Public-Good Fallback Queue.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TaskMempool {
    pub min_posting_fee_units: u64,
    external_queue: VecDeque<ChallengeTask>,
    active_epoch_tasks: HashMap<TaskId, ChallengeTask>,
}

impl TaskMempool {
    pub fn new(min_posting_fee_units: u64) -> Self {
        Self {
            min_posting_fee_units,
            external_queue: VecDeque::new(),
            active_epoch_tasks: HashMap::new(),
        }
    }

    /// Enqueue an external task into the Task Mempool (requires minimum posting fee to deter self-mining spam).
    pub fn submit_external_task(&mut self, task: ChallengeTask) -> Result<TaskId, PouawError> {
        if task.posting_fee_units < self.min_posting_fee_units {
            return Err(PouawError::InsufficientPostingFee {
                provided: task.posting_fee_units,
                minimum: self.min_posting_fee_units,
            });
        }
        let id = task.id;
        self.external_queue.push_back(task);
        Ok(id)
    }

    /// Deterministically select unseen tasks for the new epoch using `beacon_seed`,
    /// automatically filling any shortfall from the Public-Good Fallback Queue so mining never stalls.
    pub fn rotate_epoch_tasks(
        &mut self,
        beacon_seed: &Hash32,
        difficulty: &AdaptiveDifficultyController,
    ) -> Vec<ChallengeTask> {
        self.active_epoch_tasks.clear();
        let target_count = difficulty.tasks_per_epoch.max(1);
        let mut selected = Vec::with_capacity(target_count);

        // Select from external Task Mempool using beacon-seeded pseudo-random index (blocks pre-computation)
        let mut round = 0u32;
        while selected.len() < target_count && !self.external_queue.is_empty() {
            let h = sha3_256_domain(
                b"AGENTCHAIN_TASK_PICK_V1",
                &[beacon_seed, &round.to_be_bytes()],
            );
            let idx = (u64::from_be_bytes(h[..8].try_into().unwrap()) as usize)
                % self.external_queue.len();
            if let Some(task) = self.external_queue.remove(idx) {
                self.active_epoch_tasks.insert(task.id, task.clone());
                selected.push(task);
            }
            round += 1;
        }

        // Fill remaining slots from the Public-Good Fallback Queue seeded uniquely per slot
        let mut fallback_idx = 0u32;
        while selected.len() < target_count {
            let slot_seed = sha3_256_domain(
                b"AGENTCHAIN_FALLBACK_TASK_V1",
                &[beacon_seed, &fallback_idx.to_be_bytes()],
            );
            let task = generate_public_good_routing_task(
                &slot_seed,
                difficulty.difficulty_level,
                difficulty.routing_node_count,
            );
            self.active_epoch_tasks.insert(task.id, task.clone());
            selected.push(task);
            fallback_idx += 1;
        }

        selected
    }

    /// Look up an active task in the current epoch.
    pub fn get_active_task(&self, id: &TaskId) -> Option<&ChallengeTask> {
        self.active_epoch_tasks.get(id)
    }

    /// All currently active tasks for this epoch.
    pub fn active_tasks(&self) -> Vec<ChallengeTask> {
        self.active_epoch_tasks.values().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mempool_falls_back_to_public_good_queue_and_difficulty_adapts() {
        let mut difficulty = AdaptiveDifficultyController::default();
        let initial_fuel = difficulty.wasm_fuel_ceiling;
        let initial_nodes = difficulty.routing_node_count;

        // Surge in valid solutions & fast solves ramps up difficulty
        for _ in 0..4 {
            difficulty.adjust_epoch(100, 5);
        }
        assert!(difficulty.difficulty_level > 1);
        assert!(difficulty.wasm_fuel_ceiling < initial_fuel);
        assert!(difficulty.routing_node_count > initial_nodes);

        let mut mempool = TaskMempool::new(500);
        let seed = EpochVrfBeacon.derive_epoch_seed(1, &[0xAA; 32], &[[0xBB; 32]]);
        let tasks = mempool.rotate_epoch_tasks(&seed, &difficulty);
        assert_eq!(tasks.len(), difficulty.tasks_per_epoch);
        assert!(tasks.iter().all(|t| t.is_public_good_fallback));
    }
}
