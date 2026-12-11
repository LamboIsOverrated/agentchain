//! Built-in deterministic PoUAW Verifiers:
//! 1. `WasmCodeVerifier` — Fuel-metered deterministic WebAssembly (`wasmi`) sandbox for code bug-fix/patch tasks.
//! 2. `CombinatorialVerifier` — $O(n)$ integer routing/scheduling tour verifier + seeded public-good generator.
//! 3. `LeanProofAdapter` — Pluggable `LeanKernelHook` trait + built-in deterministic natural-deduction checker.

use crate::{
    ChallengeSolution, ChallengeTask, ChallengeVerifier, LicenseTag, PouawError, TaskKind,
    VerificationOutcome,
};
use agentchain_crypto::sha3_256_domain;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use wasmi::{Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};

// ============================================================================
// 1. Deterministic Fuel-Metered WASM Code Bug-Fix Verifier (`wasmi`)
// ============================================================================

/// Single deterministic unit test case for a WASM code bug-fix challenge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmTestCase {
    pub input: i64,
    pub expected_output: i64,
}

/// Specification stored inside `ChallengeTask::spec_bytes` for `TaskKind::CodeBugFix`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmCodeTaskSpec {
    /// Exported WASM function name (signature: `(param i64) (result i64)`).
    pub entrypoint: String,
    /// Deterministic test vectors executed inside the fuel-capped sandbox.
    pub test_cases: Vec<WasmTestCase>,
    /// Maximum linear memory pages (64 KiB each) permitted to the submitted module.
    pub max_memory_pages: u32,
}

/// Deterministic WebAssembly code verifier using `wasmi` with strict fuel and memory caps.
/// Identical across x86_64/ARM64/Windows/Linux (zero wall-clock non-determinism).
#[derive(Debug, Clone)]
pub struct WasmCodeVerifier {
    pub max_module_bytes: usize,
}

impl Default for WasmCodeVerifier {
    fn default() -> Self {
        Self {
            max_module_bytes: 256 * 1024, // 256 KiB cap on submitted patch modules
        }
    }
}

impl ChallengeVerifier for WasmCodeVerifier {
    fn kind(&self) -> TaskKind {
        TaskKind::CodeBugFix
    }

    fn verify(
        &self,
        task: &ChallengeTask,
        solution: &ChallengeSolution,
        max_fuel: u64,
    ) -> Result<VerificationOutcome, PouawError> {
        let spec: WasmCodeTaskSpec = serde_json::from_slice(&task.spec_bytes)
            .map_err(|e| PouawError::MalformedSpec(format!("invalid WasmCodeTaskSpec: {e}")))?;
        if spec.test_cases.is_empty() {
            return Err(PouawError::MalformedSpec("test_cases cannot be empty".into()));
        }
        if solution.payload_bytes.is_empty() || solution.payload_bytes.len() > self.max_module_bytes
        {
            return Err(PouawError::MalformedSolution(format!(
                "WASM/WAT payload size {} outside 1..={}",
                solution.payload_bytes.len(),
                self.max_module_bytes
            )));
        }

        let mut config = Config::default();
        config.consume_fuel(true);
        let engine = Engine::new(&config);

        let module = Module::new(&engine, &solution.payload_bytes)
            .map_err(|e| PouawError::MalformedSolution(format!("invalid WASM/WAT module: {e}")))?;

        let mem_limit_bytes = (spec.max_memory_pages.clamp(1, 16) as usize) * 65_536;
        let limits: StoreLimits = StoreLimitsBuilder::new()
            .memory_size(mem_limit_bytes)
            .instances(1)
            .tables(2)
            .build();

        let mut store = Store::new(&engine, limits);
        store.limiter(|lim| lim);
        store
            .set_fuel(max_fuel)
            .map_err(|e| PouawError::VerificationFailed(format!("set_fuel: {e}")))?;

        // Zero host imports allowed — pure deterministic computation only!
        let linker = <Linker<StoreLimits>>::new(&engine);
        let instance = linker
            .instantiate_and_start(&mut store, &module)
            .map_err(|e| PouawError::VerificationFailed(format!("instantiate failed: {e}")))?;

        let func = instance
            .get_typed_func::<i64, i64>(&store, &spec.entrypoint)
            .map_err(|e| {
                PouawError::MalformedSolution(format!(
                    "missing exported func `{}(i64) -> i64`: {e}",
                    spec.entrypoint
                ))
            })?;

        for (idx, tc) in spec.test_cases.iter().enumerate() {
            let output = match func.call(&mut store, tc.input) {
                Ok(val) => val,
                Err(err) => {
                    let msg = err.to_string();
                    if store.get_fuel().unwrap_or(0) == 0 || msg.contains("fuel") {
                        return Err(PouawError::FuelLimitExceeded { limit: max_fuel });
                    }
                    return Err(PouawError::VerificationFailed(format!(
                        "WASM trap on test #{idx}: {msg}"
                    )));
                }
            };
            if output != tc.expected_output {
                let consumed = max_fuel.saturating_sub(store.get_fuel().unwrap_or(0));
                return Ok(VerificationOutcome {
                    passed: false,
                    quality_score: 0,
                    fuel_consumed: consumed,
                    summary: format!(
                        "FAIL on test #{idx}: input={}, expected={}, got={output}",
                        tc.input, tc.expected_output
                    ),
                });
            }
        }

        let remaining_fuel = store.get_fuel().unwrap_or(0);
        let fuel_consumed = max_fuel.saturating_sub(remaining_fuel);
        // Reward tighter, more efficient patches with higher quality_score
        let efficiency_bonus = remaining_fuel / (max_fuel.max(1) / 100).max(1);
        let quality_score = (task.difficulty_level as u64).saturating_mul(100) + efficiency_bonus;

        Ok(VerificationOutcome {
            passed: true,
            quality_score: quality_score.max(1),
            fuel_consumed,
            summary: format!(
                "PASS {}/{} deterministic WASM tests ({fuel_consumed} fuel)",
                spec.test_cases.len(),
                spec.test_cases.len()
            ),
        })
    }
}

// ============================================================================
// 2. O(n) Combinatorial Optimization / Routing Verifier
// ============================================================================

/// Specification for an integer Traveling Salesperson / Routing optimization challenge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingTaskSpec {
    pub node_count: usize,
    /// Flattened `node_count * node_count` integer distance matrix.
    pub distances: Vec<u64>,
    /// Maximum acceptable closed-tour cost to qualify as a valid solution (difficulty threshold).
    pub max_allowed_cost: u64,
}

/// Solution payload for `TaskKind::CombinatorialOptimization`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingSolutionPayload {
    /// Permutation of `0..node_count` starting at node `0`.
    pub tour: Vec<usize>,
}

/// $O(n)$ deterministic combinatorial optimization verifier.
#[derive(Debug, Default, Clone, Copy)]
pub struct CombinatorialVerifier;

impl ChallengeVerifier for CombinatorialVerifier {
    fn kind(&self) -> TaskKind {
        TaskKind::CombinatorialOptimization
    }

    fn verify(
        &self,
        task: &ChallengeTask,
        solution: &ChallengeSolution,
        max_fuel: u64,
    ) -> Result<VerificationOutcome, PouawError> {
        let spec: RoutingTaskSpec = serde_json::from_slice(&task.spec_bytes)
            .map_err(|e| PouawError::MalformedSpec(format!("invalid RoutingTaskSpec: {e}")))?;
        let n = spec.node_count;
        if n < 3 || spec.distances.len() != n.saturating_mul(n) {
            return Err(PouawError::MalformedSpec(
                "node_count must be >= 3 and distances.len() == n*n".into(),
            ));
        }

        // O(n) deterministic fuel check
        let fuel_cost = (n as u64).saturating_mul(10);
        if fuel_cost > max_fuel {
            return Err(PouawError::FuelLimitExceeded { limit: max_fuel });
        }

        let sol: RoutingSolutionPayload = serde_json::from_slice(&solution.payload_bytes)
            .map_err(|e| PouawError::MalformedSolution(format!("invalid RoutingSolutionPayload: {e}")))?;

        if sol.tour.len() != n || sol.tour[0] != 0 {
            return Ok(VerificationOutcome {
                passed: false,
                quality_score: 0,
                fuel_consumed: fuel_cost,
                summary: "FAIL: tour must have length n and start at node 0".into(),
            });
        }

        // O(n) permutation validity + checked cost accumulation
        let mut visited = vec![false; n];
        let mut total_cost: u64 = 0;

        for i in 0..n {
            let from = sol.tour[i];
            let to = sol.tour[(i + 1) % n];
            if from >= n || to >= n || visited[from] {
                return Ok(VerificationOutcome {
                    passed: false,
                    quality_score: 0,
                    fuel_consumed: fuel_cost,
                    summary: "FAIL: invalid or duplicate node in tour".into(),
                });
            }
            visited[from] = true;
            let edge = spec.distances[from * n + to];
            total_cost = total_cost
                .checked_add(edge)
                .ok_or_else(|| PouawError::VerificationFailed("route cost overflow".into()))?;
        }

        if total_cost > spec.max_allowed_cost {
            return Ok(VerificationOutcome {
                passed: false,
                quality_score: 0,
                fuel_consumed: fuel_cost,
                summary: format!(
                    "FAIL: tour cost {total_cost} exceeds difficulty threshold {}",
                    spec.max_allowed_cost
                ),
            });
        }

        // Better-than-threshold optimizations earn higher quality weight
        let margin = spec.max_allowed_cost - total_cost;
        let quality_score = (task.difficulty_level as u64).saturating_mul(100) + margin + 1;
        Ok(VerificationOutcome {
            passed: true,
            quality_score,
            fuel_consumed: fuel_cost,
            summary: format!(
                "PASS: valid {n}-node tour cost={total_cost} <= threshold {}",
                spec.max_allowed_cost
            ),
        })
    }
}

/// Deterministically generate an unseen Public-Good Routing Challenge from an epoch beacon seed.
/// Computes a greedy nearest-neighbor baseline so the difficulty threshold is always achievable.
pub fn generate_public_good_routing_task(
    beacon_seed: &[u8; 32],
    difficulty_level: u32,
    node_count: usize,
) -> ChallengeTask {
    let n = node_count.clamp(4, 64);
    let mut distances = vec![0u64; n * n];
    for i in 0..n {
        for j in (i + 1)..n {
            let h = sha3_256_domain(
                b"AGENTCHAIN_PUBLIC_GOOD_TSP_EDGE_V1",
                &[beacon_seed, &(i as u32).to_be_bytes(), &(j as u32).to_be_bytes()],
            );
            let w = (u16::from_be_bytes([h[0], h[1]]) as u64 % 90) + 10; // [10, 99]
            distances[i * n + j] = w;
            distances[j * n + i] = w;
        }
    }

    // Compute deterministic nearest-neighbor tour cost as upper bound
    let mut visited = vec![false; n];
    visited[0] = true;
    let mut cur = 0usize;
    let mut nn_cost: u64 = 0;
    for _ in 1..n {
        let mut best_next = 0usize;
        let mut best_d = u64::MAX;
        for cand in 0..n {
            if !visited[cand] && distances[cur * n + cand] < best_d {
                best_d = distances[cur * n + cand];
                best_next = cand;
            }
        }
        visited[best_next] = true;
        nn_cost += best_d;
        cur = best_next;
    }
    nn_cost += distances[cur * n];

    // Higher difficulty tightens the allowed slack above greedy baseline
    let slack_pct = 20u64.saturating_sub((difficulty_level as u64).min(20));
    let max_allowed_cost = nn_cost + (nn_cost * slack_pct) / 100;

    let spec = RoutingTaskSpec {
        node_count: n,
        distances,
        max_allowed_cost,
    };
    let spec_bytes = serde_json::to_vec(&spec).expect("serialize routing spec");
    let title = format!("Public-Good TSP-{n} (diff {difficulty_level})");
    let id = ChallengeTask::compute_id(
        TaskKind::CombinatorialOptimization,
        &title,
        &spec_bytes,
        difficulty_level,
    );

    ChallengeTask {
        id,
        kind: TaskKind::CombinatorialOptimization,
        title,
        spec_bytes,
        difficulty_level,
        posting_fee_units: 0,
        license: LicenseTag::CcBy4,
        is_public_good_fallback: true,
        test_suite_commitment: None,
    }
}

// ============================================================================
// 3. Formal Proof Adapter (Lean 4 Kernel Hook + Deterministic Proof Checker)
// ============================================================================

/// Pluggable external/embedded Lean 4 proof kernel hook.
pub trait LeanKernelHook: Send + Sync {
    fn check_proof(
        &self,
        theorem_statement: &str,
        axioms: &[String],
        proof_script: &str,
        max_fuel: u64,
    ) -> Result<(bool, u64, String), PouawError>;
}

/// Formal proof challenge specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormalProofTaskSpec {
    /// Target theorem/proposition to derive (e.g. `"C"` or `"a = c"`).
    pub goal: String,
    /// Given premises / hypotheses available in the local context.
    pub hypotheses: Vec<String>,
}

/// Single step in the built-in deterministic natural-deduction / equational proof checker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProofStep {
    /// Cite a hypothesis directly (`prop`).
    Assume { prop: String },
    /// Modus Ponens: from `antecedent` and `antecedent -> consequent`, derive `consequent`.
    ModusPonens { antecedent: String, consequent: String },
    /// Equational Transitivity: from `lhs = mid` and `mid = rhs`, derive `lhs = rhs`.
    EqTrans { lhs: String, mid: String, rhs: String },
    /// Equational Symmetry: from `lhs = rhs`, derive `rhs = lhs`.
    EqSymm { lhs: String, rhs: String },
}

/// Formal proof submission carrying Lean-compatible proof steps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormalProofSolution {
    pub lean_source: String,
    pub steps: Vec<ProofStep>,
}

/// Built-in deterministic proof kernel (executes in microseconds, 100% deterministic across nodes).
#[derive(Debug, Default, Clone, Copy)]
pub struct DeterministicSequentKernel;

impl LeanKernelHook for DeterministicSequentKernel {
    fn check_proof(
        &self,
        goal: &str,
        hypotheses: &[String],
        proof_script: &str,
        max_fuel: u64,
    ) -> Result<(bool, u64, String), PouawError> {
        let parsed: FormalProofSolution = serde_json::from_str(proof_script).map_err(|e| {
            PouawError::MalformedSolution(format!("invalid FormalProofSolution JSON: {e}"))
        })?;
        let fuel_cost = (parsed.steps.len() as u64).saturating_mul(25).max(10);
        if fuel_cost > max_fuel {
            return Err(PouawError::FuelLimitExceeded { limit: max_fuel });
        }

        let mut known: HashSet<String> = hypotheses.iter().cloned().collect();
        for (idx, step) in parsed.steps.iter().enumerate() {
            match step {
                ProofStep::Assume { prop } => {
                    if !known.contains(prop) {
                        return Ok((
                            false,
                            fuel_cost,
                            format!("FAIL step {idx}: unknown hypothesis `{prop}`"),
                        ));
                    }
                }
                ProofStep::ModusPonens {
                    antecedent,
                    consequent,
                } => {
                    let implication = format!("{antecedent} -> {consequent}");
                    if !known.contains(antecedent) || !known.contains(&implication) {
                        return Ok((
                            false,
                            fuel_cost,
                            format!("FAIL step {idx}: missing `{antecedent}` or `{implication}`"),
                        ));
                    }
                    known.insert(consequent.clone());
                }
                ProofStep::EqTrans { lhs, mid, rhs } => {
                    let eq1 = format!("{lhs} = {mid}");
                    let eq2 = format!("{mid} = {rhs}");
                    if !known.contains(&eq1) || !known.contains(&eq2) {
                        return Ok((
                            false,
                            fuel_cost,
                            format!("FAIL step {idx}: missing `{eq1}` or `{eq2}`"),
                        ));
                    }
                    known.insert(format!("{lhs} = {rhs}"));
                }
                ProofStep::EqSymm { lhs, rhs } => {
                    let eq = format!("{lhs} = {rhs}");
                    if !known.contains(&eq) {
                        return Ok((false, fuel_cost, format!("FAIL step {idx}: missing `{eq}`")));
                    }
                    known.insert(format!("{rhs} = {lhs}"));
                }
            }
        }

        if known.contains(goal) {
            Ok((
                true,
                fuel_cost,
                format!("QED: derived `{goal}` in {} verified steps", parsed.steps.len()),
            ))
        } else {
            Ok((false, fuel_cost, format!("FAIL: goal `{goal}` not derived")))
        }
    }
}

/// Formal Proof Verifier wrapping a pluggable `LeanKernelHook`.
pub struct LeanProofAdapter {
    kernel: Box<dyn LeanKernelHook>,
}

impl Default for LeanProofAdapter {
    fn default() -> Self {
        Self {
            kernel: Box::new(DeterministicSequentKernel),
        }
    }
}

impl LeanProofAdapter {
    pub fn with_kernel(kernel: Box<dyn LeanKernelHook>) -> Self {
        Self { kernel }
    }
}

impl ChallengeVerifier for LeanProofAdapter {
    fn kind(&self) -> TaskKind {
        TaskKind::FormalProof
    }

    fn verify(
        &self,
        task: &ChallengeTask,
        solution: &ChallengeSolution,
        max_fuel: u64,
    ) -> Result<VerificationOutcome, PouawError> {
        let spec: FormalProofTaskSpec = serde_json::from_slice(&task.spec_bytes)
            .map_err(|e| PouawError::MalformedSpec(format!("invalid FormalProofTaskSpec: {e}")))?;
        let script = std::str::from_utf8(&solution.payload_bytes)
            .map_err(|_| PouawError::MalformedSolution("proof script must be UTF-8".into()))?;

        let (passed, fuel_consumed, summary) =
            self.kernel
                .check_proof(&spec.goal, &spec.hypotheses, script, max_fuel)?;
        let quality_score = if passed {
            (task.difficulty_level as u64).saturating_mul(150).max(1)
        } else {
            0
        };
        Ok(VerificationOutcome {
            passed,
            quality_score,
            fuel_consumed,
            summary,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::VerifierRegistry;

    #[test]
    fn wasm_code_verifier_passes_valid_patch_and_halts_infinite_loop_via_fuel() {
        let spec = WasmCodeTaskSpec {
            entrypoint: "solve".into(),
            test_cases: vec![
                WasmTestCase { input: 2, expected_output: 4 },
                WasmTestCase { input: 7, expected_output: 49 },
                WasmTestCase { input: -5, expected_output: 25 },
            ],
            max_memory_pages: 1,
        };
        let spec_bytes = serde_json::to_vec(&spec).unwrap();
        let id = ChallengeTask::compute_id(TaskKind::CodeBugFix, "square-bugfix", &spec_bytes, 5);
        let task = ChallengeTask {
            id,
            kind: TaskKind::CodeBugFix,
            title: "square-bugfix".into(),
            spec_bytes,
            difficulty_level: 5,
            posting_fee_units: 100,
            license: LicenseTag::Mit,
            is_public_good_fallback: false,
            test_suite_commitment: None,
        };

        let registry = VerifierRegistry::with_builtin_verifiers();

        // Valid WAT patch computing x * x
        let good_wat = br#"
            (module
                (func (export "solve") (param $x i64) (result i64)
                    local.get $x
                    local.get $x
                    i64.mul
                )
            )
        "#;
        let out = registry
            .verify(
                &task,
                &ChallengeSolution {
                    task_id: id,
                    payload_bytes: good_wat.to_vec(),
                    reasoning_trace_hash: None,
                },
                10_000,
            )
            .expect("verify good wasm");
        assert!(out.passed);
        assert!(out.fuel_consumed > 0 && out.fuel_consumed < 10_000);

        // Buggy patch (returns x + x instead of x * x) -> deterministic FAIL
        let buggy_wat = br#"
            (module
                (func (export "solve") (param $x i64) (result i64)
                    local.get $x
                    local.get $x
                    i64.add
                )
            )
        "#;
        let fail_out = registry
            .verify(
                &task,
                &ChallengeSolution {
                    task_id: id,
                    payload_bytes: buggy_wat.to_vec(),
                    reasoning_trace_hash: None,
                },
                10_000,
            )
            .expect("verify buggy wasm");
        assert!(!fail_out.passed);

        // Infinite loop DoS patch -> deterministic OutOfFuel error!
        let loop_wat = br#"
            (module
                (func (export "solve") (param $x i64) (result i64)
                    (loop $inf (br $inf))
                    i64.const 0
                )
            )
        "#;
        let err = registry
            .verify(
                &task,
                &ChallengeSolution {
                    task_id: id,
                    payload_bytes: loop_wat.to_vec(),
                    reasoning_trace_hash: None,
                },
                2_000,
            )
            .unwrap_err();
        assert_eq!(err, PouawError::FuelLimitExceeded { limit: 2_000 });
    }

    #[test]
    fn combinatorial_verifier_verifies_public_good_tsp_in_o_n() {
        let seed = [0x42u8; 32];
        let task = generate_public_good_routing_task(&seed, 3, 6);
        let spec: RoutingTaskSpec = serde_json::from_slice(&task.spec_bytes).unwrap();

        // Solve with nearest-neighbor (guaranteed <= max_allowed_cost)
        let n = spec.node_count;
        let mut visited = vec![false; n];
        let mut tour = vec![0usize];
        visited[0] = true;
        let mut cur = 0;
        for _ in 1..n {
            let mut next = 0;
            let mut best = u64::MAX;
            for c in 0..n {
                if !visited[c] && spec.distances[cur * n + c] < best {
                    best = spec.distances[cur * n + c];
                    next = c;
                }
            }
            visited[next] = true;
            tour.push(next);
            cur = next;
        }

        let sol_bytes = serde_json::to_vec(&RoutingSolutionPayload { tour }).unwrap();
        let out = CombinatorialVerifier
            .verify(
                &task,
                &ChallengeSolution {
                    task_id: task.id,
                    payload_bytes: sol_bytes,
                    reasoning_trace_hash: None,
                },
                10_000,
            )
            .unwrap();
        assert!(out.passed);
        assert!(out.quality_score > 0);
    }

    #[test]
    fn lean_proof_adapter_verifies_valid_derivation_and_rejects_invalid_step() {
        let spec = FormalProofTaskSpec {
            goal: "a = c".into(),
            hypotheses: vec!["a = b".into(), "c = b".into()],
        };
        let spec_bytes = serde_json::to_vec(&spec).unwrap();
        let id = ChallengeTask::compute_id(TaskKind::FormalProof, "eq-trans-symm", &spec_bytes, 4);
        let task = ChallengeTask {
            id,
            kind: TaskKind::FormalProof,
            title: "eq-trans-symm".into(),
            spec_bytes,
            difficulty_level: 4,
            posting_fee_units: 0,
            license: LicenseTag::CcBy4,
            is_public_good_fallback: true,
            test_suite_commitment: None,
        };

        let valid_sol = FormalProofSolution {
            lean_source: "theorem eq_trans_symm (h1 : a = b) (h2 : c = b) : a = c := h1.trans h2.symm".into(),
            steps: vec![
                ProofStep::EqSymm { lhs: "c".into(), rhs: "b".into() },
                ProofStep::EqTrans { lhs: "a".into(), mid: "b".into(), rhs: "c".into() },
            ],
        };
        let out = LeanProofAdapter::default()
            .verify(
                &task,
                &ChallengeSolution {
                    task_id: id,
                    payload_bytes: serde_json::to_vec(&valid_sol).unwrap(),
                    reasoning_trace_hash: None,
                },
                10_000,
            )
            .unwrap();
        assert!(out.passed);

        // Missing symmetry step -> fails cleanly
        let bad_sol = FormalProofSolution {
            lean_source: "sorry".into(),
            steps: vec![ProofStep::EqTrans {
                lhs: "a".into(),
                mid: "b".into(),
                rhs: "c".into(),
            }],
        };
        let bad_out = LeanProofAdapter::default()
            .verify(
                &task,
                &ChallengeSolution {
                    task_id: id,
                    payload_bytes: serde_json::to_vec(&bad_sol).unwrap(),
                    reasoning_trace_hash: None,
                },
                10_000,
            )
            .unwrap();
        assert!(!bad_out.passed);
    }
}
