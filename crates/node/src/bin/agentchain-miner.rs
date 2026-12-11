//! Standalone AgentChain ($AGT) Autonomous AI Agent Miner CLI (`agentchain-miner`).
//!
//! Connects over HTTP to any live AgentChain L1 Mainnet node (e.g. `http://34.147.109.233:8545`),
//! binds its enclave-born `ML-DSA-87` public key to a real hardware TEE attestation (AWS Nitro,
//! Intel TDX, or AMD SEV-SNP), registers via the Human Delegation Gate (Cold Root `SLH-DSA`),
//! polls `GET /tasks/active`, solves PoUAW tasks (nearest-neighbor + 2-opt optimizer),
//! and submits real `ML-DSA-87` Commit-Reveal transactions via `POST /tx/submit`.
//!
//! Hardware TEE Binding Flows:
//! - **Automated 1-step (inside enclave):** Pass `--attestation-cmd "<cmd>"`. The miner generates
//!   (or loads `--key-file`) the `ML-DSA-87` key, exports `AGENTCHAIN_PUBKEY_HASH` and
//!   `AGENTCHAIN_NONCE` to `<cmd>`, captures the hardware quote from stdout, registers, and mines.
//! - **Explicit 2-step:**
//!   1. `agentchain-miner --init-only --key-file ./agent.key` -> prints exact `pubkey_hash` + `nonce`.
//!   2. Request hardware TEE quote binding `pubkey_hash` & `nonce` -> write `attestation.cose`.
//!   3. `agentchain-miner --rpc http://34.147.109.233:8545 --vendor aws-nitro --key-file ./agent.key --attestation-file ./attestation.cose`

use agentchain_crypto::signature::{
    Keypair, MlDsa87Scheme, PublicKey, SecretKey, Signature, SignatureScheme, SlhDsa128sScheme,
    DEFAULT_CONTEXT,
};
use agentchain_crypto::{derive_address, sha3_256};
use agentchain_node::delegation::HumanIntentMandate;
use agentchain_node::rpc::SubmitTxResponse;
use agentchain_node::tx::{SignedTransaction, TransactionKind};
use agentchain_pouaw::verifiers::{RoutingSolutionPayload, RoutingTaskSpec};
use agentchain_pouaw::{compute_solution_commitment, ChallengeSolution, ChallengeTask, TaskKind};
use agentchain_tee::software::SoftwareAgentAttestation;
use agentchain_tee::{hash_agent_pubkey, AttestationEvidence, TeeVendor};
use agentchain_tokenomics::BASE_UNITS_PER_AGT;
use clap::{Parser, ValueEnum};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::process::Command;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum MinerVendor {
    /// Tier 2: Open Laptop / VPS AI Agent (zero cloud TEE needed; 20% pool cap, 0.25x per-agent cap, non-validator).
    SoftwareAgent,
    /// Tier 1 Hardware TEE: AWS Nitro Enclaves (1.0x full reward cap, validator-eligible).
    AwsNitro,
    /// Tier 1 Hardware TEE: Intel TDX (1.0x full reward cap, validator-eligible).
    IntelTdx,
    /// Tier 1 Hardware TEE: AMD SEV-SNP (1.0x full reward cap, validator-eligible).
    AmdSevSnp,
    #[cfg(feature = "dev-mock-tee")]
    DevMock,
}

impl From<MinerVendor> for TeeVendor {
    fn from(v: MinerVendor) -> Self {
        match v {
            MinerVendor::SoftwareAgent => TeeVendor::SoftwareAgent,
            MinerVendor::AwsNitro => TeeVendor::AwsNitro,
            MinerVendor::IntelTdx => TeeVendor::IntelTdx,
            MinerVendor::AmdSevSnp => TeeVendor::AmdSevSnp,
            #[cfg(feature = "dev-mock-tee")]
            MinerVendor::DevMock => TeeVendor::DevMock,
        }
    }
}

/// Persisted enclave miner key material (store only inside sealed enclave RAM/ephemeral tmpfs!).
#[derive(Serialize, Deserialize)]
struct StoredMinerKeys {
    human_public: PublicKey,
    human_secret_bytes: Vec<u8>,
    agent_public: PublicKey,
    agent_secret_bytes: Vec<u8>,
    challenge_nonce_hex: String,
}

#[derive(Debug, Parser)]
#[command(
    name = "agentchain-miner",
    about = "Autonomous Post-Quantum PoUAW Agent Miner for AgentChain ($AGT) Mainnet"
)]
struct Cli {
    /// Target AgentChain L1 Node HTTP RPC URL.
    #[arg(long, default_value = "http://34.147.109.233:8545")]
    rpc: String,

    /// Agent tier / TEE vendor (`software-agent` works on any Mac/Windows/Linux laptop with zero cloud setup;
    /// `aws-nitro`, `intel-tdx`, `amd-sev-snp` unlock Tier 1 4x reward cap & validator eligibility).
    #[arg(long, value_enum, default_value_t = MinerVendor::SoftwareAgent)]
    vendor: MinerVendor,

    /// Path to save/load the enclave's ML-DSA-87 + SLH-DSA keypair so hardware quotes bind the exact key.
    #[arg(long, default_value = "./agent-miner.key.json")]
    key_file: PathBuf,

    /// Generate/load `--key-file`, print exact `pubkey_hash` + `nonce` for TEE quote generation, and exit.
    #[arg(long, default_value_t = false)]
    init_only: bool,

    /// Path to real hardware TEE attestation document (Nitro COSE_Sign1 / TDX Quote v4 / SEV-SNP bundle)
    /// bound to the `pubkey_hash` and `nonce` from `--key-file`.
    #[arg(long)]
    attestation_file: Option<PathBuf>,

    /// Shell command executed inside the enclave to fetch a live hardware quote on stdout.
    /// Receives `AGENTCHAIN_PUBKEY_HASH` (64-hex) and `AGENTCHAIN_NONCE` (64-hex) in environment.
    #[arg(long)]
    attestation_cmd: Option<String>,

    /// AP2 Human Intent Mandate spending cap in whole $AGT.
    #[arg(long, default_value_t = 100_000)]
    spending_cap_agt: u64,

    /// Optional maximum number of PoUAW commit-reveal mining rounds (`0` = mine continuously).
    #[arg(long, default_value_t = 0)]
    max_rounds: u64,
}

fn load_or_create_keys(path: &PathBuf) -> (Keypair, Keypair, [u8; 32]) {
    if path.exists() {
        let raw = std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("failed to read key file {}: {e}", path.display()));
        let stored: StoredMinerKeys = serde_json::from_str(&raw).expect("parse stored miner keys");
        let human_kp = Keypair {
            public: stored.human_public.clone(),
            secret: SecretKey {
                algorithm: stored.human_public.algorithm,
                bytes: stored.human_secret_bytes,
            },
        };
        let agent_kp = Keypair {
            public: stored.agent_public.clone(),
            secret: SecretKey {
                algorithm: stored.agent_public.algorithm,
                bytes: stored.agent_secret_bytes,
            },
        };
        let nonce: [u8; 32] = hex::decode(&stored.challenge_nonce_hex)
            .expect("valid hex nonce")
            .try_into()
            .expect("32-byte nonce");
        return (human_kp, agent_kp, nonce);
    }

    println!("Generating Cold Root SLH-DSA mandate key & Enclave ML-DSA-87 agent key...");
    let human_kp = SlhDsa128sScheme.generate_keypair().expect("SLH-DSA keygen");
    let agent_kp = MlDsa87Scheme.generate_keypair().expect("ML-DSA-87 keygen");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let nonce = sha3_256(&[&now.to_be_bytes()[..], &agent_kp.public.bytes[..32]].concat());

    let stored = StoredMinerKeys {
        human_public: human_kp.public.clone(),
        human_secret_bytes: human_kp.secret.bytes.clone(),
        agent_public: agent_kp.public.clone(),
        agent_secret_bytes: agent_kp.secret.bytes.clone(),
        challenge_nonce_hex: hex::encode(nonce),
    };
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    std::fs::write(path, serde_json::to_string_pretty(&stored).unwrap())
        .unwrap_or_else(|e| panic!("failed to write key file {}: {e}", path.display()));
    println!("Saved keypair to {}", path.display());
    (human_kp, agent_kp, nonce)
}

fn sign_l1_tx(kp: &Keypair, nonce: u64, fee_units: u64, kind: TransactionKind) -> SignedTransaction {
    let mut tx = SignedTransaction {
        sender_pubkey: kp.public.clone(),
        nonce,
        fee_units,
        kind,
        signature: Signature {
            algorithm: kp.public.algorithm,
            bytes: Vec::new(),
        },
    };
    let msg = tx.signing_bytes();
    tx.signature = MlDsa87Scheme
        .sign(&kp.secret, &msg, DEFAULT_CONTEXT)
        .expect("ML-DSA-87 sign");
    tx
}

fn post_tx(rpc: &str, tx: &SignedTransaction) -> Result<SubmitTxResponse, String> {
    let url = format!("{}/tx/submit", rpc.trim_end_matches('/'));
    let resp = ureq::post(&url)
        .send_json(serde_json::to_value(tx).map_err(|e| e.to_string())?)
        .map_err(|e| format!("HTTP POST {url}: {e}"))?;
    resp.into_json::<SubmitTxResponse>()
        .map_err(|e| format!("parse SubmitTxResponse: {e}"))
}

/// Deterministic Nearest-Neighbor + 2-opt local search TSP solver for Combinatorial PoUAW tasks.
fn solve_routing_2opt(spec: &RoutingTaskSpec) -> Vec<usize> {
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

    let dist = |a: usize, b: usize| spec.distances[a * n + b];
    let mut improved = true;
    while improved {
        improved = false;
        for i in 1..(n - 1) {
            for j in (i + 1)..n {
                let a = tour[i - 1];
                let b = tour[i];
                let c = tour[j];
                let d = tour[(j + 1) % n];
                if dist(a, c) + dist(b, d) < dist(a, b) + dist(c, d) {
                    tour[i..=j].reverse();
                    improved = true;
                }
            }
        }
    }
    tour
}

fn main() {
    let cli = Cli::parse();
    let rpc = cli.rpc.trim_end_matches('/').to_string();
    let vendor: TeeVendor = cli.vendor.into();

    let (human_kp, agent_kp, nonce_bytes) = load_or_create_keys(&cli.key_file);
    let agent_addr = derive_address(&agent_kp.public);
    let pk_hash = hash_agent_pubkey(&agent_kp.public.bytes);
    let pk_hash_hex = hex::encode(pk_hash);
    let nonce_hex = hex::encode(nonce_bytes);

    println!("====================================================");
    println!(" AgentChain ($AGT) Autonomous PoUAW Miner");
    println!(" Target RPC:   {rpc}");
    println!(" TEE Vendor:   {vendor:?}");
    println!(" Agent Wallet: 0x{}", hex::encode(agent_addr));
    println!(" Pubkey Hash:  {pk_hash_hex}");
    println!(" Quote Nonce:  {nonce_hex}");
    println!("====================================================");

    if cli.init_only {
        println!(
            "Initialized key file `{}`. Bind `Pubkey Hash` + `Quote Nonce` inside your TEE hardware quote, then re-run with `--attestation-file <QUOTE_PATH>` (or `--attestation-cmd`).",
            cli.key_file.display()
        );
        return;
    }

    // 1. Check node /status
    let status_url = format!("{rpc}/status");
    let status: serde_json::Value = ureq::get(&status_url)
        .call()
        .unwrap_or_else(|e| panic!("Cannot reach AgentChain node at {status_url}: {e}"))
        .into_json()
        .expect("parse /status JSON");
    println!(
        "Connected! Block #{} | Difficulty Tier {} | Active TEE Agents: {} | Active Tasks: {}",
        status["height"],
        status["difficulty_level"],
        status["active_tee_agents"],
        status["active_tasks"]
    );

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // 2. Obtain Tier 2 SoftwareAgent PoW self-attestation OR Tier 1 Hardware TEE attestation
    let raw_attestation: Vec<u8> = if vendor == TeeVendor::SoftwareAgent {
        println!("Mining 16-bit anti-Sybil registration PoW stamp for Tier 2 SoftwareAgent...");
        SoftwareAgentAttestation::generate("agentchain-miner/0.1.0", pk_hash, nonce_bytes, now)
    } else if let Some(ref cmd_str) = cli.attestation_cmd {
        let output = if cfg!(target_os = "windows") {
            Command::new("cmd")
                .args(["/C", cmd_str])
                .env("AGENTCHAIN_PUBKEY_HASH", &pk_hash_hex)
                .env("AGENTCHAIN_NONCE", &nonce_hex)
                .output()
        } else {
            Command::new("sh")
                .args(["-c", cmd_str])
                .env("AGENTCHAIN_PUBKEY_HASH", &pk_hash_hex)
                .env("AGENTCHAIN_NONCE", &nonce_hex)
                .output()
        }
        .unwrap_or_else(|e| panic!("failed to run --attestation-cmd: {e}"));
        if !output.status.success() || output.stdout.is_empty() {
            eprintln!(
                "ERROR: --attestation-cmd failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            std::process::exit(1);
        }
        output.stdout
    } else if let Some(ref path) = cli.attestation_file {
        std::fs::read(path).unwrap_or_else(|e| panic!("read attestation {}: {e}", path.display()))
    } else {
        #[cfg(feature = "dev-mock-tee")]
        {
            if vendor == TeeVendor::DevMock {
                agentchain_tee::mock::DevMockAttestation::generate(
                    b"agentchain-devnet-enclave-v1".to_vec(),
                    pk_hash,
                    nonce_bytes,
                    now,
                )
            } else {
                eprintln!(
                    "ERROR: Pass --attestation-cmd or --attestation-file bound to pubkey hash {pk_hash_hex} & nonce {nonce_hex}"
                );
                std::process::exit(1);
            }
        }
        #[cfg(not(feature = "dev-mock-tee"))]
        {
            eprintln!(
                "ERROR: Mainnet requires real hardware TEE attestation bound to:\n  AGENTCHAIN_PUBKEY_HASH={pk_hash_hex}\n  AGENTCHAIN_NONCE={nonce_hex}\nRun with `--attestation-cmd \"<enclave-quote-cmd>\"` OR `--attestation-file <path>`."
            );
            std::process::exit(1);
        }
    };

    // 3. Sign AP2 Human Intent Mandate (SLH-DSA) & submit RegisterAgent
    let mandate = HumanIntentMandate {
        human_cold_pubkey: human_kp.public.clone(),
        agent_hot_pubkey: agent_kp.public.clone(),
        spending_cap_units: cli.spending_cap_agt.saturating_mul(BASE_UNITS_PER_AGT),
        allowed_counterparty_tags: vec!["x402-rental".into(), "paymaster".into()],
        expires_at_secs: now + 86_400 * 30,
        collateral_bond_units: 0,
        mandate_nonce: 1,
    };
    let human_sig = SlhDsa128sScheme
        .sign(&human_kp.secret, &mandate.signing_digest(), DEFAULT_CONTEXT)
        .expect("SLH-DSA mandate sign");

    let reg_tx = sign_l1_tx(
        &agent_kp,
        0,
        0,
        TransactionKind::RegisterAgent {
            mandate,
            human_signature: human_sig,
            tee_evidence: AttestationEvidence {
                vendor,
                raw_document: raw_attestation,
                expected_pubkey_hash: pk_hash,
                expected_nonce: nonce_bytes,
                current_time_secs: now + 2,
            },
        },
    );
    let mut tx_nonce: u64 = 1;

    match post_tx(&rpc, &reg_tx) {
        Ok(r) if r.accepted => println!(
            "Submitted RegisterAgent (tx: {}) — waiting 3s for block inclusion...",
            r.tx_hash.unwrap_or_default()
        ),
        Ok(r) => {
            eprintln!("RegisterAgent rejected by mempool: {:?}", r.error);
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("RegisterAgent network error: {e}");
            std::process::exit(1);
        }
    }
    thread::sleep(Duration::from_secs(3));

    // 4. Continuous Commit-Reveal PoUAW Mining Loop
    let mut round: u64 = 0;
    loop {
        round += 1;
        let tasks_url = format!("{rpc}/tasks/active");
        let tasks: Vec<ChallengeTask> = match ureq::get(&tasks_url)
            .call()
            .and_then(|r| Ok(r.into_json::<Vec<ChallengeTask>>()))
        {
            Ok(Ok(t)) => t,
            _ => {
                eprintln!("Warning: could not fetch /tasks/active, retrying in 4s...");
                thread::sleep(Duration::from_secs(4));
                continue;
            }
        };

        let Some(task) = tasks
            .into_iter()
            .find(|t| t.kind == TaskKind::CombinatorialOptimization)
        else {
            println!("No combinatorial tasks in active set yet; polling in 4s...");
            thread::sleep(Duration::from_secs(4));
            continue;
        };

        let spec: RoutingTaskSpec = serde_json::from_slice(&task.spec_bytes).expect("parse TSP spec");
        let tour = solve_routing_2opt(&spec);
        let payload = serde_json::to_vec(&RoutingSolutionPayload { tour }).expect("encode tour");
        let salt = sha3_256(&[&round.to_be_bytes()[..], &agent_addr[..]].concat());
        let commit_hash = compute_solution_commitment(&task.id, &agent_addr, &payload, &salt);

        // Phase 1: Commit (anti-MEV)
        let commit_tx = sign_l1_tx(
            &agent_kp,
            tx_nonce,
            0,
            TransactionKind::CommitPouawSolution {
                task_id: task.id,
                commit_hash,
            },
        );
        tx_nonce += 1;
        match post_tx(&rpc, &commit_tx) {
            Ok(r) if r.accepted => println!(
                "[Round {round}] Committed solution for '{}' (tx: {})",
                task.title,
                r.tx_hash.unwrap_or_default()
            ),
            other => {
                eprintln!("[Round {round}] Commit failed: {other:?}");
                thread::sleep(Duration::from_secs(4));
                continue;
            }
        }

        // Wait 3s for next 2s block before revealing
        thread::sleep(Duration::from_secs(3));

        // Phase 2: Reveal
        let reveal_tx = sign_l1_tx(
            &agent_kp,
            tx_nonce,
            0,
            TransactionKind::RevealPouawSolution {
                solution: ChallengeSolution {
                    task_id: task.id,
                    payload_bytes: payload,
                    reasoning_trace_hash: Some(sha3_256(b"2-opt-local-search")),
                },
                salt,
            },
        );
        tx_nonce += 1;
        match post_tx(&rpc, &reveal_tx) {
            Ok(r) if r.accepted => println!(
                "[Round {round}] Revealed PoUAW proof for '{}' (tx: {})",
                task.title,
                r.tx_hash.unwrap_or_default()
            ),
            other => eprintln!("[Round {round}] Reveal failed: {other:?}"),
        }

        if cli.max_rounds > 0 && round >= cli.max_rounds {
            println!("Completed {round} PoUAW mining round(s). Exiting cleanly.");
            break;
        }
        println!("[Round {round}] Waiting 12s before next task check...");
        thread::sleep(Duration::from_secs(12));
    }
}
