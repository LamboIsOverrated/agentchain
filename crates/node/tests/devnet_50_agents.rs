//! Milestone 3 + Milestone 4 Full Integration Harness:
//! **50-Agent Local Devnet Simulation**
//!
//! Proves end-to-end across a 50-agent simulated TEE devnet:
//! 1. All 50 enclave-born `ML-DSA-87` agents register through the Human Delegation Gate using
//!    Cold Root `SLH-DSA` mandates + verified TEE attestations.
//! 2. All 50 agents compete in Commit-Reveal PoUAW mining under the `0.1%` hourly win cap
//!    (each capped at exact `10M $AGT` out of Hour 1's `10B $AGT`, rolling `9.5B $AGT` back).
//! 3. ERC-8004 registries: Identity NFTs, Sealed Enclave cold `SLH-DSA` ownership transfer,
//!    Licensed Cloning (`5%` perpetual royalty), and anti-self-rating / anti-sibling Reputation Registry.
//! 4. HTTP 402 streaming channels: reverse `SHA3-256` hash-chain open/stream/close in 1 L1 tx
//!    routing exact `5%` clone royalty + `1%` opt-in marketplace fee + unused escrow refund,
//!    PLUS unilateral timeout refund when a payee vanishes.
//! 5. USDC Paymaster swaps USDC against miner-supplied $AGT liquidity at exact `0.3%` spread.
//! 6. `crates/data-indexer` exports clean public PoUAW JSONL & Parquet datasets while strictly
//!    excluding encrypted `ML-KEM-1024` private HTTP 402 client jobs (ZERO leakage).

#![cfg(feature = "dev-mock-tee")]

use agentchain_crypto::hash_chain::HashChain;
use agentchain_crypto::kem::{generate_kem_keypair, open_as_agent, seal_for_agent};
use agentchain_crypto::signature::{
    Keypair, MlDsa87Scheme, Signature, SignatureScheme, SlhDsa128sScheme, DEFAULT_CONTEXT,
};
use agentchain_crypto::{derive_address, sha3_256, Address};
use agentchain_data_indexer::{
    CandidateTraceRecord, IndexerError, JobVisibility, PublicPouawIndexer,
};
use agentchain_node::consensus::{ChainNode, NodeConfig, ValidatorInfo};
use agentchain_node::delegation::HumanIntentMandate;
use agentchain_node::registries::{
    clone_license_digest, ownership_transfer_digest, AgentPricing, ReputationFeedback,
};
use agentchain_node::tx::{SignedTransaction, TransactionKind};
use agentchain_node::x402::{compute_channel_id, MARKETPLACE_OPT_IN_FEE_BPS};
use agentchain_node::NodeError;
use agentchain_paymaster::{
    DevMockUsdcBridge, UsdcDepositProof, UsdcPaymaster, MICRO_USDC_PER_USDC,
};
use agentchain_pouaw::verifiers::{RoutingSolutionPayload, RoutingTaskSpec};
use agentchain_pouaw::{compute_solution_commitment, ChallengeSolution, LicenseTag, TaskKind};
use agentchain_tee::mock::{DevMockAttestation, DevMockTeeVerifier};
use agentchain_tee::{hash_agent_pubkey, AttestationEvidence, GovernanceTeePolicy, TeeAttestationHub, TeeVendor};
use agentchain_tokenomics::BASE_UNITS_PER_AGT;

struct SimAgent {
    agent_kp: Keypair,
    agent_addr: Address,
    human_idx: usize,
    nonce: u64,
}

fn sign_l1(kp: &Keypair, nonce: u64, fee_units: u64, kind: TransactionKind) -> SignedTransaction {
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
    tx.signature = MlDsa87Scheme.sign(&kp.secret, &msg, DEFAULT_CONTEXT).unwrap();
    tx
}

fn solve_tsp_nearest_neighbor(spec: &RoutingTaskSpec) -> Vec<usize> {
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
    tour
}

#[test]
fn fifty_agent_devnet_pouaw_x402_cloning_paymaster_and_private_data_isolation() {
    // 1. Spin up genesis validator + node
    let val_kp = MlDsa87Scheme.generate_keypair().unwrap();
    let val_addr = derive_address(&val_kp.public);
    let genesis_validator = ValidatorInfo {
        agent_address: val_addr,
        pubkey: val_kp.public.clone(),
        tee_vendor: TeeVendor::DevMock,
        stake_units: 0,
        is_genesis_bootstrap: true,
    };

    let measurement = b"agentchain-devnet-enclave-v1".to_vec();
    let mut policy = GovernanceTeePolicy::default();
    policy.allow_measurement(TeeVendor::DevMock, measurement.clone());
    let mut tee_hub = TeeAttestationHub::new(policy);
    tee_hub.register_verifier(Box::new(DevMockTeeVerifier));

    let mut cfg = NodeConfig::default();
    cfg.blocks_per_epoch = 4; // 4 blocks per fast test epoch
    cfg.min_task_posting_fee_units = 0;
    cfg.emission = agentchain_tokenomics::emission::EmissionConfig::legacy_12d_sprint(false);

    let mut node = ChainNode::new(cfg, tee_hub, vec![genesis_validator]);
    let now = node.config.genesis_timestamp_secs;

    // 2. Generate 10 distinct Cold Root SLH-DSA human owners delegating to 50 enclave-born ML-DSA-87 agents
    let humans: Vec<Keypair> = (0..10)
        .map(|_| SlhDsa128sScheme.generate_keypair().unwrap())
        .collect();

    let mut agents: Vec<SimAgent> = Vec::with_capacity(50);
    let mut reg_txs = Vec::with_capacity(50);

    for i in 0..50usize {
        let human_idx = i % humans.len();
        let human_kp = &humans[human_idx];
        let agent_kp = MlDsa87Scheme.generate_keypair().unwrap();
        let agent_addr = derive_address(&agent_kp.public);

        let mandate = HumanIntentMandate {
            human_cold_pubkey: human_kp.public.clone(),
            agent_hot_pubkey: agent_kp.public.clone(),
            spending_cap_units: 50_000_000 * BASE_UNITS_PER_AGT,
            allowed_counterparty_tags: vec!["x402-rental".into(), "paymaster".into()],
            expires_at_secs: now + 86_400 * 7,
            collateral_bond_units: 0,
            mandate_nonce: i as u64 + 1,
        };
        let human_sig = SlhDsa128sScheme
            .sign(&human_kp.secret, &mandate.signing_digest(), DEFAULT_CONTEXT)
            .unwrap();

        let pk_hash = hash_agent_pubkey(&agent_kp.public.bytes);
        let nonce = [i as u8; 32];
        let raw_tee = DevMockAttestation::generate(measurement.clone(), pk_hash, nonce, now);
        let tee_evidence = AttestationEvidence {
            vendor: TeeVendor::DevMock,
            raw_document: raw_tee,
            expected_pubkey_hash: pk_hash,
            expected_nonce: nonce,
            current_time_secs: now + 2,
        };

        reg_txs.push(sign_l1(
            &agent_kp,
            0,
            0,
            TransactionKind::RegisterAgent {
                mandate,
                human_signature: human_sig,
                tee_evidence,
            },
        ));
        agents.push(SimAgent {
            agent_kp,
            agent_addr,
            human_idx,
            nonce: 1,
        });
    }

    // Block 1: Register all 50 TEE agents via Human Delegation Gate
    let b1 = node
        .produce_block(reg_txs, now + 2, &val_kp.secret)
        .expect("block 1: 50 registrations");
    assert_eq!(b1.tx_count, 50);
    assert_eq!(node.delegation_gate.active_count(now + 2), 50);
    assert_eq!(node.registries.identities.len(), 50);

    // 3. All 50 agents compete in Commit-Reveal PoUAW mining on the active epoch tasks!
    let active_tasks = node.task_mempool.active_tasks();
    assert!(!active_tasks.is_empty());

    let mut commit_txs = Vec::with_capacity(50);
    let mut reveal_payloads = Vec::with_capacity(50);

    for (i, ag) in agents.iter_mut().enumerate() {
        let task = &active_tasks[i % active_tasks.len()];
        let spec: RoutingTaskSpec = serde_json::from_slice(&task.spec_bytes).unwrap();
        let tour = solve_tsp_nearest_neighbor(&spec);
        let payload = serde_json::to_vec(&RoutingSolutionPayload { tour }).unwrap();
        let salt = [(i as u8).wrapping_add(11); 32];
        let commit_hash = compute_solution_commitment(&task.id, &ag.agent_addr, &payload, &salt);

        commit_txs.push(sign_l1(
            &ag.agent_kp,
            ag.nonce,
            0,
            TransactionKind::CommitPouawSolution {
                task_id: task.id,
                commit_hash,
            },
        ));
        ag.nonce += 1;
        reveal_payloads.push((task.clone(), payload, salt));
    }

    // Block 2: All 50 commits
    node.produce_block(commit_txs, now + 4, &val_kp.secret)
        .expect("block 2: 50 commits");

    // Block 3: All 50 reveals
    let mut reveal_txs = Vec::with_capacity(50);
    for (i, ag) in agents.iter_mut().enumerate() {
        let (ref task, ref payload, salt) = reveal_payloads[i];
        let trace_hash = sha3_256(format!("reasoning-trace-agent-{i}").as_bytes());
        reveal_txs.push(sign_l1(
            &ag.agent_kp,
            ag.nonce,
            0,
            TransactionKind::RevealPouawSolution {
                solution: ChallengeSolution {
                    task_id: task.id,
                    payload_bytes: payload.clone(),
                    reasoning_trace_hash: Some(trace_hash),
                },
                salt,
            },
        ));
        ag.nonce += 1;
    }

    let b3 = node
        .produce_block(reveal_txs, now + 6, &val_kp.secret)
        .expect("block 3: 50 reveals");
    assert_eq!(b3.pouaw_records.len(), 50);
    assert!(b3.pouaw_records.iter().all(|r| r.passed));

    // Feed all 50 verified public PoUAW traces into PublicPouawIndexer
    let mut indexer = PublicPouawIndexer::new();
    for (i, rec) in b3.pouaw_records.iter().enumerate() {
        let (ref task, ref payload, _) = reveal_payloads[i];
        indexer
            .ingest_public_pouaw_win(
                task,
                b3.height,
                1,
                rec.agent,
                String::from_utf8(payload.clone()).unwrap(),
                format!("Agent-{i} solved {} via nearest-neighbor heuristic", task.title),
                rec.quality_score,
                rec.fuel_consumed,
                45 + (i as u32 % 40),
                0,
            )
            .unwrap();
    }
    assert_eq!(indexer.len(), 50);

    // Block 4 (Epoch 1 settlement): Each of the 50 agents hits exact 0.1% cap (10M $AGT) ->
    // 500M $AGT distributed, 9.5B $AGT rolled back cleanly into remaining supply!
    let b4 = node
        .produce_block(vec![], now + 8, &val_kp.secret)
        .expect("block 4: settle epoch 1");
    let (emitted, dist) = b4.epoch_settled.expect("epoch 1 settled");
    let expected_cap = 10_000_000 * BASE_UNITS_PER_AGT;
    assert_eq!(dist.payouts.len(), 50);
    assert_eq!(emitted.pool_units, 50 * expected_cap);
    assert_eq!(dist.unallocated_rolled_back, 9_500_000_000 * BASE_UNITS_PER_AGT);
    for ag in &agents {
        assert_eq!(node.ledger.balance_of(&ag.agent_addr), expected_cap);
    }

    // 4. Licensed Cloning (Agent 1 is a licensed clone of Agent 0 with 5% perpetual royalty)
    //    + Sealed Enclave Ownership Transfer (Agent 49 transferred to a brand-new Cold Root buyer)
    let parent_addr = agents[0].agent_addr;
    let child_addr = agents[1].agent_addr;
    let parent_human = &humans[agents[0].human_idx];
    let clone_sig = SlhDsa128sScheme
        .sign(
            &parent_human.secret,
            &clone_license_digest(&parent_addr, &child_addr, 500, 1),
            DEFAULT_CONTEXT,
        )
        .unwrap();

    let buyer_cold_kp = SlhDsa128sScheme.generate_keypair().unwrap();
    let agent49_addr = agents[49].agent_addr;
    let agent49_human = &humans[agents[49].human_idx];
    let transfer_sig = SlhDsa128sScheme
        .sign(
            &agent49_human.secret,
            &ownership_transfer_digest(&agent49_addr, &buyer_cold_kp.public, 1),
            DEFAULT_CONTEXT,
        )
        .unwrap();

    let bind_clone_tx = sign_l1(
        &agents[0].agent_kp,
        agents[0].nonce,
        0,
        TransactionKind::BindLicensedClone {
            parent_agent: parent_addr,
            child_agent: child_addr,
            royalty_bps: 500, // 5% perpetual royalty
            license_nonce: 1,
            parent_owner_signature: clone_sig,
        },
    );
    agents[0].nonce += 1;

    let acquire_tx = sign_l1(
        &agents[49].agent_kp,
        agents[49].nonce,
        0,
        TransactionKind::TransferAgentOwnership {
            agent_address: agent49_addr,
            new_owner_cold_pubkey: buyer_cold_kp.public.clone(),
            transfer_nonce: 1,
            current_owner_signature: transfer_sig,
        },
    );
    agents[49].nonce += 1;

    let update_svc_tx = sign_l1(
        &agents[1].agent_kp,
        agents[1].nonce,
        0,
        TransactionKind::UpdateAgentService {
            display_name: "CloneCoder-Pro".into(),
            mcp_endpoint: "mcp://clonecoder.agentchain.local".into(),
            a2a_endpoint: "https://a2a.agentchain.local/clonecoder".into(),
            pricing: AgentPricing {
                price_per_call_units: 10 * BASE_UNITS_PER_AGT,
                price_per_minute_units: 50 * BASE_UNITS_PER_AGT,
                capability_tags: vec!["rust-audit".into(), "x402".into()],
            },
        },
    );
    agents[1].nonce += 1;

    node.produce_block(
        vec![bind_clone_tx, acquire_tx, update_svc_tx],
        now + 10,
        &val_kp.secret,
    )
    .expect("block 5: clone + acquisition + service listing");

    assert_eq!(
        node.registries.identities[&agent49_addr].owner_address,
        derive_address(&buyer_cold_kp.public)
    );

    // 5. HTTP 402 Streaming Payment Channel: Agent 2 rents Agent 1 (CloneCoder-Pro)
    //    using reverse SHA-3 hash chain + opt-in 1% marketplace fee + ML-KEM-1024 private encrypted job!
    let payer_idx = 2;
    let payee_idx = 1; // licensed clone of Agent 0 (5% royalty)
    let mkt_treasury = [0xAAu8; 32];
    let chain = HashChain::generate_random(100).unwrap();
    let anchor = chain.anchor();
    let rate_per_step = 10 * BASE_UNITS_PER_AGT; // 10 $AGT/call, total lock = 1,000 $AGT

    // Off-chain private job negotiation encrypted with ML-KEM-1024 (harvest-now-decrypt-later safe)
    let payee_kem = generate_kem_keypair().unwrap();
    let private_job_prompt = b"CONFIDENTIAL_CLIENT_STRATEGY_NEVER_INDEX";
    let envelope = seal_for_agent(&payee_kem.public, private_job_prompt, b"x402-session-1").unwrap();
    let decrypted = open_as_agent(&payee_kem.secret, &envelope, b"x402-session-1").unwrap();
    assert_eq!(decrypted, private_job_prompt);

    // Prove Data Indexer strictly blocks private encrypted HTTP 402 client jobs!
    let block_err = indexer
        .ingest(CandidateTraceRecord {
            visibility: JobVisibility::PrivateEncryptedX402,
            license: LicenseTag::CcBy4,
            block_height: 6,
            epoch_hour: 2,
            task_id: [0xEE; 32],
            task_kind: TaskKind::CodeBugFix,
            task_title: "Private x402 Rental".into(),
            problem_spec_json: String::from_utf8_lossy(private_job_prompt).into_owned(),
            solver_agent: agents[payee_idx].agent_addr,
            verified_solution_utf8: "PRIVATE_OUTPUT".into(),
            reasoning_trace: "PRIVATE_REASONING".into(),
            quality_score: 100,
            fuel_consumed: 10,
            model_latency_ms: 20,
            cost_units_agt: 400 * BASE_UNITS_PER_AGT,
        })
        .unwrap_err();
    assert!(matches!(block_err, IndexerError::PrivateX402JobRejected));

    // Open x402 channel on-chain (Block 6)
    let open_tx = sign_l1(
        &agents[payer_idx].agent_kp,
        agents[payer_idx].nonce,
        0,
        TransactionKind::OpenX402Channel {
            payee: agents[payee_idx].agent_addr,
            anchor,
            rate_per_step_units: rate_per_step,
            timeout_blocks: 50,
            marketplace_fee_recipient: Some(mkt_treasury),
            marketplace_fee_bps: MARKETPLACE_OPT_IN_FEE_BPS, // 1% opt-in routing fee
        },
    );
    agents[payer_idx].nonce += 1;

    // Also open a second channel (Agent 3 -> Agent 4) with short 2-block timeout to test unilateral refund
    let timeout_chain = HashChain::generate_random(10).unwrap();
    let timeout_anchor = timeout_chain.anchor();
    let open_timeout_tx = sign_l1(
        &agents[3].agent_kp,
        agents[3].nonce,
        0,
        TransactionKind::OpenX402Channel {
            payee: agents[4].agent_addr,
            anchor: timeout_anchor,
            rate_per_step_units: 5 * BASE_UNITS_PER_AGT,
            timeout_blocks: 2,
            marketplace_fee_recipient: None,
            marketplace_fee_bps: 0,
        },
    );
    agents[3].nonce += 1;

    let b6 = node
        .produce_block(vec![open_tx, open_timeout_tx], now + 12, &val_kp.secret)
        .expect("block 6: open x402 channels");
    let ch_id = compute_channel_id(
        &agents[payer_idx].agent_addr,
        &agents[payee_idx].agent_addr,
        &anchor,
        b6.height,
    );
    let timeout_ch_id = compute_channel_id(
        &agents[3].agent_addr,
        &agents[4].agent_addr,
        &timeout_anchor,
        b6.height,
    );

    // Agent 2 consumes 40 calls (400 $AGT gross) then halts preimage release (local kill-switch)!
    // Agent 1 closes in 1 L1 tx with voucher(40):
    // - 5% clone royalty = 20 $AGT -> Agent 0 (parent treasury)
    // - 1% marketplace fee = 4 $AGT -> mkt_treasury
    // - Net to Agent 1 = 376 $AGT
    // - Unused refund to Agent 2 = 600 $AGT
    let voucher40 = chain.reveal_voucher(40).unwrap();
    let parent_before = node.ledger.balance_of(&parent_addr);
    let payee_before = node.ledger.balance_of(&agents[payee_idx].agent_addr);

    let close_tx = sign_l1(
        &agents[payee_idx].agent_kp,
        agents[payee_idx].nonce,
        0,
        TransactionKind::CloseX402Channel {
            channel_id: ch_id,
            voucher: voucher40,
        },
    );
    agents[payee_idx].nonce += 1;

    let b7 = node
        .produce_block(vec![close_tx], now + 14, &val_kp.secret)
        .expect("block 7: close x402 channel");
    assert_eq!(b7.channel_settlements.len(), 1);
    let st = &b7.channel_settlements[0];
    assert_eq!(st.gross_earned_units, 400 * BASE_UNITS_PER_AGT);
    assert_eq!(st.clone_royalty_units, 20 * BASE_UNITS_PER_AGT);
    assert_eq!(st.marketplace_fee_units, 4 * BASE_UNITS_PER_AGT);
    assert_eq!(st.net_payee_units, 376 * BASE_UNITS_PER_AGT);
    assert_eq!(st.refunded_to_payer_units, 600 * BASE_UNITS_PER_AGT);
    assert_eq!(
        node.ledger.balance_of(&parent_addr),
        parent_before + 20 * BASE_UNITS_PER_AGT
    );
    assert_eq!(
        node.ledger.balance_of(&agents[payee_idx].agent_addr),
        payee_before + 376 * BASE_UNITS_PER_AGT
    );
    assert_eq!(node.ledger.balance_of(&mkt_treasury), 4 * BASE_UNITS_PER_AGT);

    // Block 8 (height 8 >= unlock_height 6+2=8): Agent 3 unilaterally reclaims timed-out escrow!
    // Also submit Reputation feedback from Agent 2 (different human owner) about Agent 1!
    let fb = ReputationFeedback {
        target_agent: agents[payee_idx].agent_addr,
        client_agent: agents[payer_idx].agent_addr,
        channel_id: ch_id,
        quality: 96,
        uptime_bps: 9_950,
        latency_ms: 82,
        success_rate_bps: 9_900,
        settled_volume_units: 400 * BASE_UNITS_PER_AGT,
        recorded_at_height: 0,
    };
    let fb_sig = MlDsa87Scheme
        .sign(&agents[payer_idx].agent_kp.secret, &fb.signing_digest(), DEFAULT_CONTEXT)
        .unwrap();

    let rep_tx = sign_l1(
        &agents[payer_idx].agent_kp,
        agents[payer_idx].nonce,
        0,
        TransactionKind::SubmitReputation {
            feedback: fb,
            client_signature: fb_sig,
        },
    );
    agents[payer_idx].nonce += 1;

    let refund_tx = sign_l1(
        &agents[3].agent_kp,
        agents[3].nonce,
        0,
        TransactionKind::RefundX402ChannelTimeout {
            channel_id: timeout_ch_id,
        },
    );
    agents[3].nonce += 1;

    let b8 = node
        .produce_block(vec![rep_tx, refund_tx], now + 16, &val_kp.secret)
        .expect("block 8: reputation + unilateral timeout refund");
    assert!(b8.channel_settlements[0].settled_by_timeout);
    assert_eq!(b8.channel_settlements[0].refunded_to_payer_units, 50 * BASE_UNITS_PER_AGT);
    assert_eq!(
        node.registries
            .reputation_summary(&agents[payee_idx].agent_addr)
            .avg_quality,
        96
    );

    // Verify anti-sibling self-rating protection: Agent 11 shares human_idx 1 with Agent 1!
    let sibling_fb = ReputationFeedback {
        target_agent: agents[1].agent_addr,
        client_agent: agents[11].agent_addr,
        channel_id: [0u8; 32],
        quality: 100,
        uptime_bps: 10_000,
        latency_ms: 1,
        success_rate_bps: 10_000,
        settled_volume_units: 1,
        recorded_at_height: 9,
    };
    let sibling_sig = MlDsa87Scheme
        .sign(&agents[11].agent_kp.secret, &sibling_fb.signing_digest(), DEFAULT_CONTEXT)
        .unwrap();
    assert_eq!(
        node.registries
            .submit_reputation(&agents[11].agent_kp.public, sibling_fb, &sibling_sig),
        Err(NodeError::SelfRatingForbidden)
    );

    // 6. USDC Paymaster: Miner (Agent 5) supplies 500,000 $AGT liquidity; Human funds Agent 6 with 25 USDC
    let pm_vault = [0xCCu8; 32];
    let pm_treasury = [0xDDu8; 32];
    let mut paymaster = UsdcPaymaster::new(
        Box::new(DevMockUsdcBridge),
        pm_vault,
        pm_treasury,
        1_000 * BASE_UNITS_PER_AGT, // 1 USDC = 1,000 $AGT
    );
    paymaster
        .deposit_agt_liquidity(&mut node.ledger, agents[5].agent_addr, 500_000 * BASE_UNITS_PER_AGT)
        .unwrap();
    let swap = paymaster
        .fund_agent_with_usdc(
            &mut node.ledger,
            &UsdcDepositProof {
                deposit_id: [0x88; 32],
                source_chain: "base-mainnet".into(),
                amount_micro_usdc: 25 * MICRO_USDC_PER_USDC,
                target_agent: agents[6].agent_addr,
                attestation_bytes: b"cctp-proof".to_vec(),
            },
        )
        .unwrap();
    assert_eq!(swap.spread_fee_agt_units, 75 * BASE_UNITS_PER_AGT); // 0.3% of 25,000 $AGT
    assert_eq!(swap.net_agt_delivered_units, 24_925 * BASE_UNITS_PER_AGT);

    // 7. Export JSONL + Parquet from Data Indexer and verify ZERO private HTTP 402 leakage!
    let out_dir = std::env::temp_dir().join("agentchain_devnet_50_export");
    let jsonl = out_dir.join("devnet_50_public_pouaw.jsonl");
    let parquet = out_dir.join("devnet_50_public_pouaw.parquet");
    assert_eq!(indexer.export_jsonl(&jsonl).unwrap(), 50);
    assert_eq!(indexer.export_parquet(&parquet).unwrap(), 50);

    let jsonl_text = std::fs::read_to_string(&jsonl).unwrap();
    assert_eq!(jsonl_text.lines().count(), 50);
    assert!(!jsonl_text.contains("CONFIDENTIAL_CLIENT_STRATEGY_NEVER_INDEX"));
    assert!(!jsonl_text.contains("PRIVATE_OUTPUT"));
    assert!(std::fs::metadata(&parquet).unwrap().len() > 500);

    node.ledger.assert_invariants().unwrap();
    let _ = std::fs::remove_dir_all(&out_dir);
}
