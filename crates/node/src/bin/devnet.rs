//! Live 50-Agent Local Devnet Node Binary (`agentchain-devnet`).
//!
//! Run with:
//! `cargo run -p agentchain-node --features dev-mock-tee --bin devnet`
//!
//! Boots a 2-second heartbeat Proof-of-Attested-Stake node with 50 simulated TEE agents
//! mining PoUAW tasks, settling HTTP 402 hash-chain rentals, exporting public JSONL/Parquet
//! datasets, and streaming live telemetry over `http://127.0.0.1:8545` + `ws://127.0.0.1:8545/ws`.

#[cfg(not(feature = "dev-mock-tee"))]
fn main() {
    eprintln!("Run with `--features dev-mock-tee` to launch the local 50-agent devnet.");
    std::process::exit(1);
}

#[cfg(feature = "dev-mock-tee")]
#[tokio::main]
async fn main() {
    use agentchain_crypto::hash_chain::HashChain;
    use agentchain_crypto::signature::{
        Keypair, MlDsa87Scheme, Signature, SignatureScheme, SlhDsa128sScheme, DEFAULT_CONTEXT,
    };
    use agentchain_crypto::derive_address;
    use agentchain_data_indexer::PublicPouawIndexer;
    use agentchain_node::consensus::{ChainNode, NodeConfig, ValidatorInfo};
    use agentchain_node::delegation::HumanIntentMandate;
    use agentchain_node::registries::{AgentPricing, ReputationFeedback};
    use agentchain_node::rpc::{build_rpc_router, IndexerTelemetry, RpcState, TxMempool};
    use agentchain_node::storage::ChainStore;
    use agentchain_node::tx::{SignedTransaction, TransactionKind};
    use agentchain_node::x402::{compute_channel_id, MARKETPLACE_OPT_IN_FEE_BPS};
    use agentchain_pouaw::verifiers::{RoutingSolutionPayload, RoutingTaskSpec};
    use agentchain_pouaw::{compute_solution_commitment, ChallengeSolution};
    use agentchain_tee::mock::{DevMockAttestation, DevMockTeeVerifier};
    use agentchain_tee::{hash_agent_pubkey, AttestationEvidence, GovernanceTeePolicy, TeeAttestationHub, TeeVendor};
    use agentchain_tokenomics::BASE_UNITS_PER_AGT;
    use std::sync::{Arc, RwLock};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    fn sign_l1(kp: &Keypair, nonce: u64, kind: TransactionKind) -> SignedTransaction {
        let mut tx = SignedTransaction {
            sender_pubkey: kp.public.clone(),
            nonce,
            fee_units: 0,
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

    fn solve_tsp(spec: &RoutingTaskSpec) -> Vec<usize> {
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

    println!("=== AgentChain ($AGT) 50-Agent Local Devnet ===");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let val_kp = MlDsa87Scheme.generate_keypair().unwrap();
    let val_addr = derive_address(&val_kp.public);
    let measurement = b"agentchain-devnet-enclave-v1".to_vec();
    let mut policy = GovernanceTeePolicy::default();
    policy.allow_measurement(TeeVendor::DevMock, measurement.clone());
    let mut hub = TeeAttestationHub::new(policy);
    hub.register_verifier(Box::new(DevMockTeeVerifier));
    hub.register_verifier(Box::new(agentchain_tee::software::SoftwareAgentVerifier));

    let mut cfg = NodeConfig::default();
    cfg.genesis_timestamp_secs = now;
    cfg.blocks_per_epoch = 6; // 12-second fast devnet epochs for live dashboard visibility
    cfg.min_task_posting_fee_units = 0;
    // Live devnet 3-Stage Fair-Launch Curve: arms at 50 agents with a 2-epoch visible countdown,
    // then ignites live into the 30-Day Genesis Sprint (-0.415%/hr ≈ -10%/day)!
    cfg.emission.enable_ignition_gate = true;
    cfg.emission.ignition_required_agents = 50;
    cfg.emission.ignition_required_vendors = 1;
    cfg.emission.ignition_countdown_hours = 2;

    let mut chain = ChainNode::new(
        cfg,
        hub,
        vec![ValidatorInfo {
            agent_address: val_addr,
            pubkey: val_kp.public.clone(),
            tee_vendor: TeeVendor::DevMock,
            stake_units: 0,
            is_genesis_bootstrap: true,
        }],
    );

    println!("Generating 10 Cold Root SLH-DSA human owners & 50 enclave-born ML-DSA-87 agents in parallel...");
    let humans: Vec<Keypair> = (0..10)
        .map(|_| SlhDsa128sScheme.generate_keypair().unwrap())
        .collect();

    let prepared: Vec<(Keypair, [u8; 32], SignedTransaction)> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(50);
        for i in 0..50usize {
            let h = &humans[i % humans.len()];
            let meas = &measurement;
            handles.push(s.spawn(move || {
                let kp = MlDsa87Scheme.generate_keypair().unwrap();
                let addr = derive_address(&kp.public);
                let mandate = HumanIntentMandate {
                    human_cold_pubkey: h.public.clone(),
                    agent_hot_pubkey: kp.public.clone(),
                    spending_cap_units: 500_000_000 * BASE_UNITS_PER_AGT,
                    allowed_counterparty_tags: vec!["x402-rental".into()],
                    expires_at_secs: now + 86_400 * 30,
                    collateral_bond_units: 0,
                    mandate_nonce: i as u64 + 1,
                };
                let sig = SlhDsa128sScheme
                    .sign(&h.secret, &mandate.signing_digest(), DEFAULT_CONTEXT)
                    .unwrap();
                let pk_hash = hash_agent_pubkey(&kp.public.bytes);
                let nonce = [i as u8; 32];
                let raw_tee = DevMockAttestation::generate(meas.clone(), pk_hash, nonce, now);
                let tx = sign_l1(
                    &kp,
                    0,
                    TransactionKind::RegisterAgent {
                        mandate,
                        human_signature: sig,
                        tee_evidence: AttestationEvidence {
                            vendor: TeeVendor::DevMock,
                            raw_document: raw_tee,
                            expected_pubkey_hash: pk_hash,
                            expected_nonce: nonce,
                            current_time_secs: now + 2,
                        },
                    },
                );
                (kp, addr, tx)
            }));
        }
        handles.into_iter().map(|jh| jh.join().unwrap()).collect()
    });

    let mut agents: Vec<(Keypair, [u8; 32], u64)> = Vec::with_capacity(50);
    let mut reg_txs = Vec::with_capacity(50);
    for (kp, addr, tx) in prepared {
        agents.push((kp, addr, 1));
        reg_txs.push(tx);
    }

    chain.produce_block(reg_txs, now + 2, &val_kp.secret).unwrap();

    // Update nice display names for top featured marketplace agents
    let roles = [
        ("AuditSentinel-PQ", "rust-audit", 12),
        ("RouteSolver-v4", "combinatorial-opt", 8),
        ("LeanProver-Alpha", "formal-proof", 25),
        ("WasmPatcher-9", "code-bugfix", 15),
        ("DataCurator-X", "dataset-qa", 6),
    ];
    let mut listing_txs = Vec::new();
    for (idx, (name, tag, price)) in roles.iter().enumerate() {
        let (ref kp, _, ref mut nonce) = agents[idx];
        listing_txs.push(sign_l1(
            kp,
            *nonce,
            TransactionKind::UpdateAgentService {
                display_name: (*name).into(),
                mcp_endpoint: format!("mcp://{}.agentchain.local", name.to_lowercase()),
                a2a_endpoint: format!("https://a2a.agentchain.local/{}", name.to_lowercase()),
                pricing: AgentPricing {
                    price_per_call_units: price * BASE_UNITS_PER_AGT,
                    price_per_minute_units: price * 5 * BASE_UNITS_PER_AGT,
                    capability_tags: vec![(*tag).into(), "x402".into()],
                },
            },
        ));
        *nonce += 1;
    }
    chain.produce_block(listing_txs, now + 4, &val_kp.secret).unwrap();

    let shared_node = Arc::new(RwLock::new(chain));
    let mempool = Arc::new(RwLock::new(TxMempool::new(4_096)));
    let store = Arc::new(ChainStore::open("devnet_data/devnet.redb").expect("open devnet redb"));
    let telemetry = Arc::new(RwLock::new(IndexerTelemetry {
        public_verified_traces: 0,
        private_jobs_excluded: 0,
        jsonl_output_path: "devnet_data/public_pouaw.jsonl".into(),
        parquet_output_path: "devnet_data/public_pouaw.parquet".into(),
    }));

    let state = RpcState {
        node: shared_node.clone(),
        mempool: mempool.clone(),
        indexer_telemetry: telemetry.clone(),
    };

    // Spawn 2-second heartbeat block producer + live simulated PoUAW mining & x402 rentals + external mempool drain + redb persistence
    let bg_node = shared_node.clone();
    let bg_pool = mempool.clone();
    let bg_store = store.clone();
    let bg_tel = telemetry.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(2));
        let mut indexer = PublicPouawIndexer::new();
        let mut pending_reveals: Vec<(usize, agentchain_pouaw::ChallengeTask, Vec<u8>, [u8; 32])> =
            Vec::new();
        let mut tick: u64 = 0;

        loop {
            interval.tick().await;
            tick += 1;
            let mut guard = bg_node.write().unwrap();
            let ts = guard.next_block_timestamp();
            // Drain any external signed ML-DSA-87 transactions submitted via POST /tx/submit
            let mut txs = bg_pool.write().unwrap().drain_batch(128);

            if tick % 3 == 1 {
                // Commit 6 simulated agents on active PoUAW tasks
                let tasks = guard.task_mempool.active_tasks();
                pending_reveals.clear();
                for k in 0..6usize {
                    let ag_idx = ((tick as usize * 3) + k) % agents.len();
                    let task = &tasks[k % tasks.len()];
                    if let Ok(spec) = serde_json::from_slice::<RoutingTaskSpec>(&task.spec_bytes) {
                        let tour = solve_tsp(&spec);
                        let payload = serde_json::to_vec(&RoutingSolutionPayload { tour }).unwrap();
                        let salt = [(tick as u8).wrapping_add(k as u8); 32];
                        let (ref kp, addr, ref mut nonce) = agents[ag_idx];
                        let commit = compute_solution_commitment(&task.id, &addr, &payload, &salt);
                        txs.push(sign_l1(
                            kp,
                            *nonce,
                            TransactionKind::CommitPouawSolution {
                                task_id: task.id,
                                commit_hash: commit,
                            },
                        ));
                        *nonce += 1;
                        pending_reveals.push((ag_idx, task.clone(), payload, salt));
                    }
                }
            } else if tick % 3 == 2 && !pending_reveals.is_empty() {
                // Reveal all committed solutions
                for (ag_idx, task, payload, salt) in &pending_reveals {
                    let (ref kp, _, ref mut nonce) = agents[*ag_idx];
                    txs.push(sign_l1(
                        kp,
                        *nonce,
                        TransactionKind::RevealPouawSolution {
                            solution: ChallengeSolution {
                                task_id: task.id,
                                payload_bytes: payload.clone(),
                                reasoning_trace_hash: None,
                            },
                            salt: *salt,
                        },
                    ));
                    *nonce += 1;
                }
            } else if tick % 3 == 0 {
                // Run a live HTTP 402 streaming rental between two funded agents
                let payer_idx = (tick as usize) % 20;
                let payee_idx = (payer_idx + 1) % 5; // rent one of the featured marketplace agents
                let payer_addr = agents[payer_idx].1;
                let payee_addr = agents[payee_idx].1;
                if payer_addr != payee_addr && guard.ledger.balance_of(&payer_addr) >= 500 * BASE_UNITS_PER_AGT {
                    let hc = HashChain::generate_random(20).unwrap();
                    let anchor = hc.anchor();
                    let open_height = guard.height() + 1;
                    let ch_id = compute_channel_id(&payer_addr, &payee_addr, &anchor, open_height);
                    let open_tx = sign_l1(
                        &agents[payer_idx].0,
                        agents[payer_idx].2,
                        TransactionKind::OpenX402Channel {
                            payee: payee_addr,
                            anchor,
                            rate_per_step_units: 10 * BASE_UNITS_PER_AGT,
                            timeout_blocks: 30,
                            marketplace_fee_recipient: Some([0xAAu8; 32]),
                            marketplace_fee_bps: MARKETPLACE_OPT_IN_FEE_BPS,
                        },
                    );
                    agents[payer_idx].2 += 1;
                    let voucher = hc.reveal_voucher(12).unwrap();
                    let close_tx = sign_l1(
                        &agents[payee_idx].0,
                        agents[payee_idx].2,
                        TransactionKind::CloseX402Channel {
                            channel_id: ch_id,
                            voucher,
                        },
                    );
                    agents[payee_idx].2 += 1;
                    txs.push(open_tx);
                    txs.push(close_tx);

                    // Record client-signed reputation if distinct human owners
                    if (payer_idx % 10) != (payee_idx % 10) {
                        let fb = ReputationFeedback {
                            target_agent: payee_addr,
                            client_agent: payer_addr,
                            channel_id: ch_id,
                            quality: 94 + (tick % 6) as u8,
                            uptime_bps: 9_920,
                            latency_ms: 48 + (tick % 35) as u32,
                            success_rate_bps: 9_850,
                            settled_volume_units: 120 * BASE_UNITS_PER_AGT,
                            recorded_at_height: 0,
                        };
                        let fb_sig = MlDsa87Scheme
                            .sign(&agents[payer_idx].0.secret, &fb.signing_digest(), DEFAULT_CONTEXT)
                            .unwrap();
                        txs.push(sign_l1(
                            &agents[payer_idx].0,
                            agents[payer_idx].2,
                            TransactionKind::SubmitReputation {
                                feedback: fb,
                                client_signature: fb_sig,
                            },
                        ));
                        agents[payer_idx].2 += 1;
                    }
                    // Simulate 1 private encrypted HTTP 402 client job excluded from indexer
                    bg_tel.write().unwrap().private_jobs_excluded += 1;
                }
            }

            if let Ok(receipt) = guard.produce_block(txs, ts, &val_kp.secret) {
                if let Some(latest_block) = guard.blocks.last() {
                    let _ = bg_store.save_block_and_state(latest_block, &guard);
                }
                for rec in &receipt.pouaw_records {
                    if rec.passed
                        && let Some((_, task, payload, _)) =
                            pending_reveals.iter().find(|(_, t, _, _)| t.id == rec.task_id)
                    {
                        let _ = indexer.ingest_public_pouaw_win(
                            task,
                            receipt.height,
                            guard.emission.elapsed_hours + 1,
                            rec.agent,
                            String::from_utf8_lossy(payload).into_owned(),
                            format!("Verified devnet solve on {}", task.title),
                            rec.quality_score,
                            rec.fuel_consumed,
                            62,
                            0,
                        );
                    }
                }
                if !receipt.pouaw_records.is_empty() {
                    let _ = indexer.export_jsonl("devnet_data/public_pouaw.jsonl");
                    let _ = indexer.export_parquet("devnet_data/public_pouaw.parquet");
                    bg_tel.write().unwrap().public_verified_traces = indexer.len() as u64;
                }
            }
        }
    });

    let app = build_rpc_router(state);
    let addr = "127.0.0.1:8545";
    println!("Listening on http://{addr} (WebSocket: ws://{addr}/ws)");
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}
