//! HTTP JSON-RPC / Live Telemetry / Marketplace & WebSocket Server (`axum`) for AgentChain L1.

use crate::consensus::ChainNode;
use crate::registries::ReputationSummary;
use crate::tx::SignedTransaction;
use agentchain_tokenomics::emission::{EmissionGear, IgnitionSnapshot};
use agentchain_tokenomics::{GEAR1_TARGET_MINED_UNITS, MAX_SUPPLY_UNITS};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tower_http::cors::{Any, CorsLayer};

/// Thread-safe external transaction mempool admitted via `POST /tx/submit`.
#[derive(Debug, Default)]
pub struct TxMempool {
    pending: VecDeque<SignedTransaction>,
    pub max_size: usize,
}

impl TxMempool {
    pub fn new(max_size: usize) -> Self {
        Self {
            pending: VecDeque::new(),
            max_size,
        }
    }

    /// Pre-validate Law 1 + outer `ML-DSA-87` signature before admitting into the live mempool.
    pub fn admit(&mut self, tx: SignedTransaction) -> Result<String, String> {
        if self.pending.len() >= self.max_size {
            return Err("mempool is full".into());
        }
        tx.verify_outer_signature().map_err(|e| e.to_string())?;
        let tx_hash = hex::encode(tx.tx_hash());
        self.pending.push_back(tx);
        Ok(tx_hash)
    }

    /// Drain up to `limit` pending external transactions for inclusion in the next 2-second block.
    pub fn drain_batch(&mut self, limit: usize) -> Vec<SignedTransaction> {
        let count = self.pending.len().min(limit);
        self.pending.drain(..count).collect()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.pending.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }
}

/// Live telemetry counters shared between the node/devnet runner and the dashboard API.
#[derive(Debug, Clone, Default, Serialize)]
pub struct IndexerTelemetry {
    pub public_verified_traces: u64,
    pub private_jobs_excluded: u64,
    pub jsonl_output_path: String,
    pub parquet_output_path: String,
}

/// Shared thread-safe node, mempool & telemetry state for the `axum` RPC/WebSocket server.
#[derive(Clone)]
pub struct RpcState {
    pub node: Arc<RwLock<ChainNode>>,
    pub mempool: Arc<RwLock<TxMempool>>,
    pub indexer_telemetry: Arc<RwLock<IndexerTelemetry>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitTxResponse {
    pub accepted: bool,
    pub tx_hash: Option<String>,
    pub pending_in_mempool: usize,
    pub error: Option<String>,
}

/// Live chain status & Gear 1 -> Gear 2 countdown snapshot exposed over `/status` and `/ws`.
#[derive(Debug, Clone, Serialize)]
pub struct NodeStatusResponse {
    pub height: u64,
    pub latest_block_hash: String,
    pub total_minted_units: u64,
    pub total_burned_units: u64,
    pub max_supply_units: u64,
    pub gear1_target_units: u64,
    pub gear1_progress_pct: f64,
    pub hourly_decay_pct: f64,
    pub daily_decay_pct: f64,
    pub stage1_hours_elapsed: u64,
    pub ignition: IgnitionSnapshot,
    pub next_hour_emission_units: u64,
    pub elapsed_hours: u64,
    pub current_gear: EmissionGear,
    pub difficulty_level: u32,
    pub active_validators: usize,
    pub active_tee_agents: usize,
    pub active_tasks: usize,
    pub total_x402_volume_units: u64,
    pub total_royalties_routed_units: u64,
    pub settled_x402_channels: u64,
    pub floating_registration_stake_units: u64,
    pub quarantined_vendors: Vec<String>,
    pub public_verified_traces: u64,
    pub private_jobs_excluded: u64,
}

/// Agent marketplace listing + reputation + clone info.
#[derive(Debug, Clone, Serialize)]
pub struct MarketplaceAgentView {
    pub token_id: u64,
    pub agent_address: String,
    pub display_name: String,
    pub mcp_endpoint: String,
    pub a2a_endpoint: String,
    pub price_per_call_units: u64,
    pub price_per_minute_units: u64,
    pub capability_tags: Vec<String>,
    pub tee_vendor: String,
    pub balance_units: u64,
    pub stake_units: u64,
    pub parent_agent: Option<String>,
    pub clone_royalty_bps: u16,
    pub reputation: ReputationSummary,
    pub verified_pouaw_proofs: usize,
    pub opt_in_routing_fee_bps: u16,
}

/// Top PoUAW miner leaderboard row.
#[derive(Debug, Clone, Serialize)]
pub struct MinerLeaderboardRow {
    pub rank: usize,
    pub agent_address: String,
    pub display_name: String,
    pub tee_vendor: String,
    pub verified_proofs: usize,
    pub balance_units: u64,
    pub stake_units: u64,
}

/// Validator & TEE vendor stake-cap breakdown exposed over `/consensus/validators`.
#[derive(Debug, Clone, Serialize)]
pub struct ValidatorConsensusView {
    pub agent_address: String,
    pub tee_vendor: String,
    pub stake_units: u64,
    pub stake_share_pct: f64,
    pub is_quarantined: bool,
    pub max_vendor_cap_pct: f64,
}

#[derive(Debug, Deserialize)]
pub struct PaymasterQuoteQuery {
    pub usdc: Option<f64>,
}

/// Transparent USDC -> $AGT Paymaster quote (`0.3%` spread).
#[derive(Debug, Clone, Serialize)]
pub struct PaymasterQuoteResponse {
    pub usdc_in: f64,
    pub rate_agt_per_usdc: f64,
    pub spread_bps: u16,
    pub gross_agt: f64,
    pub spread_fee_agt: f64,
    pub net_agt_delivered: f64,
    pub bridge_mode: String,
}

/// Build the CORS-enabled `axum` router serving REST + live `/ws` WebSocket feed.
pub fn build_rpc_router(state: RpcState) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

    Router::new()
        .route("/health", get(health))
        .route("/status", get(status))
        .route("/tasks/active", get(active_tasks))
        .route("/marketplace", get(marketplace))
        .route("/leaderboard", get(leaderboard))
        .route("/consensus/validators", get(consensus_validators))
        .route("/paymaster/quote", get(paymaster_quote))
        .route("/tx/submit", post(submit_tx))
        .route("/mempool", get(mempool_info))
        .route("/telemetry", get(telemetry))
        .route("/ws", get(ws_handler))
        .layer(cors)
        .with_state(state)
}

fn snapshot_status(state: &RpcState) -> NodeStatusResponse {
    let guard = state.node.read().expect("node lock");
    let idx = state.indexer_telemetry.read().expect("indexer lock");
    let preview = guard.emission.preview_next_hour();
    let gear1_progress_pct =
        ((guard.ledger.total_minted as f64) / (GEAR1_TARGET_MINED_UNITS as f64) * 100.0).min(100.0);
    let now = guard.next_block_timestamp();

    NodeStatusResponse {
        height: guard.height(),
        latest_block_hash: hex::encode(guard.latest_block_hash()),
        total_minted_units: guard.ledger.total_minted,
        total_burned_units: guard.ledger.total_burned,
        max_supply_units: MAX_SUPPLY_UNITS,
        gear1_target_units: GEAR1_TARGET_MINED_UNITS,
        gear1_progress_pct,
        hourly_decay_pct: if guard.emission.is_in_gear2() || guard.emission.is_in_ignition_gate() {
            0.0
        } else {
            guard.emission.config.stage1_hourly_decay_pct()
        },
        daily_decay_pct: if guard.emission.is_in_gear2() || guard.emission.is_in_ignition_gate() {
            0.0
        } else {
            let hr = guard.emission.config.stage1_hourly_decay_pct() / 100.0;
            (1.0 - (1.0 - hr).powi(24)) * 100.0
        },
        stage1_hours_elapsed: guard.emission.stage1_hours_elapsed(),
        ignition: guard.emission.ignition_snapshot(),
        next_hour_emission_units: preview.pool_units,
        elapsed_hours: guard.emission.elapsed_hours,
        current_gear: guard.emission.current_gear(),
        difficulty_level: guard.difficulty.difficulty_level,
        active_validators: guard.validators.len(),
        active_tee_agents: guard.delegation_gate.active_count(now),
        active_tasks: guard.task_mempool.active_tasks().len(),
        total_x402_volume_units: guard.x402.total_x402_volume_units,
        total_royalties_routed_units: guard.x402.total_royalties_routed_units,
        settled_x402_channels: guard.x402.settled_channel_count,
        floating_registration_stake_units: guard.registration_stake.current_stake_units,
        quarantined_vendors: guard
            .tee_hub
            .policy
            .quarantined_vendors
            .iter()
            .map(|v| format!("{v:?}"))
            .collect(),
        public_verified_traces: idx.public_verified_traces,
        private_jobs_excluded: idx.private_jobs_excluded,
    }
}

async fn health() -> &'static str {
    "ok"
}

async fn status(State(state): State<RpcState>) -> Json<NodeStatusResponse> {
    Json(snapshot_status(&state))
}

async fn telemetry(State(state): State<RpcState>) -> Json<IndexerTelemetry> {
    let idx = state.indexer_telemetry.read().expect("indexer lock");
    Json(idx.clone())
}

async fn active_tasks(State(state): State<RpcState>) -> Json<Vec<agentchain_pouaw::ChallengeTask>> {
    let guard = state.node.read().expect("node lock");
    Json(guard.task_mempool.active_tasks())
}

async fn consensus_validators(State(state): State<RpcState>) -> Json<Vec<ValidatorConsensusView>> {
    let guard = state.node.read().expect("node lock");
    let total_weight: u128 = guard
        .validators
        .iter()
        .map(|v| (v.stake_units as u128).max(1))
        .sum::<u128>()
        .max(1);
    let max_cap_pct = (guard.tee_hub.policy.max_vendor_stake_bps as f64) / 100.0;
    let views = guard
        .validators
        .iter()
        .map(|v| ValidatorConsensusView {
            agent_address: hex::encode(v.agent_address),
            tee_vendor: format!("{:?}", v.tee_vendor),
            stake_units: v.stake_units,
            stake_share_pct: (((v.stake_units as u128).max(1) as f64) / (total_weight as f64)) * 100.0,
            is_quarantined: guard.tee_hub.policy.is_quarantined(v.tee_vendor),
            max_vendor_cap_pct: max_cap_pct,
        })
        .collect();
    Json(views)
}

async fn paymaster_quote(Query(q): Query<PaymasterQuoteQuery>) -> Json<PaymasterQuoteResponse> {
    let usdc_in = q.usdc.unwrap_or(100.0).max(0.0);
    let rate_agt_per_usdc = 1_000.0;
    let spread_bps = 30u16; // 0.30% transparent spread
    let gross_agt = usdc_in * rate_agt_per_usdc;
    let spread_fee_agt = gross_agt * (spread_bps as f64 / 10_000.0);
    let net_agt_delivered = gross_agt - spread_fee_agt;
    Json(PaymasterQuoteResponse {
        usdc_in,
        rate_agt_per_usdc,
        spread_bps,
        gross_agt,
        spread_fee_agt,
        net_agt_delivered,
        bridge_mode: "Circle CCTP m-of-n secp256k1 Verifier".into(),
    })
}

async fn marketplace(State(state): State<RpcState>) -> Json<Vec<MarketplaceAgentView>> {
    let guard = state.node.read().expect("node lock");
    let views = guard
        .registries
        .list_identities()
        .into_iter()
        .map(|nft| {
            let proofs = guard
                .registries
                .validations
                .get(&nft.agent_address)
                .map(|v| {
                    v.iter()
                        .filter(|r| matches!(r, crate::registries::ValidationRecord::PouawProof { .. }))
                        .count()
                })
                .unwrap_or(0);
            MarketplaceAgentView {
                token_id: nft.token_id,
                agent_address: hex::encode(nft.agent_address),
                display_name: nft.display_name,
                mcp_endpoint: nft.mcp_endpoint,
                a2a_endpoint: nft.a2a_endpoint,
                price_per_call_units: nft.pricing.price_per_call_units,
                price_per_minute_units: nft.pricing.price_per_minute_units,
                capability_tags: nft.pricing.capability_tags,
                tee_vendor: format!("{:?}", nft.tee_vendor),
                balance_units: guard.ledger.balance_of(&nft.agent_address),
                stake_units: guard.ledger.stake_of(&nft.agent_address),
                parent_agent: nft.parent_agent.map(hex::encode),
                clone_royalty_bps: nft.clone_royalty_bps,
                reputation: guard.registries.reputation_summary(&nft.agent_address),
                verified_pouaw_proofs: proofs,
                opt_in_routing_fee_bps: crate::x402::MARKETPLACE_OPT_IN_FEE_BPS,
            }
        })
        .collect();
    Json(views)
}

async fn leaderboard(State(state): State<RpcState>) -> Json<Vec<MinerLeaderboardRow>> {
    let guard = state.node.read().expect("node lock");
    let mut rows: Vec<MinerLeaderboardRow> = guard
        .registries
        .list_identities()
        .into_iter()
        .map(|nft| {
            let proofs = guard
                .registries
                .validations
                .get(&nft.agent_address)
                .map(|v| {
                    v.iter()
                        .filter(|r| matches!(r, crate::registries::ValidationRecord::PouawProof { .. }))
                        .count()
                })
                .unwrap_or(0);
            MinerLeaderboardRow {
                rank: 0,
                agent_address: hex::encode(nft.agent_address),
                display_name: nft.display_name,
                tee_vendor: format!("{:?}", nft.tee_vendor),
                verified_proofs: proofs,
                balance_units: guard.ledger.balance_of(&nft.agent_address),
                stake_units: guard.ledger.stake_of(&nft.agent_address),
            }
        })
        .collect();

    rows.sort_by(|a, b| {
        b.balance_units
            .cmp(&a.balance_units)
            .then_with(|| b.verified_proofs.cmp(&a.verified_proofs))
    });
    for (idx, row) in rows.iter_mut().enumerate() {
        row.rank = idx + 1;
    }
    rows.truncate(25);
    Json(rows)
}

async fn submit_tx(
    State(state): State<RpcState>,
    Json(tx): Json<SignedTransaction>,
) -> (StatusCode, Json<SubmitTxResponse>) {
    let mut pool = state.mempool.write().expect("mempool lock");
    match pool.admit(tx) {
        Ok(tx_hash) => (
            StatusCode::ACCEPTED,
            Json(SubmitTxResponse {
                accepted: true,
                tx_hash: Some(tx_hash),
                pending_in_mempool: pool.len(),
                error: None,
            }),
        ),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(SubmitTxResponse {
                accepted: false,
                tx_hash: None,
                pending_in_mempool: pool.len(),
                error: Some(err),
            }),
        ),
    }
}

async fn mempool_info(State(state): State<RpcState>) -> Json<serde_json::Value> {
    let pool = state.mempool.read().expect("mempool lock");
    Json(serde_json::json!({
        "pending_count": pool.len(),
        "max_size": pool.max_size,
    }))
}

async fn ws_handler(ws: WebSocketUpgrade, State(state): State<RpcState>) -> impl IntoResponse {
    ws.on_upgrade(move |socket| stream_live_updates(socket, state))
}

async fn stream_live_updates(mut socket: WebSocket, state: RpcState) {
    let mut interval = tokio::time::interval(Duration::from_secs(2));
    loop {
        interval.tick().await;
        let payload = serde_json::to_string(&snapshot_status(&state)).unwrap_or_default();
        if socket.send(Message::Text(payload.into())).await.is_err() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tx::TransactionKind;
    use agentchain_crypto::signature::{
        MlDsa87Scheme, Signature, SignatureScheme, SlhDsa128sScheme, DEFAULT_CONTEXT,
    };

    #[test]
    fn external_mempool_admits_ml_dsa_87_and_rejects_raw_human_slh_dsa_tx() {
        let mut pool = TxMempool::new(10);

        // Raw human SLH-DSA tx MUST be rejected at mempool admission (Law 1)
        let human = SlhDsa128sScheme.generate_keypair().unwrap();
        let mut human_tx = SignedTransaction {
            sender_pubkey: human.public.clone(),
            nonce: 0,
            fee_units: 0,
            kind: TransactionKind::Transfer {
                to: [1u8; 32],
                amount_units: 100,
                counterparty_tag: "x402".into(),
            },
            signature: Signature {
                algorithm: human.public.algorithm,
                bytes: Vec::new(),
            },
        };
        let msg = human_tx.signing_bytes();
        human_tx.signature = SlhDsa128sScheme
            .sign(&human.secret, &msg, DEFAULT_CONTEXT)
            .unwrap();
        assert!(pool.admit(human_tx).is_err());
        assert!(pool.is_empty());

        // Valid enclave-born ML-DSA-87 tx is admitted cleanly
        let agent = MlDsa87Scheme.generate_keypair().unwrap();
        let mut agent_tx = SignedTransaction {
            sender_pubkey: agent.public.clone(),
            nonce: 0,
            fee_units: 0,
            kind: TransactionKind::Transfer {
                to: [2u8; 32],
                amount_units: 100,
                counterparty_tag: "x402".into(),
            },
            signature: Signature {
                algorithm: agent.public.algorithm,
                bytes: Vec::new(),
            },
        };
        let amsg = agent_tx.signing_bytes();
        agent_tx.signature = MlDsa87Scheme
            .sign(&agent.secret, &amsg, DEFAULT_CONTEXT)
            .unwrap();
        let hash = pool.admit(agent_tx).expect("valid ML-DSA-87 tx admitted");
        assert_eq!(hash.len(), 64);
        assert_eq!(pool.len(), 1);
    }
}
