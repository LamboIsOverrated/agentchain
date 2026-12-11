//! Production Unified AgentChain ($AGT) L1 Node CLI (`agentchain-node`).
//!
//! Compiles cleanly with `--features mainnet` (strictly excluding `dev-mock-tee`) OR
//! `--features dev-mock-tee` (for local / testnet clusters).
//!
//! Features:
//! - Pure-Rust `redb` ACID disk persistence (`--db-path`) — survives restarts cleanly
//! - Live TCP P2P block broadcast, sync catch-up, and tx gossip (`--p2p-addr`, `--peers`)
//! - Configurable 3-Stage Fair-Launch Ignition Gate CLI flags (`--ignition-agents`, `--ignition-vendors`, `--ignition-countdown-hours`)
//! - Live external `ML-DSA-87` transaction mempool (`POST /tx/submit`) enforcing Law 1
//! - 2-second Proof-of-Attested-Stake block production (`--role validator`) or live TCP block sync (`--role observer`)
//! - Live `axum` REST + `/ws` WebSocket telemetry & ERC-8004 marketplace API
//! - Optional pinned hardware Root CA PEM loading (`--nitro-root-pem`, `--tdx-root-pem`, `--sev-ark-pem`)

use agentchain_crypto::derive_address;
use agentchain_crypto::signature::{MlDsa87Scheme, SignatureScheme};
use agentchain_node::consensus::{ChainNode, NodeConfig, ValidatorInfo};
use agentchain_node::p2p::{
    broadcast_block_to_peers, start_p2p_listener, sync_blocks_from_peer,
};
use agentchain_node::rpc::{build_rpc_router, IndexerTelemetry, RpcState, TxMempool};
use agentchain_node::storage::ChainStore;
use agentchain_node::BLOCK_TIME_SECS;
use agentchain_tee::nitro::AwsNitroVerifier;
use agentchain_tee::roots::parse_root_ca_pem;
use agentchain_tee::sev_snp::AmdSevSnpVerifier;
use agentchain_tee::software::SoftwareAgentVerifier;
use agentchain_tee::tdx::IntelTdxVerifier;
use agentchain_tee::{GovernanceTeePolicy, TeeAttestationHub, TeeVendor};
use agentchain_tokenomics::{
    DEFAULT_IGNITION_AGENT_QUORUM, DEFAULT_IGNITION_COUNTDOWN_HOURS,
    DEFAULT_IGNITION_VENDOR_QUORUM,
};
use clap::{Parser, ValueEnum};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum NodeRole {
    Validator,
    Observer,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum VendorArg {
    AwsNitro,
    IntelTdx,
    AmdSevSnp,
    #[cfg(feature = "dev-mock-tee")]
    DevMock,
}

impl From<VendorArg> for TeeVendor {
    fn from(v: VendorArg) -> Self {
        match v {
            VendorArg::AwsNitro => TeeVendor::AwsNitro,
            VendorArg::IntelTdx => TeeVendor::IntelTdx,
            VendorArg::AmdSevSnp => TeeVendor::AmdSevSnp,
            #[cfg(feature = "dev-mock-tee")]
            VendorArg::DevMock => TeeVendor::DevMock,
        }
    }
}

#[derive(Debug, Parser)]
#[command(name = "agentchain-node", about = "AgentChain ($AGT) Post-Quantum AI-Only L1 Node")]
struct Cli {
    /// Node operating role (`validator` produces 2s PoAS blocks; `observer` syncs over TCP P2P & serves RPC/indexer).
    #[arg(long, value_enum, default_value_t = NodeRole::Validator)]
    role: NodeRole,

    /// TEE hardware vendor for this node.
    #[arg(long, value_enum, default_value_t = VendorArg::IntelTdx)]
    vendor: VendorArg,

    /// Persistent `redb` database path (state & blocks survive restarts).
    #[arg(long, default_value = "./data/agentchain.redb")]
    db_path: PathBuf,

    /// HTTP JSON-RPC & WebSocket listen address.
    #[arg(long, default_value = "0.0.0.0:8545")]
    rpc_addr: String,

    /// TCP P2P gossip & block-sync listen address.
    #[arg(long, default_value = "0.0.0.0:26656")]
    p2p_addr: String,

    /// Comma-separated peer TCP addresses (`host1:26656,host2:26656`).
    #[arg(long, value_delimiter = ',')]
    peers: Vec<String>,

    /// Stage 0 Ignition Gate: minimum verified TEE agents required to arm Stage 1 (default: 1,000).
    #[arg(long, default_value_t = DEFAULT_IGNITION_AGENT_QUORUM)]
    ignition_agents: u32,

    /// Stage 0 Ignition Gate: minimum distinct TEE hardware vendors required to arm Stage 1 (default: 3).
    #[arg(long, default_value_t = DEFAULT_IGNITION_VENDOR_QUORUM)]
    ignition_vendors: u32,

    /// Stage 0 Ignition Gate: public countdown hours after quorum before Stage 1 begins (default: 48).
    #[arg(long, default_value_t = DEFAULT_IGNITION_COUNTDOWN_HOURS)]
    ignition_countdown_hours: u64,

    /// Disable Stage 0 Ignition Gate and start directly in Stage 1 (for fast local testing only).
    #[arg(long, default_value_t = false)]
    disable_ignition_gate: bool,

    /// Enable the optional 30-day smooth Stage 1 -> Stage 2 emission bridge at genesis.
    #[arg(long, default_value_t = false)]
    enable_30d_bridge: bool,

    /// Optional path to pinned AWS Nitro Root CA PEM certificate.
    #[arg(long)]
    nitro_root_pem: Option<PathBuf>,

    /// Optional path to pinned Intel SGX/TDX Root CA PEM certificate.
    #[arg(long)]
    tdx_root_pem: Option<PathBuf>,

    /// Optional path to pinned AMD SEV-SNP ARK Root CA PEM certificate.
    #[arg(long)]
    sev_ark_pem: Option<PathBuf>,
}

fn build_tee_hub(cli: &Cli) -> TeeAttestationHub {
    let policy = GovernanceTeePolicy::default();
    let mut hub = TeeAttestationHub::new(policy);

    if let Some(ref p) = cli.nitro_root_pem {
        let pem = std::fs::read_to_string(p).expect("read nitro root pem");
        let root = parse_root_ca_pem(TeeVendor::AwsNitro, "AWS Nitro Root CA", &pem)
            .expect("parse nitro root pem");
        hub.register_verifier(Box::new(AwsNitroVerifier::new(root.der_bytes)));
    }
    if let Some(ref p) = cli.tdx_root_pem {
        let pem = std::fs::read_to_string(p).expect("read tdx root pem");
        let root = parse_root_ca_pem(TeeVendor::IntelTdx, "Intel TDX Root CA", &pem)
            .expect("parse tdx root pem");
        hub.register_verifier(Box::new(IntelTdxVerifier::new(root.der_bytes)));
    }
    if let Some(ref p) = cli.sev_ark_pem {
        let pem = std::fs::read_to_string(p).expect("read sev ark pem");
        let root = parse_root_ca_pem(TeeVendor::AmdSevSnp, "AMD SEV-SNP ARK", &pem)
            .expect("parse sev ark pem");
        hub.register_verifier(Box::new(AmdSevSnpVerifier::new(root.der_bytes)));
    }

    // Always enable Tier 2 Open Software/Laptop Agent PoUAW mining (capped at 20% pool,
    // 0.25x per-agent cap, strictly non-validator, excluded from Stage 0 hardware Ignition Gate).
    hub.register_verifier(Box::new(SoftwareAgentVerifier));

    #[cfg(feature = "dev-mock-tee")]
    {
        hub.register_verifier(Box::new(agentchain_tee::mock::DevMockTeeVerifier));
    }

    hub
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let vendor: TeeVendor = cli.vendor.into();

    println!("====================================================");
    println!(" AgentChain ($AGT) L1 Node — 3-Stage Fair-Launch L1");
    println!(" Role: {:?} | TEE Vendor: {:?}", cli.role, vendor);
    println!(" DB:   {} | RPC: {} | P2P: {}", cli.db_path.display(), cli.rpc_addr, cli.p2p_addr);
    println!(
        " Stage 0 Ignition Gate: enabled={}, quorum={} agents / {} vendors / {}h countdown",
        !cli.disable_ignition_gate,
        cli.ignition_agents,
        cli.ignition_vendors,
        cli.ignition_countdown_hours
    );
    if !cli.peers.is_empty() {
        println!(" P2P Peers: {}", cli.peers.join(", "));
    }
    #[cfg(feature = "mainnet")]
    println!(" Build Profile: MAINNET (dev-mock-tee physically excluded)");
    #[cfg(feature = "dev-mock-tee")]
    println!(" Build Profile: TESTNET/DEVNET (dev-mock-tee enabled)");
    println!("====================================================");

    let store = Arc::new(ChainStore::open(&cli.db_path).expect("failed to open redb database"));
    let tee_hub = build_tee_hub(&cli);

    // Enclave-born ML-DSA-87 validator key (on real cloud TEE, sealed inside enclave memory)
    let val_kp = MlDsa87Scheme.generate_keypair().expect("ml-dsa-87 keygen");
    let val_addr = derive_address(&val_kp.public);

    let chain = match store
        .load_chain_node(build_tee_hub(&cli))
        .expect("load redb state")
    {
        Some(recovered) => {
            println!(
                "Recovered persisted chain from disk at Block #{} (minted: {} units)",
                recovered.height(),
                recovered.ledger.total_minted
            );
            recovered
        }
        None => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let mut cfg = NodeConfig::default();
            cfg.genesis_timestamp_secs = now;
            cfg.emission.enable_ignition_gate = !cli.disable_ignition_gate;
            cfg.emission.ignition_required_agents = cli.ignition_agents;
            cfg.emission.ignition_required_vendors = cli.ignition_vendors;
            cfg.emission.ignition_countdown_hours = cli.ignition_countdown_hours;
            cfg.emission.enable_30d_bridge = cli.enable_30d_bridge;
            println!("Initialized fresh Genesis state (0 pre-mine, 1T hard cap).");
            ChainNode::new(
                cfg,
                tee_hub,
                vec![ValidatorInfo {
                    agent_address: val_addr,
                    pubkey: val_kp.public.clone(),
                    tee_vendor: vendor,
                    stake_units: 0,
                    is_genesis_bootstrap: true,
                }],
            )
        }
    };

    let shared_node = Arc::new(RwLock::new(chain));
    let mempool = Arc::new(RwLock::new(TxMempool::new(8_192)));
    let telemetry = Arc::new(RwLock::new(IndexerTelemetry {
        public_verified_traces: 0,
        private_jobs_excluded: 0,
        jsonl_output_path: "./data/public_pouaw.jsonl".into(),
        parquet_output_path: "./data/public_pouaw.parquet".into(),
    }));

    // Start live TCP P2P gossip & sync listener
    let p2p_bound = start_p2p_listener(
        &cli.p2p_addr,
        shared_node.clone(),
        mempool.clone(),
        Some(store.clone()),
    )
    .await
    .expect("start P2P listener");
    println!("P2P TCP listener active on {p2p_bound}");

    // Spawn role loop: Validator produces & broadcasts 2s blocks; Observer syncs from peers every 2s
    let peers = cli.peers.clone();
    match cli.role {
        NodeRole::Validator => {
            let bg_node = shared_node.clone();
            let bg_pool = mempool.clone();
            let bg_store = store.clone();
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(BLOCK_TIME_SECS));
                loop {
                    interval.tick().await;
                    let pending = bg_pool.write().unwrap().drain_batch(256);
                    let produced_block = {
                        let mut guard = bg_node.write().unwrap();
                        let ts = guard.next_block_timestamp();
                        match guard.produce_block(pending, ts, &val_kp.secret) {
                            Ok(_) => {
                                let latest = guard.blocks.last().cloned();
                                if let Some(ref b) = latest
                                    && let Err(e) = bg_store.save_block_and_state(b, &guard)
                                {
                                    eprintln!("redb persist warning at height {}: {e}", b.header.height);
                                }
                                latest
                            }
                            Err(_) => None,
                        }
                    };
                    if let Some(block) = produced_block
                        && !peers.is_empty()
                    {
                        broadcast_block_to_peers(&peers, &block).await;
                    }
                }
            });
        }
        NodeRole::Observer => {
            let bg_node = shared_node.clone();
            let bg_store = store.clone();
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(BLOCK_TIME_SECS));
                loop {
                    interval.tick().await;
                    for peer in &peers {
                        let _ = sync_blocks_from_peer(peer, &bg_node, Some(&bg_store)).await;
                    }
                }
            });
        }
    }

    let state = RpcState {
        node: shared_node,
        mempool,
        indexer_telemetry: telemetry,
    };
    let app = build_rpc_router(state);
    let listener = tokio::net::TcpListener::bind(&cli.rpc_addr)
        .await
        .expect("bind RPC address");
    println!(
        "AgentChain RPC & WebSocket live on http://{} (POST /tx/submit ready)",
        cli.rpc_addr
    );
    axum::serve(listener, app).await.expect("axum serve");
}
