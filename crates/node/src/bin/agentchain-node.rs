//! Production Unified AgentChain ($AGT) L1 Node CLI (`agentchain-node`).
//!
//! Compiles cleanly with `--features mainnet` (strictly excluding `dev-mock-tee`) OR
//! `--features dev-mock-tee` (for local / testnet clusters).
//!
//! Features:
//! - Pure-Rust `redb` ACID disk persistence (`--db-path`) — survives restarts cleanly
//! - Live external `ML-DSA-87` transaction mempool (`POST /tx/submit`) enforcing Law 1
//! - 2-second Proof-of-Attested-Stake block production (`--role validator`) or read-only RPC sync (`--role observer`)
//! - Live `axum` REST + `/ws` WebSocket telemetry & ERC-8004 marketplace API
//! - Optional pinned hardware Root CA PEM loading (`--nitro-root-pem`, `--tdx-root-pem`, `--sev-ark-pem`)

use agentchain_crypto::derive_address;
use agentchain_crypto::signature::{MlDsa87Scheme, SignatureScheme};
use agentchain_node::consensus::{ChainNode, NodeConfig, ValidatorInfo};
use agentchain_node::rpc::{build_rpc_router, IndexerTelemetry, RpcState, TxMempool};
use agentchain_node::storage::ChainStore;
use agentchain_node::BLOCK_TIME_SECS;
use agentchain_tee::nitro::AwsNitroVerifier;
use agentchain_tee::roots::parse_root_ca_pem;
use agentchain_tee::sev_snp::AmdSevSnpVerifier;
use agentchain_tee::tdx::IntelTdxVerifier;
use agentchain_tee::{GovernanceTeePolicy, TeeAttestationHub, TeeVendor};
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
    /// Node operating role (`validator` produces 2s PoAS blocks; `observer` serves read-only RPC/indexer).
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

    /// Enable the optional 30-day smooth Gear 1 -> Gear 2 emission bridge at genesis.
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
    println!(" AgentChain ($AGT) L1 Node — Post-Quantum PoAS/PoUAW");
    println!(" Role: {:?} | TEE Vendor: {:?}", cli.role, vendor);
    println!(" DB:   {} | RPC: {}", cli.db_path.display(), cli.rpc_addr);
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

    if matches!(cli.role, NodeRole::Validator) {
        let bg_node = shared_node.clone();
        let bg_pool = mempool.clone();
        let bg_store = store.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(BLOCK_TIME_SECS));
            loop {
                interval.tick().await;
                let pending = bg_pool.write().unwrap().drain_batch(256);
                let mut guard = bg_node.write().unwrap();
                let ts = guard.next_block_timestamp();
                if let Ok(receipt) = guard.produce_block(pending, ts, &val_kp.secret)
                    && let Some(latest) = guard.blocks.last()
                {
                    if let Err(e) = bg_store.save_block_and_state(latest, &guard) {
                        eprintln!("redb persist warning at height {}: {e}", receipt.height);
                    }
                }
            }
        });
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
