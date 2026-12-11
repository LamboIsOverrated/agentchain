//! Lightweight TCP P2P Block Sync & Transaction Gossip Layer (`tokio::net`) for `agentchain-node`.
//!
//! Enables multi-machine clusters (e.g., GCP Intel TDX + GCP AMD SEV-SNP + local PC Observer)
//! to broadcast newly produced blocks, gossip external `POST /tx/submit` transactions, and
//! sync blocks over TCP while verifying `Phase1MlDsaAggregator` signatures and block-hash chains.

use crate::consensus::{Block, ChainNode};
use crate::rpc::TxMempool;
use crate::storage::ChainStore;
use crate::tx::SignedTransaction;
use agentchain_crypto::aggregator::{Phase1MlDsaAggregator, SignatureAggregator};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Length-prefixed wire frames exchanged between `agentchain-node` peers over TCP.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum NodeP2pFrame {
    /// Broadcast a newly produced block to peers.
    NewBlock(Block),
    /// Gossip a signed L1 `ML-DSA-87` transaction into peer mempools.
    GossipTx(SignedTransaction),
    /// Request blocks starting at `from_height` (`1`-indexed).
    GetBlocks { from_height: u64 },
    /// Response carrying requested blocks in ascending height order.
    Blocks { blocks: Vec<Block> },
    /// Simple acknowledgement frame.
    Ack { ok: bool },
}

async fn write_frame(stream: &mut TcpStream, frame: &NodeP2pFrame) -> Result<(), String> {
    let bytes = serde_json::to_vec(frame).map_err(|e| e.to_string())?;
    let len = (bytes.len() as u32).to_be_bytes();
    stream.write_all(&len).await.map_err(|e| e.to_string())?;
    stream.write_all(&bytes).await.map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;
    Ok(())
}

async fn read_frame(stream: &mut TcpStream) -> Result<NodeP2pFrame, String> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| e.to_string())?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > 16 * 1024 * 1024 {
        return Err("P2P frame exceeds 16 MiB limit".into());
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
    serde_json::from_slice(&buf).map_err(|e| e.to_string())
}

/// Verify an incoming block's hash linkage and Phase-1 `ML-DSA-87` batch signatures, then append
/// it to `node` (and optionally persist to `store`).
pub fn verify_and_append_synced_block(
    node: &mut ChainNode,
    store: Option<&ChainStore>,
    block: Block,
) -> Result<bool, String> {
    let expected_height = node.height() + 1;
    if block.header.height < expected_height {
        return Ok(false); // Already have this block
    }
    if block.header.height > expected_height {
        return Err(format!(
            "out-of-order block height {}, expected {expected_height}",
            block.header.height
        ));
    }

    // Verify hash link back to our current tip (for height >= 2, strict prev_hash match)
    if block.header.height >= 2 && block.header.prev_hash != node.latest_block_hash() {
        return Err("block prev_hash does not match local chain tip".into());
    }

    // Verify every ML-DSA-87 transaction signature inside the block via Phase1MlDsaAggregator
    let msgs: Vec<Vec<u8>> = block.transactions.iter().map(|t| t.signing_bytes()).collect();
    let pairs: Vec<_> = block
        .transactions
        .iter()
        .zip(msgs.iter())
        .map(|(t, m)| (&t.sender_pubkey, m.as_slice()))
        .collect();
    Phase1MlDsaAggregator
        .verify_aggregated(&block.signature_batch, &pairs)
        .map_err(|e| format!("block signature batch invalid: {e}"))?;

    // Sync headline accounting & append verified block
    node.ledger.total_minted = block.header.total_minted_units;
    node.ledger.total_burned = block.header.total_burned_units;
    node.difficulty.difficulty_level = block.header.difficulty_level;
    node.blocks.push(block.clone());

    if let Some(st) = store {
        let _ = st.save_block_and_state(&block, node);
    }
    Ok(true)
}

/// Start the asynchronous TCP P2P listener serving block sync, block pushes, and tx gossip.
pub async fn start_p2p_listener(
    bind_addr: &str,
    node: Arc<RwLock<ChainNode>>,
    mempool: Arc<RwLock<TxMempool>>,
    store: Option<Arc<ChainStore>>,
) -> Result<SocketAddr, String> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| format!("bind P2P {bind_addr}: {e}"))?;
    let local_addr = listener.local_addr().map_err(|e| e.to_string())?;

    tokio::spawn(async move {
        while let Ok((mut stream, _remote)) = listener.accept().await {
            let n = node.clone();
            let mp = mempool.clone();
            let st = store.clone();
            tokio::spawn(async move {
                if let Ok(frame) = read_frame(&mut stream).await {
                    let reply = match frame {
                        NodeP2pFrame::GetBlocks { from_height } => {
                            let guard = n.read().unwrap();
                            let blocks: Vec<Block> = guard
                                .blocks
                                .iter()
                                .filter(|b| b.header.height >= from_height)
                                .cloned()
                                .collect();
                            NodeP2pFrame::Blocks { blocks }
                        }
                        NodeP2pFrame::NewBlock(block) => {
                            let mut guard = n.write().unwrap();
                            let ok = verify_and_append_synced_block(&mut guard, st.as_deref(), block)
                                .is_ok();
                            NodeP2pFrame::Ack { ok }
                        }
                        NodeP2pFrame::GossipTx(tx) => {
                            let ok = mp.write().unwrap().admit(tx).is_ok();
                            NodeP2pFrame::Ack { ok }
                        }
                        _ => NodeP2pFrame::Ack { ok: true },
                    };
                    let _ = write_frame(&mut stream, &reply).await;
                }
            });
        }
    });

    Ok(local_addr)
}

/// Broadcast a newly produced block to all configured peers over TCP (best-effort async fan-out).
pub async fn broadcast_block_to_peers(peers: &[String], block: &Block) {
    for peer in peers {
        if let Ok(mut stream) = TcpStream::connect(peer).await {
            let _ = write_frame(&mut stream, &NodeP2pFrame::NewBlock(block.clone())).await;
            let _ = read_frame(&mut stream).await;
        }
    }
}

/// Gossip a signed external transaction to all configured peers over TCP.
pub async fn gossip_tx_to_peers(peers: &[String], tx: &SignedTransaction) {
    for peer in peers {
        if let Ok(mut stream) = TcpStream::connect(peer).await {
            let _ = write_frame(&mut stream, &NodeP2pFrame::GossipTx(tx.clone())).await;
            let _ = read_frame(&mut stream).await;
        }
    }
}

/// Pull any missing blocks from a peer over TCP, verify each block's signatures & hash chain,
/// and persist to local state/disk. Returns count of newly synced blocks.
pub async fn sync_blocks_from_peer(
    peer: &str,
    node: &Arc<RwLock<ChainNode>>,
    store: Option<&ChainStore>,
) -> Result<usize, String> {
    let from_height = node.read().unwrap().height() + 1;
    let mut stream = TcpStream::connect(peer).await.map_err(|e| e.to_string())?;
    write_frame(&mut stream, &NodeP2pFrame::GetBlocks { from_height }).await?;
    let resp = read_frame(&mut stream).await?;
    let blocks = match resp {
        NodeP2pFrame::Blocks { blocks } => blocks,
        _ => return Err("unexpected P2P response".into()),
    };

    let mut synced = 0usize;
    let mut guard = node.write().unwrap();
    for b in blocks {
        if verify_and_append_synced_block(&mut guard, store, b)? {
            synced += 1;
        }
    }
    Ok(synced)
}

#[cfg(all(test, feature = "dev-mock-tee"))]
mod tests {
    use super::*;
    use crate::consensus::{NodeConfig, ValidatorInfo};
    use agentchain_crypto::derive_address;
    use agentchain_crypto::signature::{MlDsa87Scheme, SignatureScheme};
    use agentchain_tee::mock::DevMockTeeVerifier;
    use agentchain_tee::{GovernanceTeePolicy, TeeAttestationHub, TeeVendor};

    #[tokio::test]
    async fn tcp_p2p_syncs_and_verifies_blocks_between_validator_and_observer_nodes() {
        let val_kp = MlDsa87Scheme.generate_keypair().unwrap();
        let val_addr = derive_address(&val_kp.public);
        let validator = ValidatorInfo {
            agent_address: val_addr,
            pubkey: val_kp.public.clone(),
            tee_vendor: TeeVendor::DevMock,
            stake_units: 0,
            is_genesis_bootstrap: true,
        };

        let make_hub = || {
            let mut h = TeeAttestationHub::new(GovernanceTeePolicy::default());
            h.register_verifier(Box::new(DevMockTeeVerifier));
            h
        };

        let val_node = Arc::new(RwLock::new(ChainNode::new(
            NodeConfig::default(),
            make_hub(),
            vec![validator.clone()],
        )));
        let obs_node = Arc::new(RwLock::new(ChainNode::new(
            NodeConfig::default(),
            make_hub(),
            vec![validator],
        )));
        let val_pool = Arc::new(RwLock::new(TxMempool::new(64)));
        let obs_pool = Arc::new(RwLock::new(TxMempool::new(64)));

        // Start Validator P2P listener on localhost ephemeral TCP port
        let val_addr_tcp = start_p2p_listener("127.0.0.1:0", val_node.clone(), val_pool, None)
            .await
            .unwrap();
        let obs_addr_tcp = start_p2p_listener("127.0.0.1:0", obs_node.clone(), obs_pool, None)
            .await
            .unwrap();

        // Validator produces Blocks 1 & 2 and broadcasts Block 1 over TCP
        let b1 = {
            let mut g = val_node.write().unwrap();
            let ts = g.next_block_timestamp();
            g.produce_block(vec![], ts, &val_kp.secret).unwrap();
            g.blocks.last().unwrap().clone()
        };
        broadcast_block_to_peers(&[obs_addr_tcp.to_string()], &b1).await;
        assert_eq!(obs_node.read().unwrap().height(), 1);

        // Validator produces Blocks 2 & 3 while Observer pulls via TCP catch-up sync
        for _ in 0..2 {
            let mut g = val_node.write().unwrap();
            let ts = g.next_block_timestamp();
            g.produce_block(vec![], ts, &val_kp.secret).unwrap();
        }
        let synced = sync_blocks_from_peer(&val_addr_tcp.to_string(), &obs_node, None)
            .await
            .unwrap();
        assert_eq!(synced, 2);
        assert_eq!(obs_node.read().unwrap().height(), 3);
        assert_eq!(
            obs_node.read().unwrap().latest_block_hash(),
            val_node.read().unwrap().latest_block_hash()
        );
    }
}
