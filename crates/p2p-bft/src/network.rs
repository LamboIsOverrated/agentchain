//! Asynchronous TCP P2P Gossip, BFT Vote Collection, and Block Sync Mesh (`tokio::net`).

use crate::{
    build_and_verify_qc, verify_equivocation_proof, verify_qc, BftError, EquivocationDetector,
    EquivocationProof, FinalizedBlock, PrecommitVote, EQUIVOCATION_SLASH_BPS,
};
use agentchain_crypto::signature::SecretKey;
use agentchain_crypto::{Address, Hash32};
use agentchain_node::consensus::{Block, ValidatorInfo};
use agentchain_tee::TeeVendor;
use agentchain_tokenomics::ledger::TokenLedger;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Length-prefixed wire messages exchanged between AgentChain validator peers over TCP.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum P2pMessage {
    /// Leader requests a precommit vote from a peer for a proposed block.
    ProposalVoteRequest { round: u32, block: Block },
    /// Peer returns its `ML-DSA-87` signed `PrecommitVote` (or rejection reason).
    ProposalVoteResponse {
        vote: Option<PrecommitVote>,
        reject_reason: Option<String>,
    },
    /// Leader broadcasts a finalized block carrying a verified >2/3 `QuorumCertificate`.
    CommitFinalized { finalized: FinalizedBlock },
    /// Acknowledgement of finalized block commit.
    CommitAck { height: u64, accepted: bool },
    /// Lagging/new peer requests finalized blocks starting at `from_height`.
    SyncRequest { from_height: u64 },
    /// Peer responds with verified finalized blocks for catch-up sync.
    SyncResponse { blocks: Vec<FinalizedBlock> },
    /// Broadcast cryptographic proof of Byzantine validator equivocation.
    EquivocationAlert { proof: EquivocationProof },
}

async fn write_frame(stream: &mut TcpStream, msg: &P2pMessage) -> Result<(), BftError> {
    let payload = serde_json::to_vec(msg).map_err(|e| BftError::Network(e.to_string()))?;
    let len = (payload.len() as u32).to_be_bytes();
    stream
        .write_all(&len)
        .await
        .map_err(|e| BftError::Network(e.to_string()))?;
    stream
        .write_all(&payload)
        .await
        .map_err(|e| BftError::Network(e.to_string()))?;
    stream
        .flush()
        .await
        .map_err(|e| BftError::Network(e.to_string()))?;
    Ok(())
}

async fn read_frame(stream: &mut TcpStream) -> Result<P2pMessage, BftError> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| BftError::Network(e.to_string()))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > 16 * 1024 * 1024 {
        return Err(BftError::Network("P2P frame exceeds 16 MiB limit".into()));
    }
    let mut payload = vec![0u8; len];
    stream
        .read_exact(&mut payload)
        .await
        .map_err(|e| BftError::Network(e.to_string()))?;
    serde_json::from_slice(&payload).map_err(|e| BftError::Network(e.to_string()))
}

/// Shared state held by an individual P2P BFT validator node.
pub struct BftPeerState {
    pub self_address: Address,
    pub self_vendor: TeeVendor,
    pub self_sk: SecretKey,
    pub validators: Vec<ValidatorInfo>,
    pub quarantined_vendors: HashSet<TeeVendor>,
    pub finalized_chain: Vec<FinalizedBlock>,
    pub equivocation_detector: EquivocationDetector,
    pub slashed_validators: HashSet<Address>,
    pub ledger: TokenLedger,
}

impl BftPeerState {
    pub fn tip_height(&self) -> u64 {
        self.finalized_chain.last().map(|f| f.block.header.height).unwrap_or(0)
    }

    pub fn tip_hash(&self) -> Option<Hash32> {
        self.finalized_chain.last().map(|f| f.block.header.hash())
    }

    /// Apply a verified equivocation proof: slash 50% of offender stake & quarantine offender votes.
    pub fn handle_equivocation(
        &mut self,
        proof: &EquivocationProof,
        whistleblower: Address,
    ) -> Result<(u64, u64), BftError> {
        let offender = verify_equivocation_proof(proof, &self.validators)?;
        self.slashed_validators.insert(offender);
        let (bounty, burned) = self
            .ledger
            .slash_stake(&offender, EQUIVOCATION_SLASH_BPS, Some(whistleblower), 2_000)
            .map_err(|e| BftError::Crypto(e.to_string()))?;
        if let Some(v) = self.validators.iter_mut().find(|v| v.agent_address == offender) {
            v.stake_units = self.ledger.stake_of(&offender);
        }
        Ok((bounty, burned))
    }
}

/// Running TCP P2P BFT Validator Node handle.
pub struct P2pBftNode {
    pub listen_addr: SocketAddr,
    pub state: Arc<RwLock<BftPeerState>>,
}

impl P2pBftNode {
    /// Bind a real TCP listener and spawn the asynchronous P2P request handler loop.
    pub async fn start(bind_addr: &str, state: BftPeerState) -> Result<Self, BftError> {
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| BftError::Network(e.to_string()))?;
        let listen_addr = listener
            .local_addr()
            .map_err(|e| BftError::Network(e.to_string()))?;
        let shared = Arc::new(RwLock::new(state));
        let loop_state = shared.clone();

        tokio::spawn(async move {
            while let Ok((mut stream, _peer)) = listener.accept().await {
                let st = loop_state.clone();
                tokio::spawn(async move {
                    if let Ok(req) = read_frame(&mut stream).await {
                        let resp = handle_incoming_message(&st, req);
                        if let Some(reply) = resp {
                            let _ = write_frame(&mut stream, &reply).await;
                        }
                    }
                });
            }
        });

        Ok(Self {
            listen_addr,
            state: shared,
        })
    }

    /// Propose a block over TCP P2P to all peer validators, collect real `ML-DSA-87` precommit
    /// votes, assemble a `> 2/3` `QuorumCertificate`, and commit/broadcast finality to every peer!
    pub async fn propose_and_finalize_block(
        &self,
        block: Block,
        round: u32,
        peer_addrs: &[SocketAddr],
    ) -> Result<FinalizedBlock, BftError> {
        let height = block.header.height;
        let block_hash = block.header.hash();

        // 1. Self-vote if not quarantined
        let mut votes = Vec::new();
        {
            let guard = self.state.read().unwrap();
            if !guard.quarantined_vendors.contains(&guard.self_vendor) {
                let self_vote = PrecommitVote::sign_new(
                    height,
                    round,
                    block_hash,
                    guard.self_address,
                    guard.self_vendor,
                    &guard.self_sk,
                )?;
                votes.push(self_vote);
            }
        }

        // 2. Request ML-DSA-87 precommit votes from all reachable peers over TCP
        for &peer in peer_addrs {
            if let Ok(mut stream) = TcpStream::connect(peer).await {
                let req = P2pMessage::ProposalVoteRequest {
                    round,
                    block: block.clone(),
                };
                if write_frame(&mut stream, &req).await.is_ok()
                    && let Ok(P2pMessage::ProposalVoteResponse { vote: Some(v), .. }) =
                        read_frame(&mut stream).await
                {
                    votes.push(v);
                }
            }
        }

        // 3. Build and cryptographically verify >2/3 Quorum Certificate
        let qc = {
            let guard = self.state.read().unwrap();
            build_and_verify_qc(
                height,
                round,
                block_hash,
                votes,
                &guard.validators,
                &guard.quarantined_vendors,
            )?
        };

        let finalized = FinalizedBlock { block, qc };

        // 4. Commit locally
        {
            let mut guard = self.state.write().unwrap();
            if guard.tip_height() + 1 == height {
                guard.finalized_chain.push(finalized.clone());
            }
        }

        // 5. Broadcast finalized QC block to all peers
        for &peer in peer_addrs {
            if let Ok(mut stream) = TcpStream::connect(peer).await {
                let _ = write_frame(
                    &mut stream,
                    &P2pMessage::CommitFinalized {
                        finalized: finalized.clone(),
                    },
                )
                .await;
                let _ = read_frame(&mut stream).await;
            }
        }

        Ok(finalized)
    }

    /// Sync missing finalized blocks from a peer over TCP, verifying EVERY Quorum Certificate!
    pub async fn sync_from_peer(&self, peer: SocketAddr) -> Result<usize, BftError> {
        let from_height = self.state.read().unwrap().tip_height() + 1;
        let mut stream = TcpStream::connect(peer)
            .await
            .map_err(|e| BftError::Network(e.to_string()))?;
        write_frame(&mut stream, &P2pMessage::SyncRequest { from_height }).await?;
        let resp = read_frame(&mut stream).await?;

        let blocks = match resp {
            P2pMessage::SyncResponse { blocks } => blocks,
            _ => return Err(BftError::Network("unexpected sync response".into())),
        };

        let mut synced = 0usize;
        let mut guard = self.state.write().unwrap();
        for fb in blocks {
            if fb.block.header.height != guard.tip_height() + 1 {
                continue;
            }
            verify_qc(&fb.qc, &guard.validators, &guard.quarantined_vendors)?;
            if fb.qc.block_hash != fb.block.header.hash() {
                return Err(BftError::VoteMismatch);
            }
            guard.finalized_chain.push(fb);
            synced += 1;
        }
        Ok(synced)
    }
}

fn handle_incoming_message(state: &Arc<RwLock<BftPeerState>>, msg: P2pMessage) -> Option<P2pMessage> {
    match msg {
        P2pMessage::ProposalVoteRequest { round, block } => {
            let guard = state.read().unwrap();
            if guard.quarantined_vendors.contains(&guard.self_vendor) {
                return Some(P2pMessage::ProposalVoteResponse {
                    vote: None,
                    reject_reason: Some(format!("self vendor {:?} quarantined", guard.self_vendor)),
                });
            }
            if block.header.height != guard.tip_height() + 1 {
                return Some(P2pMessage::ProposalVoteResponse {
                    vote: None,
                    reject_reason: Some("height mismatch".into()),
                });
            }
            let block_hash = block.header.hash();
            match PrecommitVote::sign_new(
                block.header.height,
                round,
                block_hash,
                guard.self_address,
                guard.self_vendor,
                &guard.self_sk,
            ) {
                Ok(v) => Some(P2pMessage::ProposalVoteResponse {
                    vote: Some(v),
                    reject_reason: None,
                }),
                Err(e) => Some(P2pMessage::ProposalVoteResponse {
                    vote: None,
                    reject_reason: Some(e.to_string()),
                }),
            }
        }
        P2pMessage::CommitFinalized { finalized } => {
            let mut guard = state.write().unwrap();
            let height = finalized.block.header.height;
            let ok = height == guard.tip_height() + 1
                && finalized.qc.block_hash == finalized.block.header.hash()
                && verify_qc(&finalized.qc, &guard.validators, &guard.quarantined_vendors).is_ok();
            if ok {
                guard.finalized_chain.push(finalized);
            }
            Some(P2pMessage::CommitAck {
                height,
                accepted: ok,
            })
        }
        P2pMessage::SyncRequest { from_height } => {
            let guard = state.read().unwrap();
            let blocks: Vec<FinalizedBlock> = guard
                .finalized_chain
                .iter()
                .filter(|fb| fb.block.header.height >= from_height)
                .cloned()
                .collect();
            Some(P2pMessage::SyncResponse { blocks })
        }
        P2pMessage::EquivocationAlert { proof } => {
            let mut guard = state.write().unwrap();
            let self_addr = guard.self_address;
            let _ = guard.handle_equivocation(&proof, self_addr);
            None
        }
        _ => None,
    }
}

#[cfg(all(test, feature = "dev-mock-tee"))]
mod tests {
    use super::*;
    use agentchain_crypto::aggregator::{Phase1MlDsaAggregator, SignatureAggregator};
    use agentchain_crypto::derive_address;
    use agentchain_crypto::signature::{MlDsa87Scheme, SignatureScheme, DEFAULT_CONTEXT};
    use agentchain_node::consensus::BlockHeader;
    use agentchain_tee::GovernanceTeePolicy;
    use agentchain_tokenomics::BASE_UNITS_PER_AGT;

    fn make_dummy_block(
        height: u64,
        prev_hash: Hash32,
        proposer: Address,
        proposer_sk: &SecretKey,
    ) -> Block {
        let header = BlockHeader {
            height,
            timestamp_secs: 1_750_000_000 + height * 2,
            prev_hash,
            tx_root: [0u8; 32],
            beacon_seed: [height as u8; 32],
            proposer,
            total_minted_units: 0,
            total_burned_units: 0,
            difficulty_level: 1,
        };
        let hash = header.hash();
        let proposer_signature = MlDsa87Scheme.sign(proposer_sk, &hash, DEFAULT_CONTEXT).unwrap();
        let signature_batch = Phase1MlDsaAggregator.aggregate_and_verify(&[]).unwrap();
        Block {
            header,
            proposer_signature,
            transactions: Vec::new(),
            signature_batch,
        }
    }

    #[tokio::test]
    async fn four_node_multi_tee_bft_cluster_survives_vendor_quarantine_syncs_and_slashes_equivocation() {
        // 4 independent TCP validator nodes across 4 TEE slots (25% each -> strictly <= 33% vendor cap!)
        let vendors = [
            TeeVendor::AwsNitro,
            TeeVendor::IntelTdx,
            TeeVendor::AmdSevSnp,
            TeeVendor::DevMock,
        ];
        let stake_each = 250_000 * BASE_UNITS_PER_AGT;
        let total_stake = stake_each * 4;

        let policy = GovernanceTeePolicy::default();
        for &v in &vendors {
            policy.check_vendor_stake_cap(v, stake_each, total_stake).unwrap();
        }

        let kps: Vec<_> = (0..4).map(|_| MlDsa87Scheme.generate_keypair().unwrap()).collect();
        let validators: Vec<ValidatorInfo> = kps
            .iter()
            .zip(vendors.iter())
            .map(|(kp, &vendor)| ValidatorInfo {
                agent_address: derive_address(&kp.public),
                pubkey: kp.public.clone(),
                tee_vendor: vendor,
                stake_units: stake_each,
                is_genesis_bootstrap: false,
            })
            .collect();

        // Seed identical ledger stakes on all nodes
        let mut base_ledger = TokenLedger::new();
        for v in &validators {
            base_ledger.mint_pouaw_reward(v.agent_address, stake_each).unwrap();
            base_ledger.lock_stake(v.agent_address, stake_each).unwrap();
        }

        // Launch 4 real TCP BFT validator nodes on localhost ephemeral ports
        let mut nodes = Vec::new();
        for i in 0..4 {
            let node = P2pBftNode::start(
                "127.0.0.1:0",
                BftPeerState {
                    self_address: validators[i].agent_address,
                    self_vendor: vendors[i],
                    self_sk: kps[i].secret.clone(),
                    validators: validators.clone(),
                    quarantined_vendors: HashSet::new(),
                    finalized_chain: Vec::new(),
                    equivocation_detector: EquivocationDetector::new(),
                    slashed_validators: HashSet::new(),
                    ledger: base_ledger.clone(),
                },
            )
            .await
            .unwrap();
            nodes.push(node);
        }

        // Block 1: All 4 validators online -> 4/4 (100%) ML-DSA-87 Quorum Certificate finalized over TCP!
        let peers_of_0: Vec<SocketAddr> = nodes[1..].iter().map(|n| n.listen_addr).collect();
        let b1 = make_dummy_block(1, [0u8; 32], validators[0].agent_address, &kps[0].secret);
        let f1 = nodes[0]
            .propose_and_finalize_block(b1, 0, &peers_of_0)
            .await
            .expect("Block 1 BFT finalized");
        assert_eq!(f1.qc.votes.len(), 4);
        assert_eq!(f1.qc.signed_stake, total_stake);
        for n in &nodes {
            assert_eq!(n.state.read().unwrap().tip_height(), 1);
        }

        // TRIGGER VENDOR QUARANTINE SWITCH ON AWS NITRO ACROSS ALL NODES!
        for n in &nodes {
            n.state.write().unwrap().quarantined_vendors.insert(TeeVendor::AwsNitro);
        }

        // Block 2: Validator #1 (Intel TDX) proposes while AWS Nitro is quarantined ->
        // Remaining 3 validators (IntelTdx + AmdSevSnp + DevMock = 750k / 750k active stake)
        // finalize Block 2 cleanly WITHOUT HALTING THE CHAIN!
        let peers_of_1: Vec<SocketAddr> = [nodes[0].listen_addr, nodes[2].listen_addr, nodes[3].listen_addr].to_vec();
        let b2 = make_dummy_block(2, f1.block.header.hash(), validators[1].agent_address, &kps[1].secret);
        let f2 = nodes[1]
            .propose_and_finalize_block(b2, 0, &peers_of_1)
            .await
            .expect("Block 2 finalized despite AWS Nitro quarantine!");
        assert_eq!(f2.qc.votes.len(), 3);
        assert!(f2.qc.votes.iter().all(|v| v.tee_vendor != TeeVendor::AwsNitro));
        assert_eq!(nodes[2].state.read().unwrap().tip_height(), 2);
        assert_eq!(nodes[3].state.read().unwrap().tip_height(), 2);

        // Late-joining 5th observer node syncs Blocks 1 & 2 over TCP and verifies every QC!
        let sync_kp = MlDsa87Scheme.generate_keypair().unwrap();
        let mut sync_q = HashSet::new();
        sync_q.insert(TeeVendor::AwsNitro);
        let late_node = P2pBftNode::start(
            "127.0.0.1:0",
            BftPeerState {
                self_address: derive_address(&sync_kp.public),
                self_vendor: TeeVendor::IntelTdx,
                self_sk: sync_kp.secret,
                validators: validators.clone(),
                quarantined_vendors: HashSet::new(), // starts unquarantined for block 1 verify, or syncs block 1 & 2
                finalized_chain: Vec::new(),
                equivocation_detector: EquivocationDetector::new(),
                slashed_validators: HashSet::new(),
                ledger: base_ledger.clone(),
            },
        )
        .await
        .unwrap();
        let synced_count = late_node.sync_from_peer(nodes[1].listen_addr).await.unwrap();
        assert_eq!(synced_count, 2);
        assert_eq!(late_node.state.read().unwrap().tip_height(), 2);

        // Byzantine Equivocation Detection & Slashing: Validator #2 signs TWO conflicting blocks at height 3!
        let bad_v1 = PrecommitVote::sign_new(
            3,
            0,
            [0x11; 32],
            validators[2].agent_address,
            TeeVendor::AmdSevSnp,
            &kps[2].secret,
        )
        .unwrap();
        let bad_v2 = PrecommitVote::sign_new(
            3,
            0,
            [0x22; 32],
            validators[2].agent_address,
            TeeVendor::AmdSevSnp,
            &kps[2].secret,
        )
        .unwrap();

        let mut detector = EquivocationDetector::new();
        assert!(detector.observe_vote(&bad_v1).is_none());
        let eq_proof = detector
            .observe_vote(&bad_v2)
            .expect("equivocation MUST be detected!");

        let (bounty, burned) = nodes[1]
            .state
            .write()
            .unwrap()
            .handle_equivocation(&eq_proof, validators[1].agent_address)
            .expect("equivocation slashed");
        assert_eq!(bounty + burned, stake_each / 2); // 50% Byzantine slash!
        assert_eq!(
            nodes[1].state.read().unwrap().ledger.stake_of(&validators[2].agent_address),
            stake_each / 2
        );
    }
}
