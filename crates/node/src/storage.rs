//! Persistent ACID Disk Storage Engine (`redb` — Pure Rust Embedded Database).
//!
//! Stores finalized blocks (`height -> Block`) and atomic chain state snapshots so any
//! AgentChain validator or observer node survives restarts and crashes without losing state.

use crate::consensus::{Block, ChainNode, ChainSnapshot};
use crate::NodeError;
use agentchain_tee::TeeAttestationHub;
use redb::{Database, ReadableTable, TableDefinition};
use std::path::Path;

const BLOCKS_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("blocks");
const STATE_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("state_snapshots");
const LATEST_STATE_KEY: &str = "latest_chain_snapshot_v1";

/// Pure-Rust ACID disk store backed by `redb`.
pub struct ChainStore {
    db: Database,
}

impl ChainStore {
    /// Open or create a persistent `redb` database file at `path`.
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, NodeError> {
        if let Some(parent) = path.as_ref().parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| NodeError::Storage(format!("create db dir: {e}")))?;
        }
        let db = Database::create(path)
            .map_err(|e| NodeError::Storage(format!("open redb: {e}")))?;

        // Ensure tables exist on first open
        let write_txn = db
            .begin_write()
            .map_err(|e| NodeError::Storage(format!("begin init txn: {e}")))?;
        {
            let _ = write_txn
                .open_table(BLOCKS_TABLE)
                .map_err(|e| NodeError::Storage(format!("init blocks table: {e}")))?;
            let _ = write_txn
                .open_table(STATE_TABLE)
                .map_err(|e| NodeError::Storage(format!("init state table: {e}")))?;
        }
        write_txn
            .commit()
            .map_err(|e| NodeError::Storage(format!("commit init txn: {e}")))?;

        Ok(Self { db })
    }

    /// Atomically persist a newly produced block together with the updated chain state snapshot (CBOR).
    pub fn save_block_and_state(&self, block: &Block, node: &ChainNode) -> Result<(), NodeError> {
        let mut block_bytes = Vec::new();
        ciborium::into_writer(block, &mut block_bytes)
            .map_err(|e| NodeError::Storage(format!("serialize block: {e}")))?;
        let mut snapshot_bytes = Vec::new();
        ciborium::into_writer(&node.export_snapshot(), &mut snapshot_bytes)
            .map_err(|e| NodeError::Storage(format!("serialize snapshot: {e}")))?;

        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| NodeError::Storage(format!("begin write: {e}")))?;
        {
            let mut blocks = write_txn
                .open_table(BLOCKS_TABLE)
                .map_err(|e| NodeError::Storage(format!("open blocks: {e}")))?;
            blocks
                .insert(block.header.height, block_bytes.as_slice())
                .map_err(|e| NodeError::Storage(format!("insert block: {e}")))?;

            let mut state = write_txn
                .open_table(STATE_TABLE)
                .map_err(|e| NodeError::Storage(format!("open state: {e}")))?;
            state
                .insert(LATEST_STATE_KEY, snapshot_bytes.as_slice())
                .map_err(|e| NodeError::Storage(format!("insert state: {e}")))?;
        }
        write_txn
            .commit()
            .map_err(|e| NodeError::Storage(format!("commit write: {e}")))?;
        Ok(())
    }

    /// Load a single block by height from disk.
    pub fn load_block(&self, height: u64) -> Result<Option<Block>, NodeError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| NodeError::Storage(format!("begin read: {e}")))?;
        let blocks = read_txn
            .open_table(BLOCKS_TABLE)
            .map_err(|e| NodeError::Storage(format!("open blocks: {e}")))?;
        match blocks
            .get(height)
            .map_err(|e| NodeError::Storage(format!("get block {height}: {e}")))?
        {
            Some(guard) => {
                let block: Block = ciborium::from_reader(guard.value())
                    .map_err(|e| NodeError::Storage(format!("deserialize block {height}: {e}")))?;
                Ok(Some(block))
            }
            None => Ok(None),
        }
    }

    /// Load all persisted blocks in ascending height order.
    pub fn load_all_blocks(&self) -> Result<Vec<Block>, NodeError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| NodeError::Storage(format!("begin read: {e}")))?;
        let blocks = read_txn
            .open_table(BLOCKS_TABLE)
            .map_err(|e| NodeError::Storage(format!("open blocks: {e}")))?;
        let mut out = Vec::new();
        for item in blocks
            .iter()
            .map_err(|e| NodeError::Storage(format!("iter blocks: {e}")))?
        {
            let (_k, v) = item.map_err(|e| NodeError::Storage(format!("read row: {e}")))?;
            let b: Block = ciborium::from_reader(v.value())
                .map_err(|e| NodeError::Storage(format!("deserialize block: {e}")))?;
            out.push(b);
        }
        Ok(out)
    }

    /// Restore a full `ChainNode` from disk if a prior snapshot exists (`Ok(None)` on fresh genesis).
    pub fn load_chain_node(
        &self,
        tee_hub: TeeAttestationHub,
    ) -> Result<Option<ChainNode>, NodeError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| NodeError::Storage(format!("begin read: {e}")))?;
        let state = read_txn
            .open_table(STATE_TABLE)
            .map_err(|e| NodeError::Storage(format!("open state: {e}")))?;

        let Some(guard) = state
            .get(LATEST_STATE_KEY)
            .map_err(|e| NodeError::Storage(format!("get state: {e}")))?
        else {
            return Ok(None);
        };
        let snapshot: ChainSnapshot = ciborium::from_reader(guard.value())
            .map_err(|e| NodeError::Storage(format!("deserialize snapshot: {e}")))?;
        drop(guard);
        drop(state);
        drop(read_txn);

        let blocks = self.load_all_blocks()?;
        Ok(Some(ChainNode::from_snapshot(snapshot, blocks, tee_hub)))
    }
}

#[cfg(all(test, feature = "dev-mock-tee"))]
mod tests {
    use super::*;
    use crate::consensus::{NodeConfig, ValidatorInfo};
    use agentchain_crypto::derive_address;
    use agentchain_crypto::signature::{MlDsa87Scheme, SignatureScheme};
    use agentchain_tee::mock::DevMockTeeVerifier;
    use agentchain_tee::{GovernanceTeePolicy, TeeVendor};

    #[test]
    fn redb_persists_blocks_and_recovers_full_chain_state_across_restart() {
        let db_path = std::env::temp_dir().join("agentchain_redb_restart_test.redb");
        let _ = std::fs::remove_file(&db_path);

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
            let mut hub = TeeAttestationHub::new(GovernanceTeePolicy::default());
            hub.register_verifier(Box::new(DevMockTeeVerifier));
            hub
        };

        // Session 1: Produce 3 blocks and persist each atomically to redb
        let expected_tip_hash = {
            let store = ChainStore::open(&db_path).unwrap();
            let mut node = ChainNode::new(NodeConfig::default(), make_hub(), vec![validator]);
            for _ in 0..3 {
                let ts = node.next_block_timestamp();
                node.produce_block(vec![], ts, &val_kp.secret).unwrap();
                let latest = node.blocks.last().unwrap().clone();
                store.save_block_and_state(&latest, &node).unwrap();
            }
            assert_eq!(node.height(), 3);
            node.latest_block_hash()
        };

        // Session 2 (simulated process restart): Reload from disk and continue producing Block 4!
        {
            let store = ChainStore::open(&db_path).unwrap();
            let mut recovered = store
                .load_chain_node(make_hub())
                .unwrap()
                .expect("must recover saved node");
            assert_eq!(recovered.height(), 3);
            assert_eq!(recovered.latest_block_hash(), expected_tip_hash);
            assert!(store.load_block(2).unwrap().is_some());

            let ts = recovered.next_block_timestamp();
            recovered.produce_block(vec![], ts, &val_kp.secret).unwrap();
            assert_eq!(recovered.height(), 4);
        }

        let _ = std::fs::remove_file(&db_path);
    }
}
