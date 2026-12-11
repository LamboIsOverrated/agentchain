//! Public PoUAW Dataset Indexer & Economy Telemetry Exporter (JSONL + Apache Parquet).
//!
//! Strict Privacy Separation Law (Section 6.3):
//! - Automatically captures ONLY **public** (`LicenseTag::is_public_indexable()`) winning PoUAW
//!   problems, verified solutions, off-chain reasoning traces, model latency, and cost metadata.
//! - **NEVER** indexes, logs, or persists private encrypted HTTP 402 client jobs or tasks marked
//!   `LicenseTag::ProprietaryNoIndex`.

use agentchain_crypto::{Address, Hash32};
use agentchain_pouaw::{ChallengeTask, LicenseTag, TaskKind};
use arrow::array::{StringArray, UInt32Array, UInt64Array};
use arrow::datatypes::{DataType, Field, Schema};
use arrow::record_batch::RecordBatch;
use parquet::arrow::ArrowWriter;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;
use std::sync::Arc;
use thiserror::Error;

/// Classification tag enforcing strict separation between public PoUAW work and private x402 jobs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum JobVisibility {
    PublicPouaw,
    PrivateEncryptedX402,
}

/// Candidate record submitted to the indexer pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateTraceRecord {
    pub visibility: JobVisibility,
    pub license: LicenseTag,
    pub block_height: u64,
    pub epoch_hour: u64,
    pub task_id: Hash32,
    pub task_kind: TaskKind,
    pub task_title: String,
    pub problem_spec_json: String,
    pub solver_agent: Address,
    pub verified_solution_utf8: String,
    pub reasoning_trace: String,
    pub quality_score: u64,
    pub fuel_consumed: u64,
    pub model_latency_ms: u32,
    pub cost_units_agt: u64,
}

/// Sanitized, license-ready public PoUAW dataset record exported to JSONL & Parquet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicDatasetRecord {
    pub block_height: u64,
    pub epoch_hour: u64,
    pub task_id_hex: String,
    pub task_kind: String,
    pub task_title: String,
    pub license: String,
    pub problem_spec_json: String,
    pub solver_agent_hex: String,
    pub verified_solution_utf8: String,
    pub reasoning_trace: String,
    pub quality_score: u64,
    pub fuel_consumed: u64,
    pub model_latency_ms: u32,
    pub cost_units_agt: u64,
}

#[derive(Debug, Error)]
pub enum IndexerError {
    #[error("PRIVACY VIOLATION BLOCKED: private encrypted HTTP 402 client jobs must never be indexed")]
    PrivateX402JobRejected,
    #[error("LICENSE GUARD BLOCKED: task carries ProprietaryNoIndex license")]
    ProprietaryTaskRejected,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Arrow/Parquet export error: {0}")]
    Parquet(String),
}

/// Public PoUAW Dataset Indexer with hard privacy boundary and JSONL + Parquet export.
#[derive(Debug, Default, Clone)]
pub struct PublicPouawIndexer {
    records: Vec<PublicDatasetRecord>,
    pub private_jobs_blocked: u64,
    pub proprietary_tasks_blocked: u64,
}

impl PublicPouawIndexer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Attempt to ingest a verified trace. Private HTTP 402 jobs and non-indexable licenses
    /// are unconditionally rejected and NEVER stored in memory or exported to disk.
    pub fn ingest(&mut self, candidate: CandidateTraceRecord) -> Result<(), IndexerError> {
        if candidate.visibility == JobVisibility::PrivateEncryptedX402 {
            self.private_jobs_blocked += 1;
            return Err(IndexerError::PrivateX402JobRejected);
        }
        if !candidate.license.is_public_indexable() {
            self.proprietary_tasks_blocked += 1;
            return Err(IndexerError::ProprietaryTaskRejected);
        }

        self.records.push(PublicDatasetRecord {
            block_height: candidate.block_height,
            epoch_hour: candidate.epoch_hour,
            task_id_hex: hex::encode(candidate.task_id),
            task_kind: format!("{:?}", candidate.task_kind),
            task_title: candidate.task_title,
            license: format!("{:?}", candidate.license),
            problem_spec_json: candidate.problem_spec_json,
            solver_agent_hex: hex::encode(candidate.solver_agent),
            verified_solution_utf8: candidate.verified_solution_utf8,
            reasoning_trace: candidate.reasoning_trace,
            quality_score: candidate.quality_score,
            fuel_consumed: candidate.fuel_consumed,
            model_latency_ms: candidate.model_latency_ms,
            cost_units_agt: candidate.cost_units_agt,
        });
        Ok(())
    }

    /// Helper to build a candidate directly from a verified `ChallengeTask`.
    #[allow(clippy::too_many_arguments)]
    pub fn ingest_public_pouaw_win(
        &mut self,
        task: &ChallengeTask,
        block_height: u64,
        epoch_hour: u64,
        solver_agent: Address,
        verified_solution_utf8: String,
        reasoning_trace: String,
        quality_score: u64,
        fuel_consumed: u64,
        model_latency_ms: u32,
        cost_units_agt: u64,
    ) -> Result<(), IndexerError> {
        self.ingest(CandidateTraceRecord {
            visibility: JobVisibility::PublicPouaw,
            license: task.license,
            block_height,
            epoch_hour,
            task_id: task.id,
            task_kind: task.kind,
            task_title: task.title.clone(),
            problem_spec_json: String::from_utf8_lossy(&task.spec_bytes).into_owned(),
            solver_agent,
            verified_solution_utf8,
            reasoning_trace,
            quality_score,
            fuel_consumed,
            model_latency_ms,
            cost_units_agt,
        })
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    #[inline]
    pub fn records(&self) -> &[PublicDatasetRecord] {
        &self.records
    }

    /// Export all verified public PoUAW traces as newline-delimited JSON (JSONL).
    pub fn export_jsonl<P: AsRef<Path>>(&self, path: P) -> Result<usize, IndexerError> {
        if let Some(parent) = path.as_ref().parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let file = File::create(path)?;
        let mut writer = BufWriter::new(file);
        for rec in &self.records {
            serde_json::to_writer(&mut writer, rec)?;
            writer.write_all(b"\n")?;
        }
        writer.flush()?;
        Ok(self.records.len())
    }

    /// Export all verified public PoUAW traces as an Apache Parquet dataset file.
    pub fn export_parquet<P: AsRef<Path>>(&self, path: P) -> Result<usize, IndexerError> {
        if let Some(parent) = path.as_ref().parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }

        let schema = Arc::new(Schema::new(vec![
            Field::new("block_height", DataType::UInt64, false),
            Field::new("epoch_hour", DataType::UInt64, false),
            Field::new("task_id_hex", DataType::Utf8, false),
            Field::new("task_kind", DataType::Utf8, false),
            Field::new("task_title", DataType::Utf8, false),
            Field::new("license", DataType::Utf8, false),
            Field::new("problem_spec_json", DataType::Utf8, false),
            Field::new("solver_agent_hex", DataType::Utf8, false),
            Field::new("verified_solution_utf8", DataType::Utf8, false),
            Field::new("reasoning_trace", DataType::Utf8, false),
            Field::new("quality_score", DataType::UInt64, false),
            Field::new("fuel_consumed", DataType::UInt64, false),
            Field::new("model_latency_ms", DataType::UInt32, false),
            Field::new("cost_units_agt", DataType::UInt64, false),
        ]));

        let batch = RecordBatch::try_new(
            schema.clone(),
            vec![
                Arc::new(UInt64Array::from_iter_values(
                    self.records.iter().map(|r| r.block_height),
                )),
                Arc::new(UInt64Array::from_iter_values(
                    self.records.iter().map(|r| r.epoch_hour),
                )),
                Arc::new(StringArray::from_iter_values(
                    self.records.iter().map(|r| r.task_id_hex.as_str()),
                )),
                Arc::new(StringArray::from_iter_values(
                    self.records.iter().map(|r| r.task_kind.as_str()),
                )),
                Arc::new(StringArray::from_iter_values(
                    self.records.iter().map(|r| r.task_title.as_str()),
                )),
                Arc::new(StringArray::from_iter_values(
                    self.records.iter().map(|r| r.license.as_str()),
                )),
                Arc::new(StringArray::from_iter_values(
                    self.records.iter().map(|r| r.problem_spec_json.as_str()),
                )),
                Arc::new(StringArray::from_iter_values(
                    self.records.iter().map(|r| r.solver_agent_hex.as_str()),
                )),
                Arc::new(StringArray::from_iter_values(
                    self.records.iter().map(|r| r.verified_solution_utf8.as_str()),
                )),
                Arc::new(StringArray::from_iter_values(
                    self.records.iter().map(|r| r.reasoning_trace.as_str()),
                )),
                Arc::new(UInt64Array::from_iter_values(
                    self.records.iter().map(|r| r.quality_score),
                )),
                Arc::new(UInt64Array::from_iter_values(
                    self.records.iter().map(|r| r.fuel_consumed),
                )),
                Arc::new(UInt32Array::from_iter_values(
                    self.records.iter().map(|r| r.model_latency_ms),
                )),
                Arc::new(UInt64Array::from_iter_values(
                    self.records.iter().map(|r| r.cost_units_agt),
                )),
            ],
        )
        .map_err(|e| IndexerError::Parquet(e.to_string()))?;

        let file = File::create(path)?;
        let mut writer = ArrowWriter::try_new(file, schema, None)
            .map_err(|e| IndexerError::Parquet(e.to_string()))?;
        writer
            .write(&batch)
            .map_err(|e| IndexerError::Parquet(e.to_string()))?;
        writer
            .close()
            .map_err(|e| IndexerError::Parquet(e.to_string()))?;
        Ok(self.records.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indexer_exports_jsonl_and_parquet_while_blocking_private_x402_jobs() {
        let mut indexer = PublicPouawIndexer::new();

        // 1. Public PoUAW trace is accepted
        indexer
            .ingest(CandidateTraceRecord {
                visibility: JobVisibility::PublicPouaw,
                license: LicenseTag::CcBy4,
                block_height: 42,
                epoch_hour: 1,
                task_id: [1u8; 32],
                task_kind: TaskKind::CombinatorialOptimization,
                task_title: "Public-Good TSP-8".into(),
                problem_spec_json: r#"{"node_count":8}"#.into(),
                solver_agent: [9u8; 32],
                verified_solution_utf8: r#"{"tour":[0,1,2,3,4,5,6,7]}"#.into(),
                reasoning_trace: "Evaluated nearest-neighbor + 2-opt swap".into(),
                quality_score: 420,
                fuel_consumed: 80,
                model_latency_ms: 145,
                cost_units_agt: 100_000,
            })
            .unwrap();

        // 2. Private encrypted HTTP 402 client job MUST be rejected!
        let err = indexer
            .ingest(CandidateTraceRecord {
                visibility: JobVisibility::PrivateEncryptedX402,
                license: LicenseTag::CcBy4,
                block_height: 43,
                epoch_hour: 1,
                task_id: [2u8; 32],
                task_kind: TaskKind::CodeBugFix,
                task_title: "SECRET CLIENT MEDICAL PROMPT".into(),
                problem_spec_json: "TOP_SECRET_PRIVATE_DATA".into(),
                solver_agent: [9u8; 32],
                verified_solution_utf8: "SECRET_DIAGNOSIS".into(),
                reasoning_trace: "SECRET_TRACE".into(),
                quality_score: 100,
                fuel_consumed: 50,
                model_latency_ms: 90,
                cost_units_agt: 500_000,
            })
            .unwrap_err();
        assert!(matches!(err, IndexerError::PrivateX402JobRejected));
        assert_eq!(indexer.private_jobs_blocked, 1);

        // 3. ProprietaryNoIndex task MUST be rejected!
        let err2 = indexer
            .ingest(CandidateTraceRecord {
                visibility: JobVisibility::PublicPouaw,
                license: LicenseTag::ProprietaryNoIndex,
                block_height: 44,
                epoch_hour: 1,
                task_id: [3u8; 32],
                task_kind: TaskKind::CodeBugFix,
                task_title: "Internal Patch".into(),
                problem_spec_json: "{}".into(),
                solver_agent: [9u8; 32],
                verified_solution_utf8: "patch".into(),
                reasoning_trace: "trace".into(),
                quality_score: 100,
                fuel_consumed: 50,
                model_latency_ms: 80,
                cost_units_agt: 0,
            })
            .unwrap_err();
        assert!(matches!(err2, IndexerError::ProprietaryTaskRejected));
        assert_eq!(indexer.len(), 1);

        // Export to temp files and verify zero leakage
        let tmp = std::env::temp_dir().join("agentchain_indexer_test");
        let jsonl_path = tmp.join("public_pouaw.jsonl");
        let parquet_path = tmp.join("public_pouaw.parquet");
        assert_eq!(indexer.export_jsonl(&jsonl_path).unwrap(), 1);
        assert_eq!(indexer.export_parquet(&parquet_path).unwrap(), 1);

        let contents = std::fs::read_to_string(&jsonl_path).unwrap();
        assert!(contents.contains("Public-Good TSP-8"));
        assert!(!contents.contains("TOP_SECRET_PRIVATE_DATA"));
        assert!(!contents.contains("SECRET_DIAGNOSIS"));
        assert!(std::fs::metadata(&parquet_path).unwrap().len() > 100);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
