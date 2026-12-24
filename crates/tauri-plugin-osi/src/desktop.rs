//! Desktop-only (`#[cfg(not(target_os = "ios"))]`) supervisor integration wrapping `osi-supervisor`.
//!
//! Coordinates SQLite durable job status inspection, single-use hash-bound approval tokens,
//! private `0700`/`0600` local IPC directories & HMAC keys, and optional pack preflight checks.

use std::path::{Path, PathBuf};

use osi_core::{ErrorCode, OsiError, Result, vault::Vault};
use osi_supervisor::{
    broker::{PackCatalog, PreflightReport},
    ipc::{ensure_private_dir_0700, generate_hmac_key, read_key_file, write_key_file_0600},
    jobs::{JobItemRecord, JobRecord, JobStore},
};
use serde::Serialize;
use serde_json::Value;

const THUMBNAIL_APPROVAL_TOOL: &str = "thumbnail_release";

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JobItemStatus {
    pub item_index: i64,
    pub item_key: String,
    pub shard_index: i64,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl From<JobItemRecord> for JobItemStatus {
    fn from(r: JobItemRecord) -> Self {
        Self {
            item_index: r.item_index,
            item_key: r.item_key,
            shard_index: r.shard_index,
            status: r.status,
            output_sha256: r.output_sha256,
            error: r.error,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JobStatusResponse {
    pub supported: bool,
    pub job_id: String,
    pub app: String,
    pub tool: String,
    pub status: String,
    pub progress_done: i64,
    pub progress_total: i64,
    pub created_at: String,
    pub updated_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Value>,
    pub items: Vec<JobItemStatus>,
}

impl JobStatusResponse {
    fn from_records(job: JobRecord, items: Vec<JobItemRecord>) -> Self {
        let error = job
            .error_json
            .as_deref()
            .and_then(|s| serde_json::from_str::<Value>(s).ok());
        Self {
            supported: true,
            job_id: job.job_id,
            app: job.app,
            tool: job.tool,
            status: job.status,
            progress_done: job.progress_done,
            progress_total: job.progress_total,
            created_at: job.created_at,
            updated_at: job.updated_at,
            result_uri: job.result_uri,
            error,
            items: items.into_iter().map(JobItemStatus::from).collect(),
        }
    }
}

/// Desktop supervisor state managed by `tauri-plugin-osi` on non-iOS targets.
#[derive(Debug, Clone)]
pub struct DesktopSupervisor {
    ipc_dir: PathBuf,
    ipc_key_path: PathBuf,
}

impl DesktopSupervisor {
    /// Initializes desktop IPC security directory (`0700`) and broker HMAC key (`0600`)
    /// inside `<vault_root>/.osi/ipc` and ensures the durable `jobs.sqlite` store exists.
    pub fn init(vault_root: &Path) -> Result<Self> {
        let _store = JobStore::open(vault_root)?;
        let ipc_dir = vault_root.join(".osi").join("ipc");
        ensure_private_dir_0700(&ipc_dir)?;
        let ipc_key_path = ipc_dir.join("broker.key");
        if read_key_file(&ipc_key_path).is_err() {
            let key = generate_hmac_key();
            write_key_file_0600(&ipc_key_path, &key)?;
        }
        Ok(Self {
            ipc_dir,
            ipc_key_path,
        })
    }

    pub fn ipc_dir(&self) -> &Path {
        &self.ipc_dir
    }

    pub fn ipc_key_path(&self) -> &Path {
        &self.ipc_key_path
    }

    /// Reads durable job status & shard items from `<vault>/.osi/jobs.sqlite`.
    pub fn get_job_status(&self, vault: &Vault, job_id: &str) -> Result<JobStatusResponse> {
        if job_id.trim().is_empty()
            || job_id.len() > 128
            || job_id.chars().any(char::is_control)
        {
            return Err(OsiError::new(
                ErrorCode::InvalidArgument,
                "Invalid job ID",
            ));
        }
        let store = JobStore::open(vault.root())?;
        let job = store.get_job(job_id)?;
        let items = store.get_job_items(job_id)?;
        Ok(JobStatusResponse::from_records(job, items))
    }

    /// Host-only: issues a single-use SHA-256-bound approval token in SQLite after native human review.
    /// Never exposed as a webview command.
    pub fn issue_thumbnail_approval(
        &self,
        vault: &Vault,
        image_sha256: &str,
        ttl_secs: i64,
    ) -> Result<String> {
        let store = JobStore::open(vault.root())?;
        store.issue_approval(
            THUMBNAIL_APPROVAL_TOOL,
            image_sha256,
            Some(image_sha256),
            ttl_secs,
        )
    }

    /// Host-only: atomically consumes a single-use thumbnail approval token bound to `image_sha256`.
    pub fn consume_thumbnail_approval(
        &self,
        vault: &Vault,
        token: &str,
        image_sha256: &str,
    ) -> Result<()> {
        let store = JobStore::open(vault.root())?;
        store.consume_approval(
            token,
            THUMBNAIL_APPROVAL_TOOL,
            image_sha256,
            Some(image_sha256),
        )
    }

    /// Inspects pack preflight state from an explicit workspace root containing `packs/`.
    pub fn preflight_pack(&self, workspace_root: &Path, app: &str) -> Result<PreflightReport> {
        let catalog = PackCatalog::load(workspace_root)?;
        catalog.preflight(app)
    }
}
