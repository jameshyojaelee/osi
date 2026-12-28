//! Persistent WAL SQLite store (`~/.osi/agent-threads.sqlite`) for threads, messages, and approvals.

use crate::hpc::RemoteJobRecord;
use crate::providers::AgentProviderKind;
use fs2::FileExt;
use osi_core::canonical::{now_iso, uuid_v7};
use osi_core::privacy::PrivacyTier;
use osi_core::{ErrorCode, OsiError, Result};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

fn reject_link(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => Err(OsiError::new(
            ErrorCode::PathTraversal,
            "Symlinks are not permitted for agent thread store paths",
        )),
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

fn db_err<E>(_: E) -> OsiError {
    OsiError::new(ErrorCode::SubprocessError, "Agent thread database operation failed")
}

fn privacy_to_str(t: PrivacyTier) -> &'static str {
    match t {
        PrivacyTier::OpenLocalDefault => "open_local_default",
        PrivacyTier::SummaryOnly => "summary_only",
        PrivacyTier::StrictOffline => "strict_offline",
    }
}

fn privacy_from_str(raw: &str) -> PrivacyTier {
    match raw {
        "open_local_default" => PrivacyTier::OpenLocalDefault,
        "summary_only" => PrivacyTier::SummaryOnly,
        _ => PrivacyTier::StrictOffline,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreadRecord {
    pub thread_id: String,
    pub parent_thread_id: Option<String>,
    pub project_id: String,
    pub title: String,
    pub mode: String,
    pub provider: AgentProviderKind,
    pub model: Option<String>,
    pub acp_session_id: Option<String>,
    pub privacy_tier: PrivacyTier,
    pub isolation_kind: String,
    pub isolation_path: Option<String>,
    pub environment_id: String,
    pub status: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreadMessageRecord {
    pub seq: i64,
    pub thread_id: String,
    pub role: String,
    pub content: Value,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingApprovalRecord {
    pub approval_id: String,
    pub thread_id: String,
    pub kind: String,
    pub summary: String,
    pub payload: Value,
    pub status: String,
    pub decided_at: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct CreateThreadParams {
    pub parent_thread_id: Option<String>,
    pub project_id: String,
    pub title: String,
    pub mode: String,
    pub provider: AgentProviderKind,
    pub model: Option<String>,
    pub privacy_tier: PrivacyTier,
    pub isolation_kind: String,
    pub isolation_path: Option<String>,
    pub environment_id: String,
}

#[derive(Debug, Clone)]
pub struct ThreadStore {
    db_path: PathBuf,
}

impl ThreadStore {
    pub fn open_in_osi_home(osi_home: &Path) -> Result<Self> {
        reject_link(osi_home)?;
        fs::create_dir_all(osi_home)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(osi_home, fs::Permissions::from_mode(0o700));
        }
        let db_path = osi_home.join("agent-threads.sqlite");
        reject_link(&db_path)?;
        let store = Self { db_path };
        store.init_schema()?;
        Ok(store)
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    fn connect(&self) -> Result<Connection> {
        let conn = Connection::open(&self.db_path).map_err(db_err)?;
        conn.busy_timeout(Duration::from_millis(5000))
            .map_err(db_err)?;
        conn.execute_batch(
            "PRAGMA busy_timeout = 5000;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;",
        )
        .map_err(db_err)?;
        Ok(conn)
    }

    fn init_schema(&self) -> Result<()> {
        let lock_path = self.db_path.with_extension("init.lock");
        reject_link(&lock_path)?;
        let guard = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)?;
        FileExt::lock_exclusive(&guard)?;
        let res = (|| -> Result<()> {
            let conn = self.connect()?;
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS threads (
                    thread_id TEXT PRIMARY KEY,
                    parent_thread_id TEXT,
                    project_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    model TEXT,
                    acp_session_id TEXT,
                    privacy_tier TEXT NOT NULL,
                    isolation_kind TEXT NOT NULL,
                    isolation_path TEXT,
                    environment_id TEXT NOT NULL DEFAULT 'local',
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS thread_messages (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    thread_id TEXT NOT NULL REFERENCES threads(thread_id) ON DELETE CASCADE,
                    role TEXT NOT NULL,
                    content_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_thread_messages_thread
                    ON thread_messages(thread_id, seq);
                CREATE TABLE IF NOT EXISTS pending_approvals (
                    approval_id TEXT PRIMARY KEY,
                    thread_id TEXT NOT NULL REFERENCES threads(thread_id) ON DELETE CASCADE,
                    kind TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    decided_at TEXT,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_pending_approvals_status
                    ON pending_approvals(status, created_at);
                CREATE TABLE IF NOT EXISTS remote_jobs (
                    remote_job_id TEXT PRIMARY KEY,
                    environment_id TEXT NOT NULL,
                    thread_id TEXT,
                    project_id TEXT NOT NULL,
                    slurm_job_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    remote_work_dir TEXT NOT NULL,
                    resources_json TEXT NOT NULL,
                    last_log_tail TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_remote_jobs_project
                    ON remote_jobs(project_id, updated_at);",
            )
            .map_err(db_err)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&self.db_path, fs::Permissions::from_mode(0o600));
            }
            Ok(())
        })();
        let _ = FileExt::unlock(&guard);
        res
    }

    pub fn create_thread(&self, params: CreateThreadParams) -> Result<ThreadRecord> {
        let thread_id = format!("thr_{}", uuid_v7());
        let now = now_iso();
        let conn = self.connect()?;
        conn.execute(
            "INSERT INTO threads (
                thread_id, parent_thread_id, project_id, title, mode, provider, model,
                acp_session_id, privacy_tier, isolation_kind, isolation_path,
                environment_id, status, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, ?8, ?9, ?10, ?11, 'idle', ?12, ?12)",
            params![
                thread_id,
                params.parent_thread_id,
                params.project_id,
                params.title,
                params.mode,
                params.provider.as_str(),
                params.model,
                privacy_to_str(params.privacy_tier),
                params.isolation_kind,
                params.isolation_path,
                params.environment_id,
                now,
            ],
        )
        .map_err(db_err)?;
        self.get_thread(&thread_id)
    }

    pub fn get_thread(&self, thread_id: &str) -> Result<ThreadRecord> {
        let conn = self.connect()?;
        conn.query_row(
            "SELECT thread_id, parent_thread_id, project_id, title, mode, provider, model,
                    acp_session_id, privacy_tier, isolation_kind, isolation_path,
                    environment_id, status, created_at, updated_at
             FROM threads WHERE thread_id = ?1",
            params![thread_id],
            map_thread_row,
        )
        .optional()
        .map_err(db_err)?
        .ok_or_else(|| OsiError::new(ErrorCode::NotFound, "Agent thread not found"))
    }

    pub fn list_threads(&self, project_id: Option<&str>, limit: usize) -> Result<Vec<ThreadRecord>> {
        let conn = self.connect()?;
        let cap = limit.clamp(1, 500) as i64;
        let mut out = Vec::new();
        if let Some(proj) = project_id.filter(|s| !s.trim().is_empty()) {
            let mut stmt = conn
                .prepare(
                    "SELECT thread_id, parent_thread_id, project_id, title, mode, provider, model,
                            acp_session_id, privacy_tier, isolation_kind, isolation_path,
                            environment_id, status, created_at, updated_at
                     FROM threads WHERE project_id = ?1
                     ORDER BY updated_at DESC LIMIT ?2",
                )
                .map_err(db_err)?;
            let rows = stmt
                .query_map(params![proj, cap], map_thread_row)
                .map_err(db_err)?;
            for row in rows {
                out.push(row.map_err(db_err)?);
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT thread_id, parent_thread_id, project_id, title, mode, provider, model,
                            acp_session_id, privacy_tier, isolation_kind, isolation_path,
                            environment_id, status, created_at, updated_at
                     FROM threads ORDER BY updated_at DESC LIMIT ?1",
                )
                .map_err(db_err)?;
            let rows = stmt.query_map(params![cap], map_thread_row).map_err(db_err)?;
            for row in rows {
                out.push(row.map_err(db_err)?);
            }
        }
        Ok(out)
    }

    pub fn update_thread_status(&self, thread_id: &str, status: &str) -> Result<()> {
        let conn = self.connect()?;
        let now = now_iso();
        let n = conn
            .execute(
                "UPDATE threads SET status = ?1, updated_at = ?2 WHERE thread_id = ?3",
                params![status, now, thread_id],
            )
            .map_err(db_err)?;
        if n == 0 {
            return Err(OsiError::new(ErrorCode::NotFound, "Agent thread not found"));
        }
        Ok(())
    }

    pub fn update_acp_session_id(&self, thread_id: &str, session_id: &str) -> Result<()> {
        let conn = self.connect()?;
        let now = now_iso();
        conn.execute(
            "UPDATE threads SET acp_session_id = ?1, updated_at = ?2 WHERE thread_id = ?3",
            params![session_id, now, thread_id],
        )
        .map_err(db_err)?;
        Ok(())
    }

    pub fn update_isolation_path(
        &self,
        thread_id: &str,
        isolation_kind: &str,
        isolation_path: Option<&str>,
    ) -> Result<()> {
        let conn = self.connect()?;
        let now = now_iso();
        conn.execute(
            "UPDATE threads SET isolation_kind = ?1, isolation_path = ?2, updated_at = ?3 WHERE thread_id = ?4",
            params![isolation_kind, isolation_path, now, thread_id],
        )
        .map_err(db_err)?;
        Ok(())
    }

    pub fn save_remote_job(&self, job: &RemoteJobRecord) -> Result<()> {
        let conn = self.connect()?;
        let res_json = serde_json::to_string(&job.resources_summary)?;
        conn.execute(
            "INSERT INTO remote_jobs (
                remote_job_id, environment_id, thread_id, project_id, slurm_job_id,
                status, remote_work_dir, resources_json, last_log_tail, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(remote_job_id) DO UPDATE SET
                status = excluded.status,
                last_log_tail = excluded.last_log_tail,
                updated_at = excluded.updated_at",
            params![
                job.remote_job_id,
                job.environment_id,
                job.thread_id,
                job.project_id,
                job.slurm_job_id,
                job.status,
                job.remote_work_dir,
                res_json,
                job.last_log_tail,
                job.created_at,
                job.updated_at,
            ],
        )
        .map_err(db_err)?;
        Ok(())
    }

    pub fn get_remote_job(&self, remote_job_id: &str) -> Result<RemoteJobRecord> {
        let conn = self.connect()?;
        conn.query_row(
            "SELECT remote_job_id, environment_id, thread_id, project_id, slurm_job_id,
                    status, remote_work_dir, resources_json, last_log_tail, created_at, updated_at
             FROM remote_jobs WHERE remote_job_id = ?1",
            params![remote_job_id],
            map_remote_job_row,
        )
        .optional()
        .map_err(db_err)?
        .ok_or_else(|| OsiError::new(ErrorCode::NotFound, "Remote HPC job not found"))
    }

    pub fn list_remote_jobs(&self, project_id: Option<&str>) -> Result<Vec<RemoteJobRecord>> {
        let conn = self.connect()?;
        let mut out = Vec::new();
        if let Some(proj) = project_id.filter(|s| !s.trim().is_empty()) {
            let mut stmt = conn
                .prepare(
                    "SELECT remote_job_id, environment_id, thread_id, project_id, slurm_job_id,
                            status, remote_work_dir, resources_json, last_log_tail, created_at, updated_at
                     FROM remote_jobs WHERE project_id = ?1 ORDER BY updated_at DESC LIMIT 100",
                )
                .map_err(db_err)?;
            for row in stmt
                .query_map(params![proj], map_remote_job_row)
                .map_err(db_err)?
            {
                out.push(row.map_err(db_err)?);
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT remote_job_id, environment_id, thread_id, project_id, slurm_job_id,
                            status, remote_work_dir, resources_json, last_log_tail, created_at, updated_at
                     FROM remote_jobs ORDER BY updated_at DESC LIMIT 100",
                )
                .map_err(db_err)?;
            for row in stmt.query_map([], map_remote_job_row).map_err(db_err)? {
                out.push(row.map_err(db_err)?);
            }
        }
        Ok(out)
    }

    pub fn update_remote_job_status(
        &self,
        remote_job_id: &str,
        status: &str,
        last_log_tail: Option<&str>,
    ) -> Result<RemoteJobRecord> {
        let conn = self.connect()?;
        let now = now_iso();
        let n = conn
            .execute(
                "UPDATE remote_jobs SET status = ?1, last_log_tail = COALESCE(?2, last_log_tail), updated_at = ?3
                 WHERE remote_job_id = ?4",
                params![status, last_log_tail, now, remote_job_id],
            )
            .map_err(db_err)?;
        if n == 0 {
            return Err(OsiError::new(ErrorCode::NotFound, "Remote HPC job not found"));
        }
        self.get_remote_job(remote_job_id)
    }

    /// Marks every non-local (cloud ACP) thread as `locked_offline` and returns their IDs.
    pub fn lock_non_local_threads_offline(&self) -> Result<Vec<String>> {
        let conn = self.connect()?;
        let mut stmt = conn
            .prepare("SELECT thread_id FROM threads WHERE provider != 'ollama-local' AND status != 'locked_offline'")
            .map_err(db_err)?;
        let ids: Vec<String> = stmt
            .query_map([], |r| r.get(0))
            .map_err(db_err)?
            .filter_map(std::result::Result::ok)
            .collect();
        let now = now_iso();
        conn.execute(
            "UPDATE threads SET status = 'locked_offline', updated_at = ?1 WHERE provider != 'ollama-local'",
            params![now],
        )
        .map_err(db_err)?;
        Ok(ids)
    }

    /// Fork an existing thread onto local Ollama (copying message history) so a user can continue
    /// seamlessly after entering `StrictOffline` mode.
    pub fn fork_thread_to_ollama(
        &self,
        source_thread_id: &str,
        model: Option<String>,
    ) -> Result<ThreadRecord> {
        let src = self.get_thread(source_thread_id)?;
        let messages = self.get_messages(source_thread_id, 500)?;
        let forked = self.create_thread(CreateThreadParams {
            parent_thread_id: Some(src.thread_id),
            project_id: src.project_id,
            title: format!("{} (Local Ollama)", src.title),
            mode: src.mode,
            provider: AgentProviderKind::OllamaLocal,
            model,
            privacy_tier: PrivacyTier::StrictOffline,
            isolation_kind: src.isolation_kind,
            isolation_path: src.isolation_path,
            environment_id: "local".into(),
        })?;
        for msg in messages {
            self.append_message(&forked.thread_id, &msg.role, &msg.content)?;
        }
        Ok(forked)
    }

    pub fn delete_thread(&self, thread_id: &str) -> Result<()> {
        let conn = self.connect()?;
        conn.execute("DELETE FROM threads WHERE thread_id = ?1", params![thread_id])
            .map_err(db_err)?;
        Ok(())
    }

    pub fn append_message(
        &self,
        thread_id: &str,
        role: &str,
        content: &Value,
    ) -> Result<ThreadMessageRecord> {
        let conn = self.connect()?;
        let now = now_iso();
        let content_json = serde_json::to_string(content)?;
        conn.execute(
            "INSERT INTO thread_messages (thread_id, role, content_json, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![thread_id, role, content_json, now],
        )
        .map_err(db_err)?;
        let seq = conn.last_insert_rowid();
        conn.execute(
            "UPDATE threads SET updated_at = ?1 WHERE thread_id = ?2",
            params![now, thread_id],
        )
        .map_err(db_err)?;
        Ok(ThreadMessageRecord {
            seq,
            thread_id: thread_id.to_owned(),
            role: role.to_owned(),
            content: content.clone(),
            created_at: now,
        })
    }

    pub fn get_messages(&self, thread_id: &str, limit: usize) -> Result<Vec<ThreadMessageRecord>> {
        let conn = self.connect()?;
        let cap = limit.clamp(1, 2000) as i64;
        let mut stmt = conn
            .prepare(
                "SELECT seq, thread_id, role, content_json, created_at
                 FROM thread_messages WHERE thread_id = ?1
                 ORDER BY seq ASC LIMIT ?2",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map(params![thread_id, cap], |r| {
                let raw: String = r.get(3)?;
                let content = serde_json::from_str(&raw).unwrap_or(Value::Null);
                Ok(ThreadMessageRecord {
                    seq: r.get(0)?,
                    thread_id: r.get(1)?,
                    role: r.get(2)?,
                    content,
                    created_at: r.get(4)?,
                })
            })
            .map_err(db_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(db_err)?);
        }
        Ok(out)
    }

    pub fn create_approval(
        &self,
        thread_id: &str,
        kind: &str,
        summary: &str,
        payload: &Value,
    ) -> Result<PendingApprovalRecord> {
        let approval_id = format!("apr_{}", uuid_v7());
        let now = now_iso();
        let payload_json = serde_json::to_string(payload)?;
        let conn = self.connect()?;
        conn.execute(
            "INSERT INTO pending_approvals (
                approval_id, thread_id, kind, summary, payload_json, status, decided_at, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, 'pending', NULL, ?6)",
            params![approval_id, thread_id, kind, summary, payload_json, now],
        )
        .map_err(db_err)?;
        self.get_approval(&approval_id)
    }

    pub fn get_approval(&self, approval_id: &str) -> Result<PendingApprovalRecord> {
        let conn = self.connect()?;
        conn.query_row(
            "SELECT approval_id, thread_id, kind, summary, payload_json, status, decided_at, created_at
             FROM pending_approvals WHERE approval_id = ?1",
            params![approval_id],
            map_approval_row,
        )
        .optional()
        .map_err(db_err)?
        .ok_or_else(|| OsiError::new(ErrorCode::NotFound, "Approval record not found"))
    }

    pub fn list_approvals(
        &self,
        thread_id: Option<&str>,
        only_pending: bool,
    ) -> Result<Vec<PendingApprovalRecord>> {
        let conn = self.connect()?;
        let mut out = Vec::new();
        match (thread_id.filter(|s| !s.trim().is_empty()), only_pending) {
            (Some(tid), true) => {
                let mut stmt = conn
                    .prepare(
                        "SELECT approval_id, thread_id, kind, summary, payload_json, status, decided_at, created_at
                         FROM pending_approvals WHERE thread_id = ?1 AND status = 'pending'
                         ORDER BY created_at DESC",
                    )
                    .map_err(db_err)?;
                for row in stmt.query_map(params![tid], map_approval_row).map_err(db_err)? {
                    out.push(row.map_err(db_err)?);
                }
            }
            (Some(tid), false) => {
                let mut stmt = conn
                    .prepare(
                        "SELECT approval_id, thread_id, kind, summary, payload_json, status, decided_at, created_at
                         FROM pending_approvals WHERE thread_id = ?1
                         ORDER BY created_at DESC",
                    )
                    .map_err(db_err)?;
                for row in stmt.query_map(params![tid], map_approval_row).map_err(db_err)? {
                    out.push(row.map_err(db_err)?);
                }
            }
            (None, true) => {
                let mut stmt = conn
                    .prepare(
                        "SELECT approval_id, thread_id, kind, summary, payload_json, status, decided_at, created_at
                         FROM pending_approvals WHERE status = 'pending'
                         ORDER BY created_at DESC",
                    )
                    .map_err(db_err)?;
                for row in stmt.query_map([], map_approval_row).map_err(db_err)? {
                    out.push(row.map_err(db_err)?);
                }
            }
            (None, false) => {
                let mut stmt = conn
                    .prepare(
                        "SELECT approval_id, thread_id, kind, summary, payload_json, status, decided_at, created_at
                         FROM pending_approvals ORDER BY created_at DESC LIMIT 200",
                    )
                    .map_err(db_err)?;
                for row in stmt.query_map([], map_approval_row).map_err(db_err)? {
                    out.push(row.map_err(db_err)?);
                }
            }
        }
        Ok(out)
    }

    pub fn resolve_approval(
        &self,
        approval_id: &str,
        approved: bool,
    ) -> Result<PendingApprovalRecord> {
        let conn = self.connect()?;
        let now = now_iso();
        let next = if approved { "approved" } else { "denied" };
        let updated = conn
            .execute(
                "UPDATE pending_approvals SET status = ?1, decided_at = ?2
                 WHERE approval_id = ?3 AND status = 'pending'",
                params![next, now, approval_id],
            )
            .map_err(db_err)?;
        if updated == 0 {
            return Err(OsiError::new(
                ErrorCode::InvalidArgument,
                "Approval is not pending or already decided",
            ));
        }
        self.get_approval(approval_id)
    }
}

fn map_thread_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ThreadRecord> {
    let raw_provider: String = r.get(5)?;
    let raw_privacy: String = r.get(8)?;
    Ok(ThreadRecord {
        thread_id: r.get(0)?,
        parent_thread_id: r.get(1)?,
        project_id: r.get(2)?,
        title: r.get(3)?,
        mode: r.get(4)?,
        provider: AgentProviderKind::parse(&raw_provider).unwrap_or(AgentProviderKind::OllamaLocal),
        model: r.get(6)?,
        acp_session_id: r.get(7)?,
        privacy_tier: privacy_from_str(&raw_privacy),
        isolation_kind: r.get(9)?,
        isolation_path: r.get(10)?,
        environment_id: r.get(11)?,
        status: r.get(12)?,
        created_at: r.get(13)?,
        updated_at: r.get(14)?,
    })
}

fn map_approval_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<PendingApprovalRecord> {
    let raw_payload: String = r.get(4)?;
    Ok(PendingApprovalRecord {
        approval_id: r.get(0)?,
        thread_id: r.get(1)?,
        kind: r.get(2)?,
        summary: r.get(3)?,
        payload: serde_json::from_str(&raw_payload).unwrap_or(Value::Null),
        status: r.get(5)?,
        decided_at: r.get(6)?,
        created_at: r.get(7)?,
    })
}

fn map_remote_job_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<RemoteJobRecord> {
    let raw_res: String = r.get(7)?;
    Ok(RemoteJobRecord {
        remote_job_id: r.get(0)?,
        environment_id: r.get(1)?,
        thread_id: r.get(2)?,
        project_id: r.get(3)?,
        slurm_job_id: r.get(4)?,
        status: r.get(5)?,
        remote_work_dir: r.get(6)?,
        resources_summary: serde_json::from_str(&raw_res).unwrap_or(Value::Null),
        last_log_tail: r.get(8)?,
        created_at: r.get(9)?,
        updated_at: r.get(10)?,
    })
}
