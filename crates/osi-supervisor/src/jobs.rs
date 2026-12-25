use osi_core::canonical::{sha256_hex, uuid_v7};
use osi_core::{ErrorCode, OsiError, Result};
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use time::format_description::FormatItem;
use time::macros::format_description;
use time::{Duration as TimeDuration, OffsetDateTime};

const MAX_WAIT_SECONDS: u64 = 40;
const CANCEL_GRACE_MS: u64 = 1500;
const FIXED_UTC_FMT: &[FormatItem<'static>] =
    format_description!("[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:9]Z");

fn now_fixed_utc() -> String {
    OffsetDateTime::now_utc()
        .format(FIXED_UTC_FMT)
        .expect("UTC fits fixed RFC3339")
}

fn future_fixed_utc(ttl_secs: i64) -> String {
    (OffsetDateTime::now_utc() + TimeDuration::seconds(ttl_secs.max(1)))
        .format(FIXED_UTC_FMT)
        .expect("UTC fits fixed RFC3339")
}

fn reject_link(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => Err(OsiError::new(
            ErrorCode::PathTraversal,
            "Symlinks are not permitted for job database paths",
        )),
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

fn db_err<E>(_: E) -> OsiError {
    OsiError::new(ErrorCode::SubprocessError, "Job database operation failed")
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct JobRecord {
    pub job_id: String,
    pub app: String,
    pub tool: String,
    pub args_json: String,
    pub status: String,
    pub progress_done: i64,
    pub progress_total: i64,
    pub pgid: Option<i64>,
    pub pid: Option<i64>,
    pub created_at: String,
    pub updated_at: String,
    pub result_uri: Option<String>,
    pub error_json: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct JobItemRecord {
    pub job_id: String,
    pub item_index: i64,
    pub item_key: String,
    pub shard_index: i64,
    pub status: String,
    pub output_sha256: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InputHandle {
    pub input_id: String,
    pub root_path: String,
    pub payload: Value,
    pub created_at: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanRecord {
    pub plan_id: String,
    pub app: String,
    pub tool: String,
    pub args_sha256: String,
    pub diff: Value,
    pub created_at: String,
    pub expires_at: String,
}

#[derive(Debug, Clone)]
pub struct JobStore {
    db_path: PathBuf,
}

impl JobStore {
    pub fn open(vault_root: &Path) -> Result<Self> {
        reject_link(vault_root)?;
        let osi_dir = vault_root.join(".osi");
        Self::open_in_osi_dir(&osi_dir)
    }

    pub fn open_in_osi_dir(osi_dir: &Path) -> Result<Self> {
        reject_link(osi_dir)?;
        fs::create_dir_all(osi_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(osi_dir, fs::Permissions::from_mode(0o700));
        }
        let db_path = osi_dir.join("jobs.sqlite");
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
        use fs2::FileExt;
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
                "CREATE TABLE IF NOT EXISTS jobs (
                    job_id TEXT PRIMARY KEY,
                    app TEXT NOT NULL,
                    tool TEXT NOT NULL,
                    args_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    progress_done INT NOT NULL,
                    progress_total INT NOT NULL,
                    pgid INT,
                    pid INT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    result_uri TEXT,
                    error_json TEXT
                );
                CREATE TABLE IF NOT EXISTS job_items (
                    job_id TEXT NOT NULL,
                    item_index INT NOT NULL,
                    item_key TEXT NOT NULL,
                    shard_index INT NOT NULL,
                    status TEXT NOT NULL,
                    output_sha256 TEXT,
                    error TEXT,
                    PRIMARY KEY(job_id, item_index)
                );
                CREATE TABLE IF NOT EXISTS inputs (
                    input_id TEXT PRIMARY KEY,
                    root_path TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS plans (
                    plan_id TEXT PRIMARY KEY,
                    app TEXT NOT NULL,
                    tool TEXT NOT NULL,
                    args_sha256 TEXT NOT NULL,
                    diff_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    consumed_at TEXT
                );
                CREATE TABLE IF NOT EXISTS approvals (
                    token_hash TEXT PRIMARY KEY,
                    app TEXT NOT NULL DEFAULT '',
                    tool TEXT NOT NULL,
                    args_sha256 TEXT NOT NULL,
                    image_sha256 TEXT,
                    expires_at TEXT NOT NULL,
                    consumed_at TEXT
                );",
            )
            .map_err(db_err)?;
            let _ = conn.execute(
                "ALTER TABLE approvals ADD COLUMN app TEXT NOT NULL DEFAULT ''",
                [],
            );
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

    pub fn register_input(
        &self,
        root_path: &Path,
        payload: &Value,
        ttl_secs: i64,
    ) -> Result<InputHandle> {
        let input_id = format!("in_{}", uuid_v7());
        let created_at = now_fixed_utc();
        let expires_at = future_fixed_utc(ttl_secs);
        let root_str = root_path.to_string_lossy().into_owned();
        let payload_json = serde_json::to_string(payload)?;
        let conn = self.connect()?;
        conn.execute(
            "INSERT INTO inputs (input_id, root_path, payload_json, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![input_id, root_str, payload_json, created_at, expires_at],
        )
        .map_err(db_err)?;
        Ok(InputHandle {
            input_id,
            root_path: root_str,
            payload: payload.clone(),
            created_at,
            expires_at,
        })
    }

    pub fn resolve_input(&self, input_id: &str) -> Result<InputHandle> {
        if input_id.trim().is_empty() {
            return Err(OsiError::new(
                ErrorCode::NoActiveFallback,
                "Explicit inputId is required",
            ));
        }
        let now = now_fixed_utc();
        let conn = self.connect()?;
        let row: Option<(String, String, String, String)> = conn
            .query_row(
                "SELECT root_path, payload_json, created_at, expires_at
                 FROM inputs
                 WHERE input_id = ?1 AND expires_at > ?2",
                params![input_id, now],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(db_err)?;
        let Some((root_path, payload_json, created_at, expires_at)) = row else {
            return Err(OsiError::new(
                ErrorCode::NoActiveFallback,
                "Input handle missing or expired; run osi_inspect explicitly",
            ));
        };
        let payload: Value = serde_json::from_str(&payload_json)?;
        Ok(InputHandle {
            input_id: input_id.to_owned(),
            root_path,
            payload,
            created_at,
            expires_at,
        })
    }

    pub fn create_plan(
        &self,
        app: &str,
        tool: &str,
        args_sha256: &str,
        diff: &Value,
        ttl_secs: i64,
    ) -> Result<PlanRecord> {
        let plan_id = format!("plan_{}", uuid_v7());
        let created_at = now_fixed_utc();
        let expires_at = future_fixed_utc(ttl_secs);
        let diff_json = serde_json::to_string(diff)?;
        let conn = self.connect()?;
        conn.execute(
            "INSERT INTO plans (plan_id, app, tool, args_sha256, diff_json, created_at, expires_at, consumed_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL)",
            params![plan_id, app, tool, args_sha256, diff_json, created_at, expires_at],
        )
        .map_err(db_err)?;
        Ok(PlanRecord {
            plan_id,
            app: app.to_owned(),
            tool: tool.to_owned(),
            args_sha256: args_sha256.to_owned(),
            diff: diff.clone(),
            created_at,
            expires_at,
        })
    }

    pub fn consume_plan(
        &self,
        plan_id: &str,
        app: &str,
        tool: &str,
        args_sha256: &str,
    ) -> Result<()> {
        let now = now_fixed_utc();
        let conn = self.connect()?;
        let changed = conn
            .execute(
                "UPDATE plans
                 SET consumed_at = ?1
                 WHERE plan_id = ?2
                   AND app = ?3
                   AND tool = ?4
                   AND args_sha256 = ?5
                   AND expires_at > ?6
                   AND consumed_at IS NULL",
                params![now, plan_id, app, tool, args_sha256, now],
            )
            .map_err(db_err)?;
        if changed != 1 {
            return Err(OsiError::new(
                ErrorCode::ApprovalRequired,
                "Plan missing, expired, mismatched, or already consumed",
            ));
        }
        Ok(())
    }

    /// Issue a single-use approval token bound explicitly to `(app, tool, args_sha256, image_sha256)`.
    pub fn issue_app_approval(
        &self,
        app: &str,
        tool: &str,
        args_sha256: &str,
        image_sha256: Option<&str>,
        ttl_secs: i64,
    ) -> Result<String> {
        let mut raw = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut raw);
        let token = hex::encode(raw);
        let token_hash = sha256_hex(&token);
        let expires_at = future_fixed_utc(ttl_secs);
        let conn = self.connect()?;
        conn.execute(
            "INSERT INTO approvals (token_hash, app, tool, args_sha256, image_sha256, expires_at, consumed_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL)",
            params![token_hash, app, tool, args_sha256, image_sha256, expires_at],
        )
        .map_err(db_err)?;
        Ok(token)
    }

    /// Issue a single-use approval token (returns raw token; DB stores only SHA-256 hash).
    /// Supports `"<app>::<tool>"` scoping or binds automatically to the unique active plan for `(tool, args_sha256)`.
    pub fn issue_approval(
        &self,
        tool: &str,
        args_sha256: &str,
        image_sha256: Option<&str>,
        ttl_secs: i64,
    ) -> Result<String> {
        if let Some((app, bare_tool)) = tool.split_once("::") {
            return self.issue_app_approval(app, bare_tool, args_sha256, image_sha256, ttl_secs);
        }
        let mut inferred_app = String::new();
        if image_sha256.is_none() && tool != "osi_install" {
            let now = now_fixed_utc();
            let conn = self.connect()?;
            let mut stmt = conn
                .prepare(
                    "SELECT DISTINCT app FROM plans
                     WHERE tool = ?1 AND args_sha256 = ?2 AND consumed_at IS NULL AND expires_at > ?3",
                )
                .map_err(db_err)?;
            let apps: Vec<String> = stmt
                .query_map(params![tool, args_sha256, now], |r| r.get(0))
                .map_err(db_err)?
                .filter_map(std::result::Result::ok)
                .collect();
            if apps.len() == 1 {
                inferred_app = apps[0].clone();
            }
        }
        self.issue_app_approval(&inferred_app, tool, args_sha256, image_sha256, ttl_secs)
    }

    /// Atomically consume BOTH a plan and its app-bound single-use approval token in one SQLite transaction.
    /// Neither the plan nor the token is burned if the other check fails.
    pub fn consume_plan_and_approval(
        &self,
        plan_id: &str,
        token: &str,
        app: &str,
        tool: &str,
        args_sha256: &str,
    ) -> Result<()> {
        if plan_id.trim().is_empty() || token.trim().is_empty() || app.trim().is_empty() {
            return Err(OsiError::new(
                ErrorCode::ApprovalRequired,
                "Valid planId and app-scoped single-use approval token required",
            ));
        }
        let token_hash = sha256_hex(token);
        let now = now_fixed_utc();
        let mut conn = self.connect()?;
        let tx = conn.transaction().map_err(db_err)?;
        let plan_changed = tx
            .execute(
                "UPDATE plans
                 SET consumed_at = ?1
                 WHERE plan_id = ?2
                   AND app = ?3
                   AND tool = ?4
                   AND args_sha256 = ?5
                   AND expires_at > ?6
                   AND consumed_at IS NULL",
                params![now, plan_id, app, tool, args_sha256, now],
            )
            .map_err(db_err)?;
        if plan_changed != 1 {
            return Err(OsiError::new(
                ErrorCode::ApprovalRequired,
                "Plan missing, expired, mismatched, or already consumed",
            ));
        }
        let tok_changed = tx
            .execute(
                "UPDATE approvals
                 SET consumed_at = ?1
                 WHERE token_hash = ?2
                   AND app = ?3
                   AND app != ''
                   AND tool = ?4
                   AND args_sha256 = ?5
                   AND image_sha256 IS NULL
                   AND expires_at > ?6
                   AND consumed_at IS NULL",
                params![now, token_hash, app, tool, args_sha256, now],
            )
            .map_err(db_err)?;
        if tok_changed != 1 {
            return Err(OsiError::new(
                ErrorCode::ApprovalRequired,
                "Approval token invalid, expired, mismatched for app/tool, or already consumed",
            ));
        }
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    /// Atomically consume a single-use approval token bound to tool, args_sha256, and optional image_sha256.
    pub fn consume_approval(
        &self,
        token: &str,
        tool: &str,
        args_sha256: &str,
        expected_image_sha256: Option<&str>,
    ) -> Result<()> {
        let (app, bare_tool) = tool.split_once("::").unwrap_or(("", tool));
        self.consume_app_approval(token, app, bare_tool, args_sha256, expected_image_sha256)
    }

    /// Atomically consume a single-use approval token bound to `(app, tool, args_sha256, image_sha256)`.
    pub fn consume_app_approval(
        &self,
        token: &str,
        app: &str,
        tool: &str,
        args_sha256: &str,
        expected_image_sha256: Option<&str>,
    ) -> Result<()> {
        if token.trim().is_empty() {
            return Err(OsiError::new(
                ErrorCode::ApprovalRequired,
                "Single-use approval token required",
            ));
        }
        let token_hash = sha256_hex(token);
        let now = now_fixed_utc();
        let conn = self.connect()?;
        let changed = match expected_image_sha256 {
            Some(img_hash) => conn
                .execute(
                    "UPDATE approvals
                     SET consumed_at = ?1
                     WHERE token_hash = ?2
                       AND app = ?3
                       AND tool = ?4
                       AND args_sha256 = ?5
                       AND image_sha256 = ?6
                       AND expires_at > ?7
                       AND consumed_at IS NULL",
                    params![now, token_hash, app, tool, args_sha256, img_hash, now],
                )
                .map_err(db_err)?,
            None => conn
                .execute(
                    "UPDATE approvals
                     SET consumed_at = ?1
                     WHERE token_hash = ?2
                       AND app = ?3
                       AND tool = ?4
                       AND args_sha256 = ?5
                       AND image_sha256 IS NULL
                       AND expires_at > ?6
                       AND consumed_at IS NULL",
                    params![now, token_hash, app, tool, args_sha256, now],
                )
                .map_err(db_err)?,
        };
        if changed != 1 {
            return Err(OsiError::new(
                ErrorCode::ApprovalRequired,
                "Approval token invalid, expired, mismatched, or already consumed",
            ));
        }
        Ok(())
    }

    pub fn create_job(
        &self,
        app: &str,
        tool: &str,
        args: &Value,
        item_keys: &[String],
        shard_count: usize,
    ) -> Result<JobRecord> {
        let job_id = format!("job_{}", uuid_v7());
        let now = now_fixed_utc();
        let args_json = serde_json::to_string(args)?;
        let shards = shard_count.max(1);
        let total = item_keys.len().max(1) as i64;
        let mut conn = self.connect()?;
        let tx = conn.transaction().map_err(db_err)?;
        tx.execute(
            "INSERT INTO jobs (job_id, app, tool, args_json, status, progress_done, progress_total, pgid, pid, created_at, updated_at, result_uri, error_json)
             VALUES (?1, ?2, ?3, ?4, 'queued', 0, ?5, NULL, NULL, ?6, ?7, NULL, NULL)",
            params![job_id, app, tool, args_json, total, now, now],
        )
        .map_err(db_err)?;

        if item_keys.is_empty() {
            tx.execute(
                "INSERT INTO job_items (job_id, item_index, item_key, shard_index, status, output_sha256, error)
                 VALUES (?1, 0, '__single__', 0, 'queued', NULL, NULL)",
                params![job_id],
            )
            .map_err(db_err)?;
        } else {
            for (idx, key) in item_keys.iter().enumerate() {
                let shard = (idx % shards) as i64;
                tx.execute(
                    "INSERT INTO job_items (job_id, item_index, item_key, shard_index, status, output_sha256, error)
                     VALUES (?1, ?2, ?3, ?4, 'queued', NULL, NULL)",
                    params![job_id, idx as i64, key, shard],
                )
                .map_err(db_err)?;
            }
        }
        tx.commit().map_err(db_err)?;
        self.get_job(&job_id)
    }

    pub fn set_process_ids(&self, job_id: &str, pid: u32, pgid: i32) -> Result<()> {
        let now = now_fixed_utc();
        let conn = self.connect()?;
        conn.execute(
            "UPDATE jobs SET pid = ?1, pgid = ?2, status = 'running', updated_at = ?3 WHERE job_id = ?4",
            params![pid as i64, pgid as i64, now, job_id],
        )
        .map_err(db_err)?;
        Ok(())
    }

    pub fn update_item_status(
        &self,
        job_id: &str,
        item_index: i64,
        status: &str,
        output_sha256: Option<&str>,
        error: Option<&str>,
    ) -> Result<()> {
        let now = now_fixed_utc();
        let mut conn = self.connect()?;
        let tx = conn.transaction().map_err(db_err)?;
        tx.execute(
            "UPDATE job_items SET status = ?1, output_sha256 = ?2, error = ?3
             WHERE job_id = ?4 AND item_index = ?5",
            params![status, output_sha256, error, job_id, item_index],
        )
        .map_err(db_err)?;
        let done: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM job_items WHERE job_id = ?1 AND status IN ('completed', 'qc_flagged', 'failed', 'cancelled')",
                params![job_id],
                |r| r.get(0),
            )
            .map_err(db_err)?;
        tx.execute(
            "UPDATE jobs SET progress_done = ?1, updated_at = ?2 WHERE job_id = ?3",
            params![done, now, job_id],
        )
        .map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    pub fn update_job_status(
        &self,
        job_id: &str,
        status: &str,
        progress_done: Option<i64>,
        result_uri: Option<&str>,
        error_json: Option<&str>,
    ) -> Result<()> {
        let now = now_fixed_utc();
        let conn = self.connect()?;
        if let Some(done) = progress_done {
            conn.execute(
                "UPDATE jobs SET status = ?1, progress_done = ?2, result_uri = ?3, error_json = ?4, updated_at = ?5 WHERE job_id = ?6",
                params![status, done, result_uri, error_json, now, job_id],
            )
            .map_err(db_err)?;
        } else {
            conn.execute(
                "UPDATE jobs SET status = ?1, result_uri = ?2, error_json = ?3, updated_at = ?4 WHERE job_id = ?5",
                params![status, result_uri, error_json, now, job_id],
            )
            .map_err(db_err)?;
        }
        Ok(())
    }

    pub fn checkpoint(&self) -> Result<()> {
        let conn = self.connect()?;
        conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);")
            .map_err(db_err)?;
        Ok(())
    }

    pub fn get_job(&self, job_id: &str) -> Result<JobRecord> {
        let conn = self.connect()?;
        let row = conn
            .query_row(
                "SELECT job_id, app, tool, args_json, status, progress_done, progress_total, pgid, pid, created_at, updated_at, result_uri, error_json
                 FROM jobs WHERE job_id = ?1",
                params![job_id],
                |r| {
                    Ok(JobRecord {
                        job_id: r.get(0)?,
                        app: r.get(1)?,
                        tool: r.get(2)?,
                        args_json: r.get(3)?,
                        status: r.get(4)?,
                        progress_done: r.get(5)?,
                        progress_total: r.get(6)?,
                        pgid: r.get(7)?,
                        pid: r.get(8)?,
                        created_at: r.get(9)?,
                        updated_at: r.get(10)?,
                        result_uri: r.get(11)?,
                        error_json: r.get(12)?,
                    })
                },
            )
            .optional()
            .map_err(db_err)?;
        row.ok_or_else(|| OsiError::new(ErrorCode::NotFound, "Job not found"))
    }

    pub fn get_job_items(&self, job_id: &str) -> Result<Vec<JobItemRecord>> {
        let conn = self.connect()?;
        let mut stmt = conn
            .prepare(
                "SELECT job_id, item_index, item_key, shard_index, status, output_sha256, error
                 FROM job_items WHERE job_id = ?1 ORDER BY item_index ASC",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map(params![job_id], |r| {
                Ok(JobItemRecord {
                    job_id: r.get(0)?,
                    item_index: r.get(1)?,
                    item_key: r.get(2)?,
                    shard_index: r.get(3)?,
                    status: r.get(4)?,
                    output_sha256: r.get(5)?,
                    error: r.get(6)?,
                })
            })
            .map_err(db_err)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(db_err)?);
        }
        Ok(out)
    }

    pub fn list_jobs(&self, limit: usize) -> Result<Vec<JobRecord>> {
        let conn = self.connect()?;
        let mut stmt = conn
            .prepare(
                "SELECT job_id, app, tool, args_json, status, progress_done, progress_total, pgid, pid, created_at, updated_at, result_uri, error_json
                 FROM jobs ORDER BY created_at DESC LIMIT ?1",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map(params![limit.max(1) as i64], |r| {
                Ok(JobRecord {
                    job_id: r.get(0)?,
                    app: r.get(1)?,
                    tool: r.get(2)?,
                    args_json: r.get(3)?,
                    status: r.get(4)?,
                    progress_done: r.get(5)?,
                    progress_total: r.get(6)?,
                    pgid: r.get(7)?,
                    pid: r.get(8)?,
                    created_at: r.get(9)?,
                    updated_at: r.get(10)?,
                    result_uri: r.get(11)?,
                    error_json: r.get(12)?,
                })
            })
            .map_err(db_err)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(db_err)?);
        }
        Ok(out)
    }

    /// Wait up to `wait_seconds` (capped at 40s per MCP timeout budget) for a job to finish.
    pub fn wait_job(&self, job_id: &str, wait_seconds: u64) -> Result<JobRecord> {
        let capped = wait_seconds.min(MAX_WAIT_SECONDS);
        let deadline = Instant::now() + Duration::from_secs(capped);
        loop {
            let job = self.get_job(job_id)?;
            if is_terminal_status(&job.status) || Instant::now() >= deadline {
                return Ok(job);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Spawn a detached worker in its own process group (`setpgid(0, 0)`) and record PID/PGID.
    pub fn spawn_detached_job(&self, job_id: &str, mut cmd: Command) -> Result<Child> {
        cmd.env("OSI_INSIDE_DETACHED_JOB", job_id)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            unsafe {
                cmd.pre_exec(|| {
                    if libc::setpgid(0, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        let child = cmd.spawn().map_err(|_| {
            OsiError::new(ErrorCode::SubprocessError, "Failed to spawn detached job worker")
        })?;
        let pid = child.id();
        let pgid = pid as i32;
        self.set_process_ids(job_id, pid, pgid)?;
        Ok(child)
    }

    /// Terminate the job's entire process group within <= 2 seconds (SIGTERM -> 1.5s grace -> SIGKILL)
    /// and mark the job cancelled without promoting any partial staging outputs.
    pub fn cancel_job(&self, job_id: &str) -> Result<JobRecord> {
        let job = self.get_job(job_id)?;
        if is_terminal_status(&job.status) {
            return Ok(job);
        }
        if let Some(pgid) = job.pgid.filter(|&g| g > 0) {
            kill_process_group(pgid as i32, Duration::from_millis(CANCEL_GRACE_MS));
        } else if let Some(pid) = job.pid.filter(|&p| p > 0) {
            kill_process_group(pid as i32, Duration::from_millis(CANCEL_GRACE_MS));
        }

        let err_payload = json!({
            "schemaVersion": "error.v1",
            "code": "JOB_CANCELLED",
            "executed": true,
            "message": "Job cancelled by operator"
        })
        .to_string();

        let now = now_fixed_utc();
        let mut conn = self.connect()?;
        let tx = conn.transaction().map_err(db_err)?;
        tx.execute(
            "UPDATE jobs SET status = 'cancelled', result_uri = NULL, error_json = ?1, updated_at = ?2 WHERE job_id = ?3",
            params![err_payload, now, job_id],
        )
        .map_err(db_err)?;
        tx.execute(
            "UPDATE job_items SET status = 'cancelled' WHERE job_id = ?1 AND status IN ('queued', 'running')",
            params![job_id],
        )
        .map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        self.get_job(job_id)
    }
}

pub fn is_terminal_status(status: &str) -> bool {
    matches!(
        status,
        "completed" | "qc_flagged" | "failed" | "cancelled"
    )
}

/// Kill an entire process group (`-pgid`) with SIGTERM followed by SIGKILL after `grace`.
pub fn kill_process_group(pgid: i32, grace: Duration) {
    #[cfg(unix)]
    unsafe {
        if pgid <= 0 {
            return;
        }
        let _ = libc::kill(-pgid, libc::SIGTERM);
        let deadline = Instant::now() + grace.min(Duration::from_millis(1600));
        while Instant::now() < deadline {
            if libc::kill(-pgid, 0) != 0 {
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let _ = libc::kill(-pgid, libc::SIGKILL);
        // Brief wait so kernel reaps/terminates within <= 2s bound.
        let kill_deadline = Instant::now() + Duration::from_millis(250);
        while Instant::now() < kill_deadline {
            if libc::kill(-pgid, 0) != 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (pgid, grace);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn atomic_single_use_approvals_and_plans() {
        let dir = tempdir().unwrap();
        let store = JobStore::open(dir.path()).unwrap();

        let args_hash = sha256_hex(b"{}");
        let token = store
            .issue_approval("notion_publish", &args_hash, Some("img123"), 60)
            .unwrap();

        // Wrong tool fails
        assert_eq!(
            store
                .consume_approval(&token, "other_tool", &args_hash, Some("img123"))
                .unwrap_err()
                .code,
            ErrorCode::ApprovalRequired
        );

        // Wrong image hash fails
        assert_eq!(
            store
                .consume_approval(&token, "notion_publish", &args_hash, Some("wrong"))
                .unwrap_err()
                .code,
            ErrorCode::ApprovalRequired
        );

        // Image-scoped token cannot be consumed as an unscoped (None) approval
        assert_eq!(
            store
                .consume_approval(&token, "notion_publish", &args_hash, None)
                .unwrap_err()
                .code,
            ErrorCode::ApprovalRequired
        );

        // First valid consumption succeeds
        store
            .consume_approval(&token, "notion_publish", &args_hash, Some("img123"))
            .unwrap();

        // Replay fails atomically
        assert_eq!(
            store
                .consume_approval(&token, "notion_publish", &args_hash, Some("img123"))
                .unwrap_err()
                .code,
            ErrorCode::ApprovalRequired
        );

        // Plan create + single-use consume
        let plan = store
            .create_plan("flowcyto", "gate", &args_hash, &json!({"diff": []}), 60)
            .unwrap();
        store
            .consume_plan(&plan.plan_id, "flowcyto", "gate", &args_hash)
            .unwrap();
        assert_eq!(
            store
                .consume_plan(&plan.plan_id, "flowcyto", "gate", &args_hash)
                .unwrap_err()
                .code,
            ErrorCode::ApprovalRequired
        );
    }

    #[test]
    fn input_handles_and_sharded_jobs() {
        let dir = tempdir().unwrap();
        let store = JobStore::open(dir.path()).unwrap();

        let handle = store
            .register_input(dir.path(), &json!({"totalFiles": 4}), 60)
            .unwrap();
        let resolved = store.resolve_input(&handle.input_id).unwrap();
        assert_eq!(resolved.payload["totalFiles"], 4);
        assert_eq!(
            store.resolve_input("in_missing").unwrap_err().code,
            ErrorCode::NoActiveFallback
        );

        let items = vec![
            "a.tif".into(),
            "b.tif".into(),
            "c.tif".into(),
            "d.tif".into(),
        ];
        let job = store
            .create_job("pixelogy", "quantify", &json!({"umPerPx": 0.5}), &items, 2)
            .unwrap();
        let db_items = store.get_job_items(&job.job_id).unwrap();
        assert_eq!(db_items.len(), 4);
        assert_eq!(db_items[0].shard_index, 0);
        assert_eq!(db_items[1].shard_index, 1);
        assert_eq!(db_items[2].shard_index, 0);
        assert_eq!(db_items[3].shard_index, 1);

        store
            .update_item_status(&job.job_id, 0, "completed", Some(&sha256_hex(b"ok")), None)
            .unwrap();
        let updated = store.get_job(&job.job_id).unwrap();
        assert_eq!(updated.progress_done, 1);
        assert_eq!(updated.progress_total, 4);
        store.checkpoint().unwrap();
    }

    #[test]
    fn cancels_process_group_tree_within_two_seconds() {
        let dir = tempdir().unwrap();
        let store = JobStore::open(dir.path()).unwrap();
        let job = store
            .create_job("pixelogy", "quantify", &json!({}), &[], 1)
            .unwrap();

        let mut cmd = Command::new("sh");
        // Spawn a subshell + child sleep that ignores SIGTERM to test SIGKILL escalation <= 2s
        cmd.arg("-c").arg("trap '' TERM; sleep 30 & wait");
        let mut child = store.spawn_detached_job(&job.job_id, cmd).unwrap();

        let started = Instant::now();
        let cancelled = store.cancel_job(&job.job_id).unwrap();
        let elapsed = started.elapsed();

        assert_eq!(cancelled.status, "cancelled");
        assert!(cancelled.result_uri.is_none());
        assert!(
            elapsed <= Duration::from_secs(2),
            "cancel took {:?} (> 2s)",
            elapsed
        );
        let _ = child.wait();
    }
}
