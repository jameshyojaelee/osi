pub use crate::envelope::StudyState;
use crate::{
    OsiError, Result,
    canonical::{canonical_json, canonical_sha256, now_iso, uuid_v7, valid_sha},
    vault::{
        Vault, atomic_write, open_append_nofollow, open_lock_nofollow, open_write_nofollow,
        read_regular_nofollow, reject_link,
    },
};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

const MAX_LEDGER_BYTES: u64 = 128 * 1024 * 1024;
const MAX_HEAD_BYTES: u64 = 1024;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AttemptStatus {
    Ok,
    Flagged,
    Refused,
    Error,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Attempt {
    pub run_id: String,
    pub app: String,
    pub tool: String,
    pub args_sha256: String,
    pub input_sha256s: Vec<String>,
    pub output_sha256s: Vec<String>,
    pub study_state: StudyState,
    pub status: AttemptStatus,
}
impl Attempt {
    pub fn new(app: &str, tool: &str, args: &Value, status: AttemptStatus) -> Result<Self> {
        Ok(Self {
            run_id: uuid_v7(),
            app: app.into(),
            tool: tool.into(),
            args_sha256: canonical_sha256(args)?,
            input_sha256s: vec![],
            output_sha256s: vec![],
            study_state: StudyState::default(),
            status,
        })
    }
    fn validate(&self) -> Result<()> {
        if self.run_id.is_empty()
            || self.app.is_empty()
            || self.tool.is_empty()
            || !valid_sha(&self.args_sha256)
            || !self
                .input_sha256s
                .iter()
                .chain(&self.output_sha256s)
                .all(|s| valid_sha(s))
        {
            return Err(invalid());
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LedgerEntry {
    pub seq: u64,
    pub timestamp_iso: String,
    #[serde(flatten)]
    pub attempt: Attempt,
    pub prev_hash: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub entry_hash: String,
}
impl LedgerEntry {
    fn digest(&self) -> Result<String> {
        let mut unsigned = self.clone();
        unsigned.entry_hash.clear();
        canonical_sha256(&unsigned)
    }
}
#[derive(Debug, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MethodsSummary {
    pub attempts: usize,
    pub executed_analyses: usize,
    pub flagged: usize,
    pub refused: usize,
    pub errors: usize,
}
fn invalid() -> OsiError {
    OsiError::invalid("Attempt ledger integrity check failed")
}
fn previous(entries: &[LedgerEntry]) -> String {
    entries
        .last()
        .map(|e| e.entry_hash.clone())
        .unwrap_or_else(|| "0".repeat(64))
}

#[derive(Clone, Debug)]
pub struct Ledger {
    root: PathBuf,
}
impl Ledger {
    /// Pass the vault/project directory containing Ledger/.
    pub fn new(root: impl AsRef<Path>) -> Self {
        Self {
            root: root.as_ref().into(),
        }
    }
    fn locked<T>(&self, action: impl FnOnce(&Path) -> Result<T>) -> Result<T> {
        let dir = Vault::new(&self.root)?.resolve_for_write("Ledger")?;
        reject_link(&dir)?;
        fs::create_dir_all(&dir)?;
        reject_link(&dir)?;
        let path = dir.join(".attempts.lock");
        let guard = open_lock_nofollow(&path)?;
        FileExt::lock_exclusive(&guard)?;
        let result = action(&dir);
        let _ = FileExt::unlock(&guard);
        result
    }
    pub fn append(&self, attempt: &Attempt) -> Result<LedgerEntry> {
        attempt.validate()?;
        self.locked(|dir| {
            let entries = read_verified(dir, true)?;
            let mut entry = LedgerEntry {
                seq: entries.len() as u64 + 1,
                timestamp_iso: now_iso(),
                attempt: attempt.clone(),
                prev_hash: previous(&entries),
                entry_hash: String::new(),
            };
            entry.entry_hash = entry.digest()?;
            let mut line = canonical_json(&entry)?;
            line.push('\n');
            let mut f = open_append_nofollow(&dir.join("attempts.jsonl"))?;
            f.write_all(line.as_bytes())?;
            f.sync_all()?;
            // This separate checkpoint also detects deletion of a previously synced suffix.
            atomic_write(
                &dir.join(".attempts.head"),
                format!("{} {}", entry.seq, entry.entry_hash).as_bytes(),
            )?;
            Ok(entry)
        })
    }
    pub fn verify_chain(&self) -> Result<Vec<LedgerEntry>> {
        self.locked(|dir| read_verified(dir, false))
    }
    /// Verify ledger chain integrity before executing a tool, recovering at most a single torn
    /// non-newline-terminated trailing write from a prior power loss while still failing closed on
    /// `.attempts.head` deletion, line truncation, hash/JSON tampering, or suffix forgery.
    pub fn recover_and_verify_chain(&self) -> Result<Vec<LedgerEntry>> {
        self.locked(|dir| read_verified(dir, true))
    }
    pub fn generate_methods_summary(&self) -> Result<MethodsSummary> {
        let entries = self.verify_chain()?;
        let mut summary = MethodsSummary {
            attempts: entries.len(),
            ..Default::default()
        };
        for e in entries {
            match e.attempt.status {
                AttemptStatus::Ok => summary.executed_analyses += 1,
                AttemptStatus::Flagged => {
                    summary.executed_analyses += 1;
                    summary.flagged += 1
                }
                AttemptStatus::Refused => summary.refused += 1,
                AttemptStatus::Error => summary.errors += 1,
            }
        }
        Ok(summary)
    }
}
fn read_verified(dir: &Path, recover: bool) -> Result<Vec<LedgerEntry>> {
    let path = dir.join("attempts.jsonl");
    let head = dir.join(".attempts.head");
    let attempts_opt = read_regular_nofollow(&path, MAX_LEDGER_BYTES)?;
    let head_opt = read_regular_nofollow(&head, MAX_HEAD_BYTES)?;

    let Some(bytes) = attempts_opt else {
        if head_opt.is_some() {
            return Err(invalid());
        }
        return Ok(Vec::new());
    };

    let n = bytes.iter().rposition(|&x| x == b'\n').map_or(0, |i| i + 1);
    let mut entries = Vec::new();
    for line in bytes[..n].split_inclusive(|&x| x == b'\n') {
        let raw = &line[..line.len() - 1];
        let entry: LedgerEntry = serde_json::from_slice(raw).map_err(|_| invalid())?;
        entry.attempt.validate()?;
        if entry.seq != entries.len() as u64 + 1
            || entry.prev_hash != previous(&entries)
            || OffsetDateTime::parse(&entry.timestamp_iso, &Rfc3339).is_err()
            || entry.entry_hash != entry.digest()?
            || canonical_json(&entry)?.as_bytes() != raw
        {
            return Err(invalid());
        }
        entries.push(entry);
    }

    match head_opt {
        Some(head_bytes) => {
            let checkpoint = std::str::from_utf8(&head_bytes)
                .map_err(|_| invalid())?
                .trim_end_matches(['\r', '\n']);
            let (seq, hash) = checkpoint.split_once(' ').ok_or_else(invalid)?;
            let head_count = seq.parse::<usize>().map_err(|_| invalid())?;
            if head_count == 0 || !valid_sha(hash) {
                return Err(invalid());
            }
            // Enforce exact count == head_count so neither tail deletion nor `.attempts.head`
            // rollback + forged suffix can pass undetected.
            if entries.len() != head_count || entries[head_count - 1].entry_hash != hash {
                return Err(invalid());
            }
        }
        None => {
            // Whenever attempts.jsonl exists on disk (except a torn 0-complete-line first write
            // currently being recovered), `.attempts.head` MUST exist. Deleting `.attempts.head`
            // on a populated ledger (or emptying attempts.jsonl without `.attempts.head`) fails closed.
            if !entries.is_empty() || !(recover && n != bytes.len()) {
                return Err(invalid());
            }
        }
    }

    if n != bytes.len() {
        if !recover {
            return Err(invalid());
        }
        let log = dir.join(".partial_recovery.log");
        let mut recovery = open_append_nofollow(&log)?;
        recovery.write_all(&bytes[n..])?;
        recovery.write_all(b"\n")?;
        recovery.sync_all()?;
        let f = open_write_nofollow(&path)?;
        f.set_len(n as u64)?;
        f.sync_all()?;
    }
    Ok(entries)
}
pub fn verify_chain(root: impl AsRef<Path>) -> Result<Vec<LedgerEntry>> {
    Ledger::new(root).verify_chain()
}
pub fn generate_methods_summary(root: impl AsRef<Path>) -> Result<MethodsSummary> {
    Ledger::new(root).generate_methods_summary()
}
