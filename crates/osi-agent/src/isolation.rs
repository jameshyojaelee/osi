//! Dual isolation engine for parallel Mission Control threads:
//! - `VaultRun`: isolated `Runs/<runId>/` directory inside the Study Vault with immutable
//!   read-only references to raw multi-GB imaging/cytometry inputs (never copying raw data).
//! - `GitWorktree`: isolated git worktree under `<osi_home>/worktrees/<project>/<threadId>`
//!   for parallel computational bioinformatics pipelines (Python/R/Nextflow/Snakemake).

use osi_core::canonical::{now_iso, uuid_v7};
use osi_core::vault::Vault;
use osi_core::{ErrorCode, OsiError, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationKind {
    VaultShared,
    VaultRun,
    GitWorktree,
}

impl IsolationKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::VaultShared => "vault_shared",
            Self::VaultRun => "vault_run",
            Self::GitWorktree => "git_worktree",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "vault_run" => Self::VaultRun,
            "git_worktree" => Self::GitWorktree,
            _ => Self::VaultShared,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IsolationHandle {
    pub kind: IsolationKind,
    pub path: PathBuf,
    pub run_id: Option<String>,
    pub branch: Option<String>,
    pub repo_root: Option<PathBuf>,
}

fn validate_slug(raw: &str, label: &'static str) -> Result<String> {
    let clean = raw.trim();
    let valid = !clean.is_empty()
        && clean.len() <= 80
        && !clean.starts_with('.')
        && !clean.starts_with('-')
        && clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    if !valid {
        return Err(OsiError::new(ErrorCode::InvalidArgument, label));
    }
    Ok(clean.to_owned())
}

fn validate_git_ref(raw: &str) -> Result<String> {
    let clean = raw.trim();
    if clean.is_empty()
        || clean.len() > 128
        || clean.starts_with('-')
        || clean.contains("..")
        || clean.contains(['\\', '\0', ' ', '\t', '\n', '\r'])
        || !clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
    {
        return Err(OsiError::invalid("Invalid git base ref"));
    }
    Ok(clean.to_owned())
}

fn reject_symlink_ancestors(path: &Path) -> Result<()> {
    let mut cur = Some(path);
    for _ in 0..4 {
        let Some(p) = cur else { break };
        if let Ok(m) = fs::symlink_metadata(p) {
            if m.file_type().is_symlink() {
                return Err(OsiError::new(
                    ErrorCode::PathTraversal,
                    "Isolation directory or ancestor must not be a symlink",
                ));
            }
        }
        cur = p.parent();
    }
    Ok(())
}

/// Allocate an isolated `Runs/<run_id>/` output directory inside the Study Vault referencing raw
/// input paths read-only (zero duplication of multi-GB microscopy/cytometry data).
pub fn prepare_vault_run_isolation(
    vault: &Vault,
    thread_id: &str,
    raw_refs: &[String],
) -> Result<IsolationHandle> {
    let safe_tid = validate_slug(thread_id, "Invalid thread ID for VaultRun isolation")?;
    let run_id = format!("run_{}", uuid_v7());
    let manifest_rel = format!("Runs/{run_id}/isolation-manifest.json");
    let manifest = json!({
        "schemaVersion": "osi.isolation-run/1",
        "runId": run_id,
        "threadId": safe_tid,
        "createdAtIso": now_iso(),
        "readOnlyRawInputs": raw_refs,
        "copyRawData": false,
    });
    let manifest_path = vault.write_atomic(&manifest_rel, &serde_json::to_vec_pretty(&manifest)?)?;
    let run_dir = manifest_path
        .parent()
        .ok_or_else(|| OsiError::new(ErrorCode::PathTraversal, "Run directory unavailable"))?
        .to_path_buf();
    Ok(IsolationHandle {
        kind: IsolationKind::VaultRun,
        path: run_dir,
        run_id: Some(run_id),
        branch: None,
        repo_root: None,
    })
}

/// Allocate an isolated Git worktree under `<osi_home>/worktrees/<project>/<thread_id>`.
pub fn prepare_git_worktree_isolation(
    osi_home: &Path,
    project_id: &str,
    thread_id: &str,
    repo_root: &Path,
    base_ref: Option<&str>,
) -> Result<IsolationHandle> {
    let safe_proj = validate_slug(project_id, "Invalid project ID for git worktree")?;
    let safe_tid = validate_slug(thread_id, "Invalid thread ID for git worktree")?;
    let canon_repo = fs::canonicalize(repo_root).map_err(|_| {
        OsiError::new(ErrorCode::NotFound, "Git repository path does not exist")
    })?;
    if !canon_repo.join(".git").exists() {
        return Err(OsiError::invalid(
            "Target workspace is not a Git repository (missing .git)",
        ));
    }

    let base = validate_git_ref(base_ref.unwrap_or("HEAD"))?;
    let worktrees_base = osi_home.join("worktrees").join(&safe_proj);
    reject_symlink_ancestors(&worktrees_base)?;
    fs::create_dir_all(&worktrees_base)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&worktrees_base, fs::Permissions::from_mode(0o700));
    }

    let dest = worktrees_base.join(&safe_tid);
    if dest.exists() {
        return Err(OsiError::invalid(
            "Worktree destination already exists for this thread",
        ));
    }
    let branch = format!("osi/{safe_tid}");

    let out = Command::new("git")
        .arg("-C")
        .arg(&canon_repo)
        .args(["worktree", "add", "-b", &branch])
        .arg(&dest)
        .arg(&base)
        .output()
        .map_err(|_| OsiError::new(ErrorCode::SubprocessError, "Failed to run git worktree add"))?;

    if !out.status.success() {
        return Err(OsiError::new(
            ErrorCode::SubprocessError,
            "git worktree add failed",
        ));
    }

    Ok(IsolationHandle {
        kind: IsolationKind::GitWorktree,
        path: dest,
        run_id: None,
        branch: Some(branch),
        repo_root: Some(canon_repo),
    })
}

/// Tear down a Git worktree created under `<osi_home>/worktrees/`. Refuses paths outside `<osi_home>/worktrees`.
pub fn cleanup_git_worktree(osi_home: &Path, worktree_path: &Path) -> Result<()> {
    let allowed_root = osi_home.join("worktrees");
    if !allowed_root.is_dir() {
        return Ok(());
    }
    let canon_root = fs::canonicalize(&allowed_root)?;
    let canon_wt = match fs::canonicalize(worktree_path) {
        Ok(p) => p,
        Err(_) => return Ok(()),
    };
    if !canon_wt.starts_with(&canon_root) || canon_wt == canon_root {
        return Err(OsiError::new(
            ErrorCode::PathTraversal,
            "Refusing to remove worktree outside ~/.osi/worktrees",
        ));
    }

    // Attempt clean `git worktree remove --force` first, falling back to directory removal.
    let _ = Command::new("git")
        .arg("-C")
        .arg(&canon_wt)
        .args(["worktree", "remove", "--force"])
        .arg(&canon_wt)
        .output();
    if canon_wt.exists() {
        fs::remove_dir_all(&canon_wt)?;
    }
    Ok(())
}
