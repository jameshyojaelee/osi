//! Remote HPC / Slurm Environment Manager (`~/.osi/hpc-environments.json` + SQLite `remote_jobs`).
//!
//! Security & scientific invariants:
//! - Hard-blocked whenever `StrictOffline` is active (SSH is network egress).
//! - Strict validation of SSH aliases, partitions, accounts, remote paths, and Slurm job IDs
//!   (no flag injection or shell interpolation; uses `ssh -o BatchMode=yes -- <alias>`).
//! - Mandatory pre-flight `slurm_submit` resource approval before `sbatch` runs.
//! - Pulled outputs always enter the local Study Vault blinded (`blinded: true`) and uncalibrated
//!   (`calibration.status = "refused", umPerPx = null`), with an entry recorded in `Ledger/attempts.jsonl`.

use crate::approvals::ApprovalBroker;
use crate::providers::AcpCommandSpec;
use osi_core::canonical::{canonical_sha256, now_iso, sha256_hex, uuid_v7};
use osi_core::ledger::{Attempt, AttemptStatus, Ledger};
use osi_core::recipe::{Compiled, Packs, Target as RecipeTarget, parse_recipe};
use osi_core::vault::Vault;
use osi_core::{ErrorCode, OsiError, Result};
use osi_supervisor::PackCatalog;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::process::Command;

const APPROVAL_TIMEOUT: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HpcEnvironment {
    pub id: String,
    pub name: String,
    pub ssh_alias: String,
    pub remote_scratch_root: String,
    pub default_partition: Option<String>,
    pub default_account: Option<String>,
    pub remote_osi_bin: String,
    pub remote_acp_cmd: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteJobRecord {
    pub remote_job_id: String,
    pub environment_id: String,
    pub thread_id: Option<String>,
    pub project_id: String,
    pub slurm_job_id: String,
    pub status: String,
    pub remote_work_dir: String,
    pub resources_summary: Value,
    pub last_log_tail: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlurmSubmitPlan {
    pub environment_id: String,
    pub ssh_alias: String,
    pub remote_work_dir: String,
    pub partition: Option<String>,
    pub account: Option<String>,
    pub step_count: usize,
    pub max_cpus: u32,
    pub max_mem_gb: f64,
    pub max_time_min: u32,
    pub omitted_desktop_steps: Vec<String>,
    pub warnings: Vec<String>,
    pub compiled_files: BTreeMap<String, String>,
    pub script_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlindedPullReceipt {
    pub run_id: String,
    pub project_id: String,
    pub remote_job_id: String,
    pub local_dir: String,
    pub contact_sheet_path: String,
    pub file_count: usize,
    pub blinded: bool,
    pub calibrated: bool,
}

#[derive(Debug, Clone)]
pub struct SshExecOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Pluggable SSH transport so unit tests exercise full Slurm submit/poll/cancel/pull cleanly.
pub trait SshTransport: Send + Sync {
    fn exec(
        &self,
        ssh_alias: &str,
        remote_command: &str,
    ) -> impl Future<Output = Result<SshExecOutput>> + Send;

    fn upload_text_files(
        &self,
        ssh_alias: &str,
        remote_dir: &str,
        files: &BTreeMap<String, String>,
    ) -> impl Future<Output = Result<()>> + Send;

    fn download_directory_files(
        &self,
        ssh_alias: &str,
        remote_dir: &str,
    ) -> impl Future<Output = Result<BTreeMap<String, Vec<u8>>>> + Send;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemSshTransport;

fn posix_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}

impl SshTransport for SystemSshTransport {
    async fn exec(&self, ssh_alias: &str, remote_command: &str) -> Result<SshExecOutput> {
        validate_ssh_alias(ssh_alias)?;
        let out = Command::new("ssh")
            .args([
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=15",
                "-o",
                "StrictHostKeyChecking=accept-new",
                "--",
                ssh_alias,
                remote_command,
            ])
            .output()
            .await
            .map_err(|_| OsiError::new(ErrorCode::SubprocessError, "Failed to invoke ssh"))?;
        Ok(SshExecOutput {
            exit_code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }

    async fn upload_text_files(
        &self,
        ssh_alias: &str,
        remote_dir: &str,
        files: &BTreeMap<String, String>,
    ) -> Result<()> {
        validate_ssh_alias(ssh_alias)?;
        validate_remote_path(remote_dir)?;
        self.exec(ssh_alias, &format!("mkdir -p {}", posix_quote(remote_dir)))
            .await?;
        for (rel, body) in files {
            validate_rel_script_path(rel)?;
            let target = format!("{remote_dir}/{rel}");
            if let Some(parent) = Path::new(&target).parent().and_then(Path::to_str) {
                self.exec(ssh_alias, &format!("mkdir -p {}", posix_quote(parent)))
                    .await?;
            }
            let mut child = Command::new("ssh")
                .args([
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "ConnectTimeout=15",
                    "--",
                    ssh_alias,
                    &format!("cat > {}", posix_quote(&target)),
                ])
                .stdin(std::process::Stdio::piped())
                .spawn()
                .map_err(|_| OsiError::new(ErrorCode::SubprocessError, "Failed to upload file via ssh"))?;
            if let Some(mut stdin) = child.stdin.take() {
                use tokio::io::AsyncWriteExt;
                stdin.write_all(body.as_bytes()).await?;
                stdin.flush().await?;
            }
            let status = child.wait().await?;
            if !status.success() {
                return Err(OsiError::new(
                    ErrorCode::SubprocessError,
                    "Remote script upload over ssh failed",
                ));
            }
        }
        Ok(())
    }

    async fn download_directory_files(
        &self,
        ssh_alias: &str,
        remote_dir: &str,
    ) -> Result<BTreeMap<String, Vec<u8>>> {
        validate_ssh_alias(ssh_alias)?;
        validate_remote_path(remote_dir)?;
        let listed = self
            .exec(
                ssh_alias,
                &format!(
                    "cd {} && find . -maxdepth 3 -type f -printf '%P\\n' 2>/dev/null || find . -maxdepth 3 -type f | sed 's|^\\./||'",
                    posix_quote(remote_dir)
                ),
            )
            .await?;
        if listed.exit_code != 0 {
            return Err(OsiError::new(
                ErrorCode::SubprocessError,
                "Failed to list remote HPC output directory",
            ));
        }
        let mut out = BTreeMap::new();
        for rel in listed.stdout.lines().take(200) {
            let clean = rel.trim();
            if clean.is_empty() || clean.contains("..") || clean.starts_with('/') {
                continue;
            }
            let full = format!("{remote_dir}/{clean}");
            let fetched = Command::new("ssh")
                .args([
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "ConnectTimeout=15",
                    "--",
                    ssh_alias,
                    &format!("cat {}", posix_quote(&full)),
                ])
                .output()
                .await
                .map_err(|_| OsiError::new(ErrorCode::SubprocessError, "Failed to pull output file"))?;
            if fetched.status.success() && fetched.stdout.len() <= 25 * 1024 * 1024 {
                out.insert(clean.to_owned(), fetched.stdout);
            }
        }
        Ok(out)
    }
}

pub fn validate_ssh_alias(raw: &str) -> Result<()> {
    let s = raw.trim();
    if s.is_empty()
        || s.len() > 128
        || s.starts_with('-')
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'))
    {
        return Err(OsiError::invalid(
            "Invalid SSH alias (must start with alphanumeric and contain only A-Z, a-z, 0-9, ., _, -, @)",
        ));
    }
    Ok(())
}

pub fn validate_remote_path(raw: &str) -> Result<()> {
    let s = raw.trim();
    if s.is_empty()
        || s.len() > 512
        || !s.starts_with('/')
        || s.contains("..")
        || s.bytes().any(|b| b.is_ascii_control() || matches!(b, b';' | b'|' | b'&' | b'$' | b'`' | b'\'' | b'"' | b' '))
    {
        return Err(OsiError::new(
            ErrorCode::PathTraversal,
            "Invalid remote HPC path (must be an absolute POSIX path without spaces or shell metacharacters)",
        ));
    }
    Ok(())
}

fn validate_rel_script_path(rel: &str) -> Result<()> {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.contains("..")
        || rel.contains('\\')
        || rel.bytes().any(|b| b.is_ascii_control() || b == b' ')
    {
        return Err(OsiError::new(
            ErrorCode::PathTraversal,
            "Invalid compiled recipe script path",
        ));
    }
    Ok(())
}

pub fn validate_slurm_job_id(raw: &str) -> Result<String> {
    let clean = raw.trim();
    if clean.is_empty()
        || clean.len() > 32
        || !clean
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'_' | b'.'))
    {
        return Err(OsiError::invalid("Invalid Slurm job ID"));
    }
    Ok(clean.to_owned())
}

pub fn validate_environment(env: &HpcEnvironment) -> Result<()> {
    let id_ok = !env.id.is_empty()
        && env.id.len() <= 64
        && !env.id.starts_with('-')
        && env
            .id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    if !id_ok {
        return Err(OsiError::invalid("Invalid HPC environment ID"));
    }
    validate_ssh_alias(&env.ssh_alias)?;
    validate_remote_path(&env.remote_scratch_root)?;
    if let Some(p) = env.default_partition.as_deref() {
        if !p.is_empty()
            && !p
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(OsiError::invalid("Invalid Slurm partition name"));
        }
    }
    if let Some(a) = env.default_account.as_deref() {
        if !a.is_empty()
            && !a
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(OsiError::invalid("Invalid Slurm account name"));
        }
    }
    Ok(())
}

fn registry_path(osi_home: &Path) -> PathBuf {
    osi_home.join("hpc-environments.json")
}

pub fn load_environments(osi_home: &Path) -> Result<Vec<HpcEnvironment>> {
    let path = registry_path(osi_home);
    let Some(bytes) = osi_core::vault::read_regular_nofollow(&path, 1024 * 1024)? else {
        return Ok(Vec::new());
    };
    let list: Vec<HpcEnvironment> = serde_json::from_slice(&bytes)?;
    Ok(list)
}

pub fn save_environment(osi_home: &Path, env: HpcEnvironment) -> Result<Vec<HpcEnvironment>> {
    validate_environment(&env)?;
    fs::create_dir_all(osi_home)?;
    let mut list = load_environments(osi_home)?;
    if let Some(slot) = list.iter_mut().find(|e| e.id == env.id) {
        *slot = env;
    } else {
        list.push(env);
    }
    list.sort_by(|a, b| a.id.cmp(&b.id));
    write_private_json(&registry_path(osi_home), &list)?;
    Ok(list)
}

pub fn delete_environment(osi_home: &Path, env_id: &str) -> Result<Vec<HpcEnvironment>> {
    let mut list = load_environments(osi_home)?;
    list.retain(|e| e.id != env_id);
    write_private_json(&registry_path(osi_home), &list)?;
    Ok(list)
}

fn write_private_json<T: Serialize>(path: &Path, val: &T) -> Result<()> {
    if let Ok(m) = fs::symlink_metadata(path) {
        if m.file_type().is_symlink() {
            return Err(OsiError::new(
                ErrorCode::PathTraversal,
                "Refusing to overwrite symlinked config",
            ));
        }
    }
    let parent = path
        .parent()
        .ok_or_else(|| OsiError::new(ErrorCode::PathTraversal, "Missing parent directory"))?;
    fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(".tmp-{}.json", uuid_v7()));
    let bytes = serde_json::to_vec_pretty(val)?;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    use std::io::Write;
    let mut f = opts.open(&tmp)?;
    f.write_all(&bytes)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Build an `AcpCommandSpec` running an ACP coding agent on a linked HPC host over SSH stdio.
pub fn build_remote_acp_spec(
    env: &HpcEnvironment,
    remote_workdir: &str,
    strict_offline: bool,
) -> Result<AcpCommandSpec> {
    if strict_offline {
        return Err(OsiError::new(
            ErrorCode::StrictOfflineBlocked,
            "Strict Offline Mode blocks remote SSH/HPC ACP sessions",
        ));
    }
    validate_environment(env)?;
    validate_remote_path(remote_workdir)?;
    let acp_cmd = env
        .remote_acp_cmd
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            OsiError::invalid("Linked HPC environment does not configure remoteAcpCmd")
        })?;
    if acp_cmd
        .bytes()
        .any(|b| b.is_ascii_control() || matches!(b, b';' | b'|' | b'&' | b'`' | b'$'))
    {
        return Err(OsiError::invalid("Unsafe characters in remoteAcpCmd"));
    }
    Ok(AcpCommandSpec {
        program: PathBuf::from("ssh"),
        args: vec![
            "-o".into(),
            "BatchMode=yes".into(),
            "-o".into(),
            "ConnectTimeout=15".into(),
            "--".into(),
            env.ssh_alias.clone(),
            format!("cd {} && {acp_cmd}", posix_quote(remote_workdir)),
        ],
    })
}

/// Compile `osi.yaml` into SLURM scripts and build a pre-flight resource plan for human approval.
pub fn plan_slurm_recipe_submission(
    env: &HpcEnvironment,
    vault: &Vault,
    repo_root: &Path,
    osi_home: &Path,
    recipe_yaml: &str,
    strict_offline: bool,
) -> Result<SlurmSubmitPlan> {
    if strict_offline {
        return Err(OsiError::new(
            ErrorCode::StrictOfflineBlocked,
            "Strict Offline Mode blocks remote Slurm submission",
        ));
    }
    validate_environment(env)?;
    let catalog = PackCatalog::load_with_osi_home(repo_root, Some(osi_home))?;
    let packs: Packs = catalog
        .iter()
        .map(|(slug, loaded)| (slug.clone(), loaded.manifest.clone()))
        .collect();
    let recipe = parse_recipe(recipe_yaml)?;
    let compiled: Compiled = recipe.compile(RecipeTarget::Slurm, &packs, vault)?;

    let mut max_cpus = 1u32;
    let mut max_mem_gb = 4.0f64;
    let mut max_time_min = 30u32;
    for step in &recipe.steps {
        if let Some(c) = step.resources.cpus {
            max_cpus = max_cpus.max(c);
        }
        if let Some(m) = step.resources.mem_gb {
            max_mem_gb = max_mem_gb.max(m);
        }
        if let Some(t) = step.resources.time_min {
            max_time_min = max_time_min.max(t);
        }
    }

    let job_tag = format!("osi-{}", uuid_v7());
    let remote_work_dir = format!("{}/{}", env.remote_scratch_root.trim_end_matches('/'), job_tag);
    let script_sha256 = canonical_sha256(&json!({
        "env": env.id,
        "remoteWorkDir": remote_work_dir,
        "files": compiled.files,
    }))?;

    Ok(SlurmSubmitPlan {
        environment_id: env.id.clone(),
        ssh_alias: env.ssh_alias.clone(),
        remote_work_dir,
        partition: env.default_partition.clone(),
        account: env.default_account.clone(),
        step_count: recipe.steps.len(),
        max_cpus,
        max_mem_gb,
        max_time_min,
        omitted_desktop_steps: compiled.omitted,
        warnings: compiled.warnings,
        compiled_files: compiled.files,
        script_sha256,
    })
}

/// Request explicit human approval (`slurm_submit`) and, once approved, upload scripts and invoke `sbatch`.
pub async fn approve_and_submit_slurm<T: SshTransport>(
    transport: &T,
    approvals: &ApprovalBroker,
    thread_id: &str,
    project_id: &str,
    plan: &SlurmSubmitPlan,
    recipe_yaml: &str,
    strict_offline: bool,
) -> Result<RemoteJobRecord> {
    if strict_offline {
        return Err(OsiError::new(
            ErrorCode::StrictOfflineBlocked,
            "Strict Offline Mode blocks remote Slurm submission",
        ));
    }

    let summary = format!(
        "Submit Slurm recipe to {} ({} steps, up to {} CPUs / {:.1} GB RAM / {} min)",
        plan.ssh_alias, plan.step_count, plan.max_cpus, plan.max_mem_gb, plan.max_time_min
    );
    let payload = json!({
        "environmentId": plan.environment_id,
        "sshAlias": plan.ssh_alias,
        "remoteWorkDir": plan.remote_work_dir,
        "partition": plan.partition,
        "account": plan.account,
        "stepCount": plan.step_count,
        "maxCpus": plan.max_cpus,
        "maxMemGb": plan.max_mem_gb,
        "maxTimeMin": plan.max_time_min,
        "scriptSha256": plan.script_sha256,
        "omittedDesktopSteps": plan.omitted_desktop_steps,
    });

    let (_rec, decision) = approvals
        .request_and_wait(thread_id, "slurm_submit", &summary, &payload, APPROVAL_TIMEOUT)
        .await?;
    if !decision.approved {
        return Err(OsiError::new(
            ErrorCode::ApprovalRequired,
            "Human denied Slurm resource submission",
        ));
    }

    let mut upload_files = plan.compiled_files.clone();
    upload_files.insert("osi.yaml".into(), recipe_yaml.to_owned());
    transport
        .upload_text_files(&plan.ssh_alias, &plan.remote_work_dir, &upload_files)
        .await?;

    let submit_cmd = if upload_files.contains_key("compiled/submit.sh") {
        format!(
            "cd {} && bash compiled/submit.sh",
            posix_quote(&plan.remote_work_dir)
        )
    } else {
        let first_sbatch = upload_files
            .keys()
            .find(|k| k.ends_with(".sbatch"))
            .ok_or_else(|| OsiError::invalid("Compiled recipe produced no .sbatch script"))?;
        format!(
            "cd {} && sbatch --parsable {}",
            posix_quote(&plan.remote_work_dir),
            posix_quote(first_sbatch)
        )
    };

    let out = transport.exec(&plan.ssh_alias, &submit_cmd).await?;
    if out.exit_code != 0 {
        return Err(OsiError::new(
            ErrorCode::SubprocessError,
            "Slurm submission command exited with non-zero status",
        ));
    }

    let slurm_job_id = extract_slurm_job_id(&out.stdout)?;
    let now = now_iso();
    Ok(RemoteJobRecord {
        remote_job_id: format!("rjob_{}", uuid_v7()),
        environment_id: plan.environment_id.clone(),
        thread_id: Some(thread_id.to_owned()),
        project_id: project_id.to_owned(),
        slurm_job_id,
        status: "SUBMITTED".into(),
        remote_work_dir: plan.remote_work_dir.clone(),
        resources_summary: payload,
        last_log_tail: Some(out.stdout.trim().to_owned()),
        created_at: now.clone(),
        updated_at: now,
    })
}

fn extract_slurm_job_id(stdout: &str) -> Result<String> {
    for token in stdout.split_whitespace().rev() {
        let candidate = token.split(';').next().unwrap_or(token);
        if validate_slurm_job_id(candidate).is_ok() {
            return Ok(candidate.to_owned());
        }
    }
    Err(OsiError::new(
        ErrorCode::SubprocessError,
        "Could not parse Slurm job ID from submission output",
    ))
}

pub async fn poll_slurm_job<T: SshTransport>(
    transport: &T,
    env: &HpcEnvironment,
    job: &RemoteJobRecord,
    strict_offline: bool,
) -> Result<(String, String)> {
    if strict_offline {
        return Err(OsiError::new(
            ErrorCode::StrictOfflineBlocked,
            "Strict Offline Mode blocks polling remote Slurm clusters",
        ));
    }
    let jid = validate_slurm_job_id(&job.slurm_job_id)?;
    let out = transport
        .exec(
            &env.ssh_alias,
            &format!("squeue -h -j {jid} -o '%T' 2>/dev/null || sacct -n -X -j {jid} -o State 2>/dev/null"),
        )
        .await?;
    let state = out
        .stdout
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("COMPLETED")
        .split_whitespace()
        .next()
        .unwrap_or("COMPLETED")
        .to_ascii_uppercase();

    let log_out = transport
        .exec(
            &env.ssh_alias,
            &format!(
                "cd {} && tail -n 80 slurm-{jid}.out 2>/dev/null || true",
                posix_quote(&job.remote_work_dir)
            ),
        )
        .await
        .map(|o| o.stdout)
        .unwrap_or_default();
    Ok((state, log_out))
}

pub async fn cancel_slurm_job<T: SshTransport>(
    transport: &T,
    env: &HpcEnvironment,
    slurm_job_id: &str,
    strict_offline: bool,
) -> Result<()> {
    if strict_offline {
        return Err(OsiError::new(
            ErrorCode::StrictOfflineBlocked,
            "Strict Offline Mode blocks cancelling remote Slurm jobs",
        ));
    }
    let jid = validate_slurm_job_id(slurm_job_id)?;
    let out = transport
        .exec(&env.ssh_alias, &format!("scancel {jid}"))
        .await?;
    if out.exit_code != 0 {
        return Err(OsiError::new(
            ErrorCode::SubprocessError,
            "scancel exited with non-zero status",
        ));
    }
    Ok(())
}

/// Pull remote HPC outputs into the local Study Vault blinded & uncalibrated, recording an entry
/// in the hash-chained `Ledger/attempts.jsonl`.
pub async fn pull_outputs_blinded<T: SshTransport>(
    transport: &T,
    env: &HpcEnvironment,
    vault: &Vault,
    job: &RemoteJobRecord,
    strict_offline: bool,
) -> Result<BlindedPullReceipt> {
    if strict_offline {
        return Err(OsiError::new(
            ErrorCode::StrictOfflineBlocked,
            "Strict Offline Mode blocks pulling remote HPC outputs",
        ));
    }
    let files = transport
        .download_directory_files(&env.ssh_alias, &job.remote_work_dir)
        .await?;

    let run_id = format!("pull_{}", uuid_v7());
    let mut items = Vec::new();
    let mut output_hashes = Vec::new();

    for (idx, (rel, bytes)) in files.iter().enumerate() {
        if rel.contains("..") || rel.starts_with('/') || rel.starts_with('.') {
            continue;
        }
        let digest = sha256_hex(bytes);
        output_hashes.push(digest.clone());
        let dest_rel = format!("Runs/{run_id}/pulled/{rel}");
        vault.write_atomic(&dest_rel, bytes)?;
        items.push(json!({
            "sampleId": format!("S{:02}", idx + 1),
            "blindLabel": format!("Sample #{:02}", idx + 1),
            "relativePath": dest_rel,
            "sha256": digest,
            "sizeBytes": bytes.len(),
            "calibration": { "status": "refused", "umPerPx": Value::Null },
            "decision": "pending",
        }));
    }

    let contact_sheet_rel = format!("Runs/{run_id}/contact-sheet.json");
    let contact_sheet = json!({
        "schema": "osi.contact-sheet/1",
        "runId": run_id,
        "source": "hpc_pull",
        "remoteJobId": job.remote_job_id,
        "slurmJobId": job.slurm_job_id,
        "environmentId": env.id,
        "blinded": true,
        "calibration": { "status": "refused", "umPerPx": Value::Null },
        "pulledAtIso": now_iso(),
        "items": items,
    });
    vault.write_atomic(&contact_sheet_rel, &serde_json::to_vec_pretty(&contact_sheet)?)?;

    // Record the blinded pull in the hash-chained Attempt Ledger.
    let mut attempt = Attempt::new(
        "osi-hpc",
        "recipe_pull",
        &json!({
            "environmentId": env.id,
            "slurmJobId": job.slurm_job_id,
            "blinded": true,
        }),
        AttemptStatus::Ok,
    )?;
    attempt.run_id = run_id.clone();
    attempt.output_sha256s = output_hashes;
    Ledger::new(vault.root()).append(&attempt)?;

    Ok(BlindedPullReceipt {
        run_id: run_id.clone(),
        project_id: job.project_id.clone(),
        remote_job_id: job.remote_job_id.clone(),
        local_dir: format!("Runs/{run_id}"),
        contact_sheet_path: contact_sheet_rel,
        file_count: items.len(),
        blinded: true,
        calibrated: false,
    })
}
