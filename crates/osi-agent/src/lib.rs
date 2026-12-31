//! `osi-agent`: Built-in AI Lab Partner & Mission Control runtime for OpenScienceInfra Desktop.
//!
//! Coordinates BYOS ACP v1 coding agents, air-gapped local Ollama inference, StrictOffline kill
//! switching, SQLite-persisted threads and single-use human approvals, and the read-only
//! `osiwidget://` MCP-Apps protocol responder.

pub mod acp_client;
pub mod approvals;
pub mod companion;
pub mod diff;
pub mod events;
pub mod hpc;
pub mod isolation;
pub mod ollama_agent;
pub mod policy_guard;
pub mod providers;
pub mod thread_store;
pub mod widgets;

pub use acp_client::{AcpTurnOutcome, AcpTurnRequest, run_acp_turn};
pub use approvals::{ApprovalBroker, ApprovalDecision};
pub use companion::{
    CompanionStatus, PairedDevice, PairingChallenge, SignedRemoteApproval, companion_status,
    complete_pairing, create_pairing_challenge, revoke_device, sign_remote_approval_for_key,
    verify_remote_approval,
};
pub use diff::{
    ArtifactDigestDelta, CalibrationDiff, CodeDiffBundle, CodeDiffFile, DualDiffBundle,
    MeasurementDelta, ParameterDelta, ScienceDiffBundle, compute_code_diff, compute_science_diff,
};
pub use events::{AgentStreamEvent, EventSink, PlanStep, noop_sink};
pub use hpc::{
    BlindedPullReceipt, HpcEnvironment, RemoteJobRecord, SlurmSubmitPlan, SshExecOutput,
    SshTransport, SystemSshTransport, approve_and_submit_slurm, build_remote_acp_spec,
    cancel_slurm_job, delete_environment, load_environments, plan_slurm_recipe_submission,
    poll_slurm_job, pull_outputs_blinded, save_environment,
};
pub use isolation::{
    IsolationHandle, IsolationKind, cleanup_git_worktree, prepare_git_worktree_isolation,
    prepare_vault_run_isolation,
};
pub use ollama_agent::{OllamaTurnOutcome, OllamaTurnRequest, run_ollama_turn};
pub use policy_guard::{
    ActiveProcessRegistry, check_path_allowed_for_provider, check_provider_allowed,
    effective_privacy_for_paths,
};
pub use providers::{
    AcpCommandSpec, AgentProviderKind, DiscoveredProvider, ProviderOverrides, discover_providers,
    resolve_acp_command,
};
pub use thread_store::{
    CreateThreadParams, PendingApprovalRecord, ThreadMessageRecord, ThreadRecord, ThreadStore,
};
pub use widgets::{WIDGET_CSP, WIDGET_SCHEME, list_widget_uris, serve_widget_request};

use osi_core::privacy::{PrivacyShield, PrivacyTier};
use osi_core::vault::Vault;
use osi_core::{ErrorCode, OsiError, Result};
use osi_platform_core::proxy::{ProxyState, ProxyTransport, ReqwestTransport};
use osi_platform_core::vault_facade::VaultFacade;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

#[derive(Debug, Clone)]
pub struct AgentConfig {
    pub osi_home: PathBuf,
    pub vault_root: PathBuf,
    pub repo_root: PathBuf,
    pub cli_command: Option<PathBuf>,
    pub provider_overrides: ProviderOverrides,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateThreadRequest {
    pub project_id: Option<String>,
    pub title: Option<String>,
    pub mode: Option<String>,
    pub provider: AgentProviderKind,
    pub model: Option<String>,
    pub parent_thread_id: Option<String>,
    pub isolation_kind: Option<String>,
    pub environment_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SendPromptRequest {
    pub thread_id: String,
    pub prompt: String,
    #[serde(default)]
    pub attached_paths: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResolveApprovalRequest {
    pub approval_id: String,
    pub approved: bool,
    pub option_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WidgetProposalRequest {
    pub thread_id: String,
    pub widget_uri: String,
    pub text: String,
    pub structured_content: Value,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SpawnIsolatedThreadRequest {
    pub project_id: Option<String>,
    pub title: Option<String>,
    pub provider: AgentProviderKind,
    pub model: Option<String>,
    pub parent_thread_id: Option<String>,
    pub isolation_kind: IsolationKind,
    pub environment_id: Option<String>,
    /// For `VaultRun`: raw relative paths referenced read-only.
    #[serde(default)]
    pub raw_refs: Vec<String>,
    /// For `GitWorktree`: source git repo path and optional base ref.
    pub repo_path: Option<String>,
    pub base_ref: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DualDiffRequest {
    pub thread_id: Option<String>,
    pub project_id: Option<String>,
    pub base_ref: Option<String>,
    pub baseline_run_id: Option<String>,
    pub candidate_run_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SubmitSlurmRecipeRequest {
    pub environment_id: String,
    pub thread_id: String,
    pub project_id: Option<String>,
    pub recipe_yaml: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompletePairingRequest {
    pub pairing_code: String,
    pub device_name: String,
    pub device_public_key_hex: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreadDetail {
    pub thread: ThreadRecord,
    pub messages: Vec<ThreadMessageRecord>,
    pub pending_approvals: Vec<PendingApprovalRecord>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TurnDispatchReceipt {
    pub thread_id: String,
    pub status: String,
}

#[derive(Clone)]
pub struct AgentManager {
    config: Arc<AgentConfig>,
    store: ThreadStore,
    processes: ActiveProcessRegistry,
    approvals: ApprovalBroker,
    sink: EventSink,
    strict_offline_override: Arc<RwLock<Option<bool>>>,
}

impl AgentManager {
    pub fn new(config: AgentConfig, sink: EventSink) -> Result<Self> {
        let store = ThreadStore::open_in_osi_home(&config.osi_home)?;
        let approvals = ApprovalBroker::new(store.clone(), Arc::clone(&sink));
        Ok(Self {
            config: Arc::new(config),
            store,
            processes: ActiveProcessRegistry::new(),
            approvals,
            sink,
            strict_offline_override: Arc::new(RwLock::new(None)),
        })
    }

    pub fn store(&self) -> &ThreadStore {
        &self.store
    }

    pub fn processes(&self) -> &ActiveProcessRegistry {
        &self.processes
    }

    pub fn approvals(&self) -> &ApprovalBroker {
        &self.approvals
    }

    pub fn host_privacy_tier(&self) -> PrivacyTier {
        if let Ok(guard) = self.strict_offline_override.read() {
            if let Some(strict) = *guard {
                if strict {
                    return PrivacyTier::StrictOffline;
                }
            }
        }
        VaultFacade::open(&self.config.vault_root)
            .map_or(PrivacyTier::StrictOffline, |v| v.tier())
    }

    pub fn is_strict_offline(&self) -> bool {
        self.host_privacy_tier() == PrivacyTier::StrictOffline
    }

    fn resolve_project_vault(&self, project_id: Option<&str>) -> Result<(Vault, PrivacyTier)> {
        let base = Vault::new(&self.config.vault_root)?;
        let clean = project_id
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "default");
        let vault = base.project(clean)?;
        let proj_policy = vault.root().join(".osi").join("privacy.yaml");
        let proj_tier = if proj_policy.is_file() {
            PrivacyShield::from_policy(&proj_policy).tier
        } else {
            PrivacyTier::SummaryOnly
        };
        let effective =
            PrivacyShield::effective(&[self.host_privacy_tier(), proj_tier], None).tier;
        Ok((vault, effective))
    }

    /// Synchronously invoked by `desktop::sync_strict_offline_change`:
    /// kills all active cloud ACP subprocesses, denies their waiting approvals, marks non-local
    /// threads `locked_offline`, and emits an `OfflineLocked` event to the Hub window.
    pub fn on_strict_offline_changed(&self, enabled: bool) -> Result<usize> {
        if let Ok(mut guard) = self.strict_offline_override.write() {
            *guard = Some(enabled);
        }
        if !enabled {
            return Ok(0);
        }
        let killed_threads = self.processes.kill_all_non_local();
        let locked_threads = self.store.lock_non_local_threads_offline()?;
        self.approvals.deny_all_for_threads(&killed_threads);
        self.approvals.deny_all_for_threads(&locked_threads);
        let killed_count = killed_threads.len();
        (self.sink)(AgentStreamEvent::OfflineLocked {
            killed_sessions: killed_count,
            locked_threads,
        });
        Ok(killed_count)
    }

    pub async fn discover_providers(&self) -> Vec<DiscoveredProvider> {
        self.discover_providers_with_transport(&ReqwestTransport)
            .await
    }

    pub async fn discover_providers_with_transport<T: ProxyTransport>(
        &self,
        transport: &T,
    ) -> Vec<DiscoveredProvider> {
        let proxy = ProxyState::new();
        proxy.apply_policy(&PrivacyShield::new(self.host_privacy_tier()));
        discover_providers(
            &proxy,
            transport,
            &self.config.provider_overrides,
            self.is_strict_offline(),
        )
        .await
    }

    pub fn create_thread(&self, req: CreateThreadRequest) -> Result<ThreadRecord> {
        let project_id = req
            .project_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("default")
            .to_owned();
        let (_vault, effective_tier) = self.resolve_project_vault(Some(&project_id))?;
        let shield = PrivacyShield::new(effective_tier);
        check_provider_allowed(shield, req.provider)?;

        let title = req
            .title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("New Lab Partner Session")
            .chars()
            .take(120)
            .collect();
        let mode = match req.mode.as_deref() {
            Some("mission_control") => "mission_control".to_owned(),
            _ => "drawer".to_owned(),
        };
        let isolation_kind = match req.isolation_kind.as_deref() {
            Some("vault_run") => "vault_run".to_owned(),
            Some("git_worktree") => "git_worktree".to_owned(),
            _ => "vault_shared".to_owned(),
        };
        let environment_id = req
            .environment_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("local")
            .to_owned();

        self.store.create_thread(CreateThreadParams {
            parent_thread_id: req.parent_thread_id,
            project_id,
            title,
            mode,
            provider: req.provider,
            model: req.model,
            privacy_tier: effective_tier,
            isolation_kind,
            isolation_path: None,
            environment_id,
        })
    }

    pub fn list_threads(&self, project_id: Option<&str>, limit: usize) -> Result<Vec<ThreadRecord>> {
        self.store.list_threads(project_id, limit)
    }

    pub fn get_thread_detail(&self, thread_id: &str) -> Result<ThreadDetail> {
        let thread = self.store.get_thread(thread_id)?;
        let messages = self.store.get_messages(thread_id, 500)?;
        let pending_approvals = self.store.list_approvals(Some(thread_id), true)?;
        Ok(ThreadDetail {
            thread,
            messages,
            pending_approvals,
        })
    }

    pub fn delete_thread(&self, thread_id: &str) -> Result<()> {
        let _ = self.processes.kill_thread(thread_id);
        self.approvals.deny_all_for_thread(thread_id);
        self.store.delete_thread(thread_id)
    }

    pub fn fork_thread_to_ollama(
        &self,
        source_thread_id: &str,
        model: Option<String>,
    ) -> Result<ThreadRecord> {
        self.store.fork_thread_to_ollama(source_thread_id, model)
    }

    pub fn list_approvals(
        &self,
        thread_id: Option<&str>,
        only_pending: bool,
    ) -> Result<Vec<PendingApprovalRecord>> {
        self.store.list_approvals(thread_id, only_pending)
    }

    pub fn resolve_approval(
        &self,
        req: ResolveApprovalRequest,
    ) -> Result<PendingApprovalRecord> {
        self.approvals
            .resolve(&req.approval_id, req.approved, req.option_id)
    }

    pub fn cancel_turn(&self, thread_id: &str) -> Result<()> {
        let _ = self.processes.kill_thread(thread_id);
        self.approvals.deny_all_for_thread(thread_id);
        self.store.update_thread_status(thread_id, "idle")
    }

    /// Stage a validated `ui/update-model-context` proposal from a sandboxed MCP-Apps widget as
    /// explicit user-reviewable context in the thread (never mutating Vault data directly).
    pub fn submit_widget_proposal(
        &self,
        req: WidgetProposalRequest,
    ) -> Result<ThreadMessageRecord> {
        let _ = self.store.get_thread(&req.thread_id)?;
        if !req.widget_uri.starts_with("ui://") {
            return Err(OsiError::invalid("Widget proposal must carry a ui:// URI"));
        }
        let clean_text: String = req.text.chars().take(2048).collect();
        self.store.append_message(
            &req.thread_id,
            "widget",
            &json!({
                "kind": "proposal",
                "widgetUri": req.widget_uri,
                "text": clean_text,
                "structuredContent": req.structured_content,
                "applied": false,
            }),
        )
    }

    /// Execute a prompt turn to completion (also used directly in async tests and spawned tasks).
    pub async fn run_prompt_turn_with_transport<T: ProxyTransport>(
        &self,
        req: SendPromptRequest,
        transport: &T,
    ) -> Result<String> {
        let thread = self.store.get_thread(&req.thread_id)?;
        let prompt = req.prompt.trim().to_owned();
        if prompt.is_empty() {
            return Err(OsiError::invalid("Prompt cannot be empty"));
        }

        let (vault, project_effective_tier) =
            self.resolve_project_vault(Some(&thread.project_id))?;
        let attached_pathbufs: Vec<PathBuf> =
            req.attached_paths.iter().map(PathBuf::from).collect();
        let effective_shield = effective_privacy_for_paths(
            self.host_privacy_tier(),
            project_effective_tier,
            &attached_pathbufs,
        );
        check_provider_allowed(effective_shield, thread.provider)?;

        self.store.append_message(
            &thread.thread_id,
            "user",
            &json!({ "text": prompt, "attachedPaths": req.attached_paths }),
        )?;
        self.store.update_thread_status(&thread.thread_id, "working")?;

        let result = match thread.provider {
            AgentProviderKind::OllamaLocal => {
                let model = thread
                    .model
                    .clone()
                    .filter(|m| !m.trim().is_empty())
                    .unwrap_or_else(|| "qwen2.5:14b".into());
                let prior = self.store.get_messages(&thread.thread_id, 40)?;
                let history: Vec<Value> = prior
                    .iter()
                    .take(prior.len().saturating_sub(1))
                    .filter_map(|m| {
                        let text = m.content.get("text").and_then(Value::as_str)?;
                        match m.role.as_str() {
                            "user" | "assistant" => Some(json!({ "role": m.role, "content": text })),
                            _ => None,
                        }
                    })
                    .collect();
                let outcome = run_ollama_turn(
                    OllamaTurnRequest {
                        thread_id: thread.thread_id.clone(),
                        model,
                        vault_root: vault.root().to_path_buf(),
                        repo_root: self.config.repo_root.clone(),
                        osi_home: self.config.osi_home.clone(),
                        effective_tier: effective_shield.tier,
                        history,
                        prompt: prompt.clone(),
                        attached_paths: req.attached_paths.clone(),
                    },
                    transport,
                    self.approvals.clone(),
                    Arc::clone(&self.sink),
                )
                .await;
                outcome.map(|o| (o.final_text, "end_turn".to_owned()))
            }
            acp_kind => {
                let cmd_spec = if thread.environment_id != "local" {
                    let envs = hpc::load_environments(&self.config.osi_home)?;
                    let env = envs
                        .into_iter()
                        .find(|e| e.id == thread.environment_id)
                        .ok_or_else(|| {
                            OsiError::new(ErrorCode::NotFound, "Linked HPC environment not found")
                        })?;
                    let remote_dir = thread
                        .isolation_path
                        .as_deref()
                        .unwrap_or(&env.remote_scratch_root);
                    hpc::build_remote_acp_spec(&env, remote_dir, self.is_strict_offline())?
                } else {
                    match resolve_acp_command(acp_kind, &self.config.provider_overrides) {
                        Some(spec) => spec,
                        None => {
                            let err = OsiError::new(
                                ErrorCode::NotFound,
                                "ACP adapter command not found on this machine",
                            );
                            let _ = self.store.update_thread_status(&thread.thread_id, "error");
                            return Err(err);
                        }
                    }
                };
                let osi_cli = self
                    .config
                    .cli_command
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "openscienceinfra".into());
                let working_dir = thread
                    .isolation_path
                    .as_deref()
                    .map(PathBuf::from)
                    .unwrap_or_else(|| vault.root().to_path_buf());
                let outcome = run_acp_turn(
                    AcpTurnRequest {
                        thread_id: thread.thread_id.clone(),
                        provider: acp_kind,
                        command: cmd_spec,
                        osi_cli_command: osi_cli,
                        vault_root: vault.root().to_path_buf(),
                        working_dir,
                        host_tier: self.host_privacy_tier(),
                        project_tier: project_effective_tier,
                        effective_tier: effective_shield.tier,
                        existing_session_id: thread.acp_session_id.clone(),
                        prompt: prompt.clone(),
                        attached_paths: req.attached_paths.clone(),
                    },
                    self.processes.clone(),
                    self.approvals.clone(),
                    Arc::clone(&self.sink),
                )
                .await;
                match outcome {
                    Ok(o) => {
                        let _ = self
                            .store
                            .update_acp_session_id(&thread.thread_id, &o.session_id);
                        Ok((o.final_text, o.stop_reason))
                    }
                    Err(e) => Err(e),
                }
            }
        };

        match result {
            Ok((final_text, stop_reason)) => {
                self.store.append_message(
                    &thread.thread_id,
                    "assistant",
                    &json!({ "text": final_text, "stopReason": stop_reason }),
                )?;
                self.store.update_thread_status(&thread.thread_id, "idle")?;
                (self.sink)(AgentStreamEvent::TurnFinished {
                    thread_id: thread.thread_id.clone(),
                    stop_reason,
                    final_text: final_text.clone(),
                });
                Ok(final_text)
            }
            Err(e) => {
                let status = if self.is_strict_offline() && !thread.provider.is_local_offline_attested() {
                    "locked_offline"
                } else {
                    "error"
                };
                let _ = self.store.update_thread_status(&thread.thread_id, status);
                (self.sink)(AgentStreamEvent::TurnError {
                    thread_id: thread.thread_id.clone(),
                    code: format!("{:?}", e.code),
                    message: e.message.clone(),
                });
                Err(e)
            }
        }
    }

    /// Dispatch a prompt turn asynchronously on the Tokio runtime and return immediately.
    pub fn spawn_prompt_turn(&self, req: SendPromptRequest) -> Result<TurnDispatchReceipt> {
        let thread = self.store.get_thread(&req.thread_id)?;
        if req.prompt.trim().is_empty() {
            return Err(OsiError::invalid("Prompt cannot be empty"));
        }
        let (_vault, project_tier) = self.resolve_project_vault(Some(&thread.project_id))?;
        let attached: Vec<PathBuf> = req.attached_paths.iter().map(PathBuf::from).collect();
        let shield =
            effective_privacy_for_paths(self.host_privacy_tier(), project_tier, &attached);
        check_provider_allowed(shield, thread.provider)?;

        let manager = self.clone();
        let tid = req.thread_id.clone();
        tokio::spawn(async move {
            let _ = manager
                .run_prompt_turn_with_transport(req, &ReqwestTransport)
                .await;
        });
        Ok(TurnDispatchReceipt {
            thread_id: tid,
            status: "working".into(),
        })
    }

    // ---- Layer 3: Mission Control (Dual Isolation, Dual Diff, HPC/Slurm, Companion) ----

    pub fn spawn_isolated_thread(
        &self,
        req: SpawnIsolatedThreadRequest,
    ) -> Result<ThreadRecord> {
        let project_id = req
            .project_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("default")
            .to_owned();
        let (vault, _tier) = self.resolve_project_vault(Some(&project_id))?;

        let mut thread = self.create_thread(CreateThreadRequest {
            project_id: Some(project_id.clone()),
            title: req.title,
            mode: Some("mission_control".into()),
            provider: req.provider,
            model: req.model,
            parent_thread_id: req.parent_thread_id,
            isolation_kind: Some(req.isolation_kind.as_str().into()),
            environment_id: req.environment_id,
        })?;

        let iso_path = match req.isolation_kind {
            IsolationKind::VaultRun => {
                let handle =
                    prepare_vault_run_isolation(&vault, &thread.thread_id, &req.raw_refs)?;
                Some(handle.path.to_string_lossy().into_owned())
            }
            IsolationKind::GitWorktree => {
                let repo = req
                    .repo_path
                    .as_deref()
                    .map(PathBuf::from)
                    .unwrap_or_else(|| vault.root().join("Code"));
                let handle = prepare_git_worktree_isolation(
                    &self.config.osi_home,
                    &project_id,
                    &thread.thread_id,
                    &repo,
                    req.base_ref.as_deref(),
                )?;
                Some(handle.path.to_string_lossy().into_owned())
            }
            IsolationKind::VaultShared => None,
        };

        if let Some(ref p) = iso_path {
            self.store.update_isolation_path(
                &thread.thread_id,
                req.isolation_kind.as_str(),
                Some(p),
            )?;
            thread.isolation_path = iso_path;
        }
        Ok(thread)
    }

    pub fn cleanup_thread_isolation(&self, thread_id: &str) -> Result<()> {
        let thread = self.store.get_thread(thread_id)?;
        if thread.isolation_kind == "git_worktree" {
            if let Some(ref wt_path) = thread.isolation_path {
                cleanup_git_worktree(&self.config.osi_home, Path::new(wt_path))?;
                self.store
                    .update_isolation_path(thread_id, "vault_shared", None)?;
            }
        }
        Ok(())
    }

    pub fn get_dual_diff(&self, req: DualDiffRequest) -> Result<DualDiffBundle> {
        let mut code = None;
        let mut project_id = req.project_id.clone();

        if let Some(tid) = req.thread_id.as_deref() {
            let thread = self.store.get_thread(tid)?;
            if project_id.is_none() {
                project_id = Some(thread.project_id.clone());
            }
            if thread.isolation_kind == "git_worktree" {
                if let Some(ref p) = thread.isolation_path {
                    code = Some(compute_code_diff(Path::new(p), req.base_ref.as_deref())?);
                }
            }
        }

        let mut science = None;
        if let (Some(base_id), Some(cand_id)) =
            (req.baseline_run_id.as_deref(), req.candidate_run_id.as_deref())
        {
            let (vault, _) = self.resolve_project_vault(project_id.as_deref())?;
            let read_run = |id: &str| -> Result<Value> {
                let p = vault.resolve_existing(&format!("Runs/{id}/osi-run.json"))?;
                let bytes = osi_core::vault::read_regular_nofollow(&p, 8 * 1024 * 1024)?
                    .ok_or_else(|| OsiError::new(ErrorCode::NotFound, "Run envelope not found"))?;
                Ok(serde_json::from_slice(&bytes)?)
            };
            let b_doc = read_run(base_id)?;
            let c_doc = read_run(cand_id)?;
            science = Some(compute_science_diff(&b_doc, &c_doc));
        }

        Ok(DualDiffBundle { code, science })
    }

    pub fn hpc_list_environments(&self) -> Result<Vec<HpcEnvironment>> {
        hpc::load_environments(&self.config.osi_home)
    }

    pub fn hpc_save_environment(&self, env: HpcEnvironment) -> Result<Vec<HpcEnvironment>> {
        hpc::save_environment(&self.config.osi_home, env)
    }

    pub fn hpc_delete_environment(&self, env_id: &str) -> Result<Vec<HpcEnvironment>> {
        hpc::delete_environment(&self.config.osi_home, env_id)
    }

    pub fn hpc_list_jobs(&self, project_id: Option<&str>) -> Result<Vec<RemoteJobRecord>> {
        self.store.list_remote_jobs(project_id)
    }

    pub async fn hpc_submit_slurm_recipe_with_transport<T: SshTransport>(
        &self,
        req: SubmitSlurmRecipeRequest,
        transport: &T,
    ) -> Result<RemoteJobRecord> {
        let envs = hpc::load_environments(&self.config.osi_home)?;
        let env = envs
            .into_iter()
            .find(|e| e.id == req.environment_id)
            .ok_or_else(|| OsiError::new(ErrorCode::NotFound, "HPC environment not found"))?;
        let project_id = req
            .project_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("default")
            .to_owned();
        let (vault, _) = self.resolve_project_vault(Some(&project_id))?;
        let strict = self.is_strict_offline();

        let plan = hpc::plan_slurm_recipe_submission(
            &env,
            &vault,
            &self.config.repo_root,
            &self.config.osi_home,
            &req.recipe_yaml,
            strict,
        )?;
        let job = hpc::approve_and_submit_slurm(
            transport,
            &self.approvals,
            &req.thread_id,
            &project_id,
            &plan,
            &req.recipe_yaml,
            strict,
        )
        .await?;
        self.store.save_remote_job(&job)?;
        let _ = self
            .store
            .update_thread_status(&req.thread_id, "slurm_running");
        Ok(job)
    }

    pub async fn hpc_submit_slurm_recipe(
        &self,
        req: SubmitSlurmRecipeRequest,
    ) -> Result<RemoteJobRecord> {
        self.hpc_submit_slurm_recipe_with_transport(req, &SystemSshTransport)
            .await
    }

    pub async fn hpc_refresh_job_with_transport<T: SshTransport>(
        &self,
        remote_job_id: &str,
        transport: &T,
    ) -> Result<RemoteJobRecord> {
        let job = self.store.get_remote_job(remote_job_id)?;
        let env = hpc::load_environments(&self.config.osi_home)?
            .into_iter()
            .find(|e| e.id == job.environment_id)
            .ok_or_else(|| OsiError::new(ErrorCode::NotFound, "HPC environment not found"))?;
        let (status, tail) =
            hpc::poll_slurm_job(transport, &env, &job, self.is_strict_offline()).await?;
        self.store
            .update_remote_job_status(remote_job_id, &status, Some(&tail))
    }

    pub async fn hpc_refresh_job(&self, remote_job_id: &str) -> Result<RemoteJobRecord> {
        self.hpc_refresh_job_with_transport(remote_job_id, &SystemSshTransport)
            .await
    }

    pub async fn hpc_cancel_job_with_transport<T: SshTransport>(
        &self,
        remote_job_id: &str,
        transport: &T,
    ) -> Result<RemoteJobRecord> {
        let job = self.store.get_remote_job(remote_job_id)?;
        let env = hpc::load_environments(&self.config.osi_home)?
            .into_iter()
            .find(|e| e.id == job.environment_id)
            .ok_or_else(|| OsiError::new(ErrorCode::NotFound, "HPC environment not found"))?;
        hpc::cancel_slurm_job(transport, &env, &job.slurm_job_id, self.is_strict_offline()).await?;
        self.store
            .update_remote_job_status(remote_job_id, "CANCELLED", None)
    }

    pub async fn hpc_cancel_job(&self, remote_job_id: &str) -> Result<RemoteJobRecord> {
        self.hpc_cancel_job_with_transport(remote_job_id, &SystemSshTransport)
            .await
    }

    pub async fn hpc_pull_outputs_with_transport<T: SshTransport>(
        &self,
        remote_job_id: &str,
        transport: &T,
    ) -> Result<BlindedPullReceipt> {
        let job = self.store.get_remote_job(remote_job_id)?;
        let env = hpc::load_environments(&self.config.osi_home)?
            .into_iter()
            .find(|e| e.id == job.environment_id)
            .ok_or_else(|| OsiError::new(ErrorCode::NotFound, "HPC environment not found"))?;
        let (vault, _) = self.resolve_project_vault(Some(&job.project_id))?;
        let receipt = hpc::pull_outputs_blinded(
            transport,
            &env,
            &vault,
            &job,
            self.is_strict_offline(),
        )
        .await?;
        let _ = self
            .store
            .update_remote_job_status(remote_job_id, "PULLED_BLINDED", None);
        Ok(receipt)
    }

    pub async fn hpc_pull_outputs(&self, remote_job_id: &str) -> Result<BlindedPullReceipt> {
        self.hpc_pull_outputs_with_transport(remote_job_id, &SystemSshTransport)
            .await
    }

    pub fn companion_status(&self) -> Result<CompanionStatus> {
        companion::companion_status(&self.config.osi_home, self.is_strict_offline())
    }

    pub fn companion_create_pairing(&self, endpoint_hint: &str) -> Result<PairingChallenge> {
        companion::create_pairing_challenge(
            &self.config.osi_home,
            endpoint_hint,
            self.is_strict_offline(),
        )
    }

    pub fn companion_complete_pairing(&self, req: CompletePairingRequest) -> Result<PairedDevice> {
        companion::complete_pairing(
            &self.config.osi_home,
            &req.pairing_code,
            &req.device_name,
            &req.device_public_key_hex,
            self.is_strict_offline(),
        )
    }

    pub fn companion_revoke_device(&self, device_id: &str) -> Result<CompanionStatus> {
        companion::revoke_device(&self.config.osi_home, device_id)
    }

    pub fn companion_verify_and_resolve_approval(
        &self,
        signed: SignedRemoteApproval,
    ) -> Result<PendingApprovalRecord> {
        // Verify pending approval exists and payload digest matches before checking signature
        let pending = self.approvals.ensure_pending(&signed.approval_id)?;
        let expected_sha = osi_core::canonical::canonical_sha256(&pending.payload)?;
        if expected_sha != signed.payload_sha256 {
            return Err(OsiError::new(
                ErrorCode::PrivacyDenied,
                "Companion approval payload digest does not match pending approval",
            ));
        }
        companion::verify_remote_approval(&self.config.osi_home, &signed, self.is_strict_offline())?;
        self.approvals
            .resolve(&signed.approval_id, signed.approved, None)
    }
}

/// Resolve the default workspace `repo_root` containing `packs/`.
pub fn default_cli_command() -> Option<PathBuf> {
    std::env::var_os("OSI_CLI_COMMAND")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| providers::find_binary("openscienceinfra"))
}

pub fn has_clinical_extension(path: &Path) -> bool {
    PrivacyShield::effective(&[PrivacyTier::SummaryOnly], Some(path)).tier
        == PrivacyTier::StrictOffline
}

#[cfg(test)]
mod tests {
    use super::*;
    use osi_platform_core::proxy::{OutboundRequest, OutboundResponse, ProxyTransport};
    use std::collections::{BTreeMap, VecDeque};
    use std::fs;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Mutex;
    use std::time::Duration;
    use tempfile::tempdir;

    struct MockOllamaTransport {
        responses: Mutex<VecDeque<OutboundResponse>>,
    }

    impl MockOllamaTransport {
        fn new(bodies: Vec<Value>) -> Self {
            let q = bodies
                .into_iter()
                .map(|b| OutboundResponse {
                    status: 200,
                    headers: BTreeMap::from([("content-type".into(), "application/json".into())]),
                    body: serde_json::to_vec(&b).unwrap(),
                })
                .collect();
            Self {
                responses: Mutex::new(q),
            }
        }
    }

    impl ProxyTransport for MockOllamaTransport {
        async fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<IpAddr>> {
            Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
        }

        async fn send(&self, _request: OutboundRequest) -> Result<OutboundResponse> {
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .ok_or_else(|| OsiError::invalid("No mock Ollama responses left"))
        }
    }

    fn workspace_repo_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf()
    }

    fn make_manager(
        dir: &Path,
        tier: PrivacyTier,
        overrides: ProviderOverrides,
    ) -> (AgentManager, Arc<Mutex<Vec<AgentStreamEvent>>>) {
        let vault_root = dir.join("OSI-Vault");
        let vault = Vault::new(&vault_root).unwrap();
        let proj = vault.init_project("liver-study").unwrap();
        let policy = match tier {
            PrivacyTier::StrictOffline => "tier: strict_offline\n",
            PrivacyTier::SummaryOnly => "tier: summary_only\n",
            PrivacyTier::OpenLocalDefault => "tier: open_local_default\n",
        };
        fs::create_dir_all(vault_root.join(".osi")).unwrap();
        fs::write(vault_root.join(".osi/privacy.yaml"), policy).unwrap();
        fs::write(proj.root().join(".osi/privacy.yaml"), policy).unwrap();

        let events = Arc::new(Mutex::new(Vec::new()));
        let sink_events = Arc::clone(&events);
        let sink: EventSink = Arc::new(move |ev| {
            sink_events.lock().unwrap().push(ev);
        });

        let mgr = AgentManager::new(
            AgentConfig {
                osi_home: dir.join(".osi"),
                vault_root,
                repo_root: workspace_repo_root(),
                cli_command: Some(PathBuf::from("openscienceinfra")),
                provider_overrides: overrides,
            },
            sink,
        )
        .unwrap();
        (mgr, events)
    }

    #[test]
    fn osiwidget_protocol_serves_all_six_bundled_pages_and_blocks_traversal_and_non_get() {
        assert_eq!(list_widget_uris().len(), 6);
        for slug in [
            "histology-inspector",
            "batch-contact-sheet",
            "slide-reviewer",
            "fl-gating-studio",
            "curve-inspector",
            "studio-viewer",
        ] {
            let res = serve_widget_request("GET", &format!("osiwidget://localhost/{slug}.html"));
            assert_eq!(res.status, 200, "{slug}");
            assert!(String::from_utf8_lossy(&res.body).contains("<!doctype html>") || String::from_utf8_lossy(&res.body).contains("<!DOCTYPE html>") || String::from_utf8_lossy(&res.body).contains("<html"));
            let csp = res
                .headers
                .iter()
                .find(|(k, _)| *k == "content-security-policy")
                .map(|(_, v)| v.as_str())
                .unwrap();
            assert!(csp.contains("connect-src 'none'"));
            assert!(csp.contains("default-src 'none'"));
        }

        assert_eq!(
            serve_widget_request("POST", "osiwidget://localhost/studio-viewer.html").status,
            405
        );
        assert_eq!(
            serve_widget_request("GET", "osiwidget://localhost/../secret.html").status,
            404
        );
        assert_eq!(
            serve_widget_request("GET", "osiwidget://evil.com/studio-viewer.html").status,
            403
        );
        assert_eq!(
            serve_widget_request("GET", "osiwidget://localhost/unknown.html").status,
            404
        );
    }

    #[tokio::test]
    async fn strict_offline_and_clinical_wsi_block_cloud_acp_while_allowing_local_ollama() {
        let dir = tempdir().unwrap();
        let (mgr, events) = make_manager(dir.path(), PrivacyTier::StrictOffline, ProviderOverrides::default());

        // 1. Cloud ACP thread creation is refused in StrictOffline
        let err = mgr
            .create_thread(CreateThreadRequest {
                project_id: Some("liver-study".into()),
                title: Some("Cloud attempt".into()),
                mode: None,
                provider: AgentProviderKind::ClaudeCodeAcp,
                model: None,
                parent_thread_id: None,
                isolation_kind: None,
                environment_id: None,
            })
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::StrictOfflineBlocked);

        // 2. Local Ollama thread runs end-to-end with tool call (`osi_find`) inside StrictOffline!
        let thread = mgr
            .create_thread(CreateThreadRequest {
                project_id: Some("liver-study".into()),
                title: Some("Air-gapped histology".into()),
                mode: Some("drawer".into()),
                provider: AgentProviderKind::OllamaLocal,
                model: Some("qwen2.5:14b".into()),
                parent_thread_id: None,
                isolation_kind: None,
                environment_id: None,
            })
            .unwrap();

        let transport = MockOllamaTransport::new(vec![
            json!({
                "message": {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [{
                        "function": {
                            "name": "osi_find",
                            "arguments": { "query": "qpcr" }
                        }
                    }]
                }
            }),
            json!({
                "message": {
                    "role": "assistant",
                    "content": "Found lab-skills qPCR quantification locally under strict_offline."
                }
            }),
        ]);

        let reply = mgr
            .run_prompt_turn_with_transport(
                SendPromptRequest {
                    thread_id: thread.thread_id.clone(),
                    prompt: "Find qPCR tools".into(),
                    attached_paths: vec!["Imaging/patient_slide.svs".into()],
                },
                &transport,
            )
            .await
            .unwrap();
        assert!(reply.contains("lab-skills"));

        let detail = mgr.get_thread_detail(&thread.thread_id).unwrap();
        assert_eq!(detail.messages.len(), 2);
        let evs = events.lock().unwrap();
        assert!(evs.iter().any(|e| matches!(e, AgentStreamEvent::ToolCallStarted { title, .. } if title == "osi_find")));
        assert!(evs.iter().any(|e| matches!(e, AgentStreamEvent::TurnFinished { .. })));
    }

    #[tokio::test]
    async fn mock_acp_client_streams_updates_suspends_on_permission_and_emits_widget_payload() {
        let dir = tempdir().unwrap();
        let script = dir.path().join("mock_acp.py");
        fs::write(
            &script,
            r#"#!/usr/bin/env python3
import sys, json

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

for _ in iter(int, 1):
    line = sys.stdin.readline()
    if not line:
        break
    msg = json.loads(line)
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        send({"jsonrpc":"2.0","id":mid,"result":{"protocolVersion":1,"agentCapabilities":{}}})
    elif method == "session/new":
        # Verify OSI MCP server was automatically injected
        servers = msg.get("params", {}).get("mcpServers", [])
        assert any(s.get("name") == "openscienceinfra" for s in servers), "missing osi mcp"
        send({"jsonrpc":"2.0","id":mid,"result":{"sessionId":"sess_acp_1"}})
    elif method == "session/prompt":
        # Ask client for permission first
        send({
            "jsonrpc":"2.0",
            "id": 9001,
            "method": "session/request_permission",
            "params": {
                "sessionId": "sess_acp_1",
                "toolCall": {"toolCallId":"tc_1","title":"Fit 4PL curve with SigCurve"},
                "options": [{"optionId":"allow_once","name":"Allow once","kind":"allow_once"}]
            }
        })
        perm_reply = json.loads(sys.stdin.readline())
        assert perm_reply["result"]["outcome"]["outcome"] == "selected"
        # Emit tool_call_update carrying an MCP-Apps widget payload
        send({
            "jsonrpc":"2.0",
            "method":"session/update",
            "params":{
                "sessionId":"sess_acp_1",
                "update":{
                    "sessionUpdate":"tool_call_update",
                    "toolCallId":"tc_1",
                    "status":"completed",
                    "rawOutput":{
                        "_meta":{"ui":{"resourceUri":"ui://sigcurve/curve-inspector","widgetKind":"curve-inspector"}},
                        "structuredContent":{"app":"sigcurve","runId":"r1","uri":"openscienceinfra://open/sigcurve?studio=sigcurve","widget":{"uri":"ui://sigcurve/curve-inspector","schema":"osi.widget/1","status":"ready","simulated":False,"data":{}}}
                    }
                }
            }
        })
        # Stream assistant message chunk
        send({
            "jsonrpc":"2.0",
            "method":"session/update",
            "params":{
                "sessionId":"sess_acp_1",
                "update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"Curve fit complete."}}
            }
        })
        send({"jsonrpc":"2.0","id":mid,"result":{"stopReason":"end_turn"}})
"#,
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let mut overrides = ProviderOverrides::default();
        overrides.acp_commands.insert(
            AgentProviderKind::ClaudeCodeAcp,
            AcpCommandSpec {
                program: PathBuf::from("python3"),
                args: vec!["-u".into(), script.to_string_lossy().into_owned()],
            },
        );

        let (mgr, events) = make_manager(dir.path(), PrivacyTier::SummaryOnly, overrides);
        let thread = mgr
            .create_thread(CreateThreadRequest {
                project_id: Some("liver-study".into()),
                title: Some("Dose response".into()),
                mode: Some("drawer".into()),
                provider: AgentProviderKind::ClaudeCodeAcp,
                model: None,
                parent_thread_id: None,
                isolation_kind: None,
                environment_id: None,
            })
            .unwrap();

        // Clinical slide attachment must block cloud ACP even under SummaryOnly!
        let clinical_err = mgr
            .run_prompt_turn_with_transport(
                SendPromptRequest {
                    thread_id: thread.thread_id.clone(),
                    prompt: "Analyze slide".into(),
                    attached_paths: vec!["Imaging/biopsy.svs".into()],
                },
                &MockOllamaTransport::new(vec![]),
            )
            .await
            .unwrap_err();
        assert_eq!(clinical_err.code, ErrorCode::StrictOfflineBlocked);

        // Background task approves the incoming ACP permission request
        let approver = mgr.clone();
        let tid = thread.thread_id.clone();
        let approve_task = tokio::spawn(async move {
            for _ in 0..100 {
                let pending = approver.list_approvals(Some(&tid), true).unwrap();
                if let Some(first) = pending.first() {
                    approver
                        .resolve_approval(ResolveApprovalRequest {
                            approval_id: first.approval_id.clone(),
                            approved: true,
                            option_id: None,
                        })
                        .unwrap();
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            panic!("Timed out waiting for ACP permission request");
        });

        let final_text = mgr
            .run_prompt_turn_with_transport(
                SendPromptRequest {
                    thread_id: thread.thread_id.clone(),
                    prompt: "Fit 4PL curve".into(),
                    attached_paths: vec![],
                },
                &MockOllamaTransport::new(vec![]),
            )
            .await
            .unwrap();
        approve_task.await.unwrap();

        assert_eq!(final_text, "Curve fit complete.");
        let detail = mgr.get_thread_detail(&thread.thread_id).unwrap();
        assert_eq!(detail.thread.acp_session_id.as_deref(), Some("sess_acp_1"));
        assert!(detail.pending_approvals.is_empty());

        let evs = events.lock().unwrap();
        assert!(evs.iter().any(|e| matches!(
            e,
            AgentStreamEvent::WidgetPayload { resource_uri, widget_kind, .. }
                if resource_uri == "ui://sigcurve/curve-inspector" && widget_kind == "curve-inspector"
        )));
    }

    #[tokio::test]
    async fn strict_offline_toggle_kills_live_cloud_acp_process_and_locks_thread() {
        let dir = tempdir().unwrap();
        let sleeper = dir.path().join("sleep_acp.py");
        fs::write(
            &sleeper,
            r#"#!/usr/bin/env python3
import sys, json, time
for _ in iter(int, 1):
    line = sys.stdin.readline()
    if not line:
        break
    msg = json.loads(line)
    mid = msg.get("id")
    m = msg.get("method")
    if m == "initialize":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":mid,"result":{"protocolVersion":1}}) + "\n")
        sys.stdout.flush()
    elif m == "session/new":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":mid,"result":{"sessionId":"s_kill"}}) + "\n")
        sys.stdout.flush()
    elif m == "session/prompt":
        time.sleep(30)
"#,
        )
        .unwrap();

        let mut overrides = ProviderOverrides::default();
        overrides.acp_commands.insert(
            AgentProviderKind::CodexAcp,
            AcpCommandSpec {
                program: PathBuf::from("python3"),
                args: vec!["-u".into(), sleeper.to_string_lossy().into_owned()],
            },
        );

        let (mgr, _events) = make_manager(dir.path(), PrivacyTier::SummaryOnly, overrides);
        let thread = mgr
            .create_thread(CreateThreadRequest {
                project_id: Some("liver-study".into()),
                title: Some("Running cloud turn".into()),
                mode: None,
                provider: AgentProviderKind::CodexAcp,
                model: None,
                parent_thread_id: None,
                isolation_kind: None,
                environment_id: None,
            })
            .unwrap();

        let runner = mgr.clone();
        let tid = thread.thread_id.clone();
        let turn_handle = tokio::spawn(async move {
            runner
                .run_prompt_turn_with_transport(
                    SendPromptRequest {
                        thread_id: tid,
                        prompt: "Start long run".into(),
                        attached_paths: vec![],
                    },
                    &MockOllamaTransport::new(vec![]),
                )
                .await
        });

        // Wait until the cloud ACP subprocess is registered
        for _ in 0..100 {
            if mgr.processes().active_count() > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(mgr.processes().active_count(), 1);

        // Flip StrictOffline ON -> kills cloud ACP process group synchronously and locks thread
        let killed = mgr.on_strict_offline_changed(true).unwrap();
        assert_eq!(killed, 1);
        assert_eq!(mgr.processes().active_count(), 0);
        assert!(turn_handle.await.unwrap().is_err());

        let locked = mgr.get_thread_detail(&thread.thread_id).unwrap();
        assert_eq!(locked.thread.status, "locked_offline");

        // User can fork the locked thread directly onto local Ollama!
        let forked = mgr
            .fork_thread_to_ollama(&thread.thread_id, Some("qwen2.5:14b".into()))
            .unwrap();
        assert_eq!(forked.provider, AgentProviderKind::OllamaLocal);
        assert_eq!(forked.privacy_tier, PrivacyTier::StrictOffline);
    }

    #[test]
    fn dual_isolation_vault_run_and_git_worktree_plus_dual_diff_work() {
        let dir = tempdir().unwrap();
        let (mgr, _events) = make_manager(dir.path(), PrivacyTier::SummaryOnly, ProviderOverrides::default());

        // 1. VaultRun isolation creates Runs/<id>/isolation-manifest.json without copying raw files
        let assay = mgr
            .spawn_isolated_thread(SpawnIsolatedThreadRequest {
                project_id: Some("liver-study".into()),
                title: Some("FlowCyto panel".into()),
                provider: AgentProviderKind::OllamaLocal,
                model: Some("qwen2.5:14b".into()),
                parent_thread_id: None,
                isolation_kind: IsolationKind::VaultRun,
                environment_id: None,
                raw_refs: vec!["Cytometry/tube_01.fcs".into()],
                repo_path: None,
                base_ref: None,
            })
            .unwrap();
        let iso_dir = PathBuf::from(assay.isolation_path.as_deref().unwrap());
        assert!(iso_dir.join("isolation-manifest.json").is_file());

        // 2. GitWorktree isolation creates a real isolated branch & computes unified git diff
        let repo = dir.path().join("bio-pipeline");
        fs::create_dir_all(&repo).unwrap();
        let run_git = |args: &[&str]| {
            let st = std::process::Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args(args)
                .status()
                .unwrap();
            assert!(st.success(), "git {args:?} failed");
        };
        run_git(&["init", "-b", "main"]);
        run_git(&["config", "user.email", "sci@example.org"]);
        run_git(&["config", "user.name", "Scientist"]);
        fs::write(repo.join("analyze.py"), "def score(x):\n    return x * 1.0\n").unwrap();
        run_git(&["add", "analyze.py"]);
        run_git(&["commit", "-m", "initial"]);

        let code_thread = mgr
            .spawn_isolated_thread(SpawnIsolatedThreadRequest {
                project_id: Some("liver-study".into()),
                title: Some("DESeq2 script".into()),
                provider: AgentProviderKind::OllamaLocal,
                model: None,
                parent_thread_id: Some(assay.thread_id.clone()),
                isolation_kind: IsolationKind::GitWorktree,
                environment_id: None,
                raw_refs: vec![],
                repo_path: Some(repo.to_string_lossy().into_owned()),
                base_ref: Some("HEAD".into()),
            })
            .unwrap();
        let wt_dir = PathBuf::from(code_thread.isolation_path.as_deref().unwrap());
        assert!(wt_dir.join("analyze.py").is_file());
        fs::write(wt_dir.join("analyze.py"), "def score(x):\n    return x * 2.5\n").unwrap();

        // Seed two scientific runs for science diff (catching fold change & calibration loss!)
        let study_vault = Vault::new(dir.path().join("OSI-Vault"))
            .unwrap()
            .project(Some("liver-study"))
            .unwrap();
        study_vault
            .write_atomic(
                "Runs/base_1/osi-run.json",
                &serde_json::to_vec(&json!({
                    "runId": "base_1",
                    "studyState": "EXPLORATORY",
                    "calibration": { "status": "measured", "umPerPx": 0.5 },
                    "measurements": [{ "key": "ic50", "label": "IC50", "value": 10.0, "unit": "nM", "status": "pass" }],
                    "data": { "params": { "hillSlope": 1.2 } },
                    "artifacts": [{ "path": "Figures/curve.svg", "sha256": "aaaa" }]
                }))
                .unwrap(),
            )
            .unwrap();
        study_vault
            .write_atomic(
                "Runs/cand_2/osi-run.json",
                &serde_json::to_vec(&json!({
                    "runId": "cand_2",
                    "studyState": "LOCKED",
                    "calibration": { "status": "refused", "umPerPx": null },
                    "measurements": [{ "key": "ic50", "label": "IC50", "value": 25.0, "unit": "nM", "status": "pass" }],
                    "data": { "params": { "hillSlope": 1.8 } },
                    "artifacts": [{ "path": "Figures/curve.svg", "sha256": "bbbb" }]
                }))
                .unwrap(),
            )
            .unwrap();

        let dual = mgr
            .get_dual_diff(DualDiffRequest {
                thread_id: Some(code_thread.thread_id.clone()),
                project_id: Some("liver-study".into()),
                base_ref: Some("HEAD".into()),
                baseline_run_id: Some("base_1".into()),
                candidate_run_id: Some("cand_2".into()),
            })
            .unwrap();

        let code_diff = dual.code.unwrap();
        assert_eq!(code_diff.total_additions, 1);
        assert_eq!(code_diff.total_deletions, 1);
        assert_eq!(code_diff.files[0].path, "analyze.py");

        let sci_diff = dual.science.unwrap();
        assert!(sci_diff.calibration.unwrap().calibration_lost);
        assert_eq!(sci_diff.measurements[0].fold_change, Some(2.5));
        assert_eq!(sci_diff.parameters[0].name, "hillSlope");
        assert_eq!(sci_diff.artifacts[0].change, "changed");

        mgr.cleanup_thread_isolation(&code_thread.thread_id).unwrap();
        assert!(!wt_dir.exists());
    }

    #[tokio::test]
    async fn hpc_slurm_lifecycle_enforces_approval_blinded_pull_and_strict_offline_block() {
        struct MockSsh {
            uploaded: Mutex<BTreeMap<String, String>>,
        }
        impl SshTransport for MockSsh {
            async fn exec(&self, _alias: &str, cmd: &str) -> Result<SshExecOutput> {
                if cmd.contains("submit.sh") || cmd.contains("sbatch") {
                    Ok(SshExecOutput {
                        exit_code: 0,
                        stdout: "Submitted batch job 987654\n".into(),
                        stderr: String::new(),
                    })
                } else if cmd.contains("squeue") {
                    Ok(SshExecOutput {
                        exit_code: 0,
                        stdout: "RUNNING\n".into(),
                        stderr: String::new(),
                    })
                } else if cmd.contains("tail") {
                    Ok(SshExecOutput {
                        exit_code: 0,
                        stdout: "Epoch 1 complete\n".into(),
                        stderr: String::new(),
                    })
                } else if cmd.contains("scancel") {
                    Ok(SshExecOutput {
                        exit_code: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                    })
                } else {
                    Ok(SshExecOutput {
                        exit_code: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                    })
                }
            }
            async fn upload_text_files(
                &self,
                _alias: &str,
                _remote_dir: &str,
                files: &BTreeMap<String, String>,
            ) -> Result<()> {
                let mut guard = self.uploaded.lock().unwrap();
                for (k, v) in files {
                    guard.insert(k.clone(), v.clone());
                }
                Ok(())
            }
            async fn download_directory_files(
                &self,
                _alias: &str,
                _remote_dir: &str,
            ) -> Result<BTreeMap<String, Vec<u8>>> {
                Ok(BTreeMap::from([(
                    "slide_01_metrics.json".into(),
                    br#"{"cells":412}"#.to_vec(),
                )]))
            }
        }

        let dir = tempdir().unwrap();
        let (mgr, _events) = make_manager(dir.path(), PrivacyTier::SummaryOnly, ProviderOverrides::default());

        let cluster = HpcEnvironment {
            id: "hpc-cluster".into(),
            name: "HPC Cluster (Slurm)".into(),
            ssh_alias: "hpc-cluster".into(),
            remote_scratch_root: "/scratch/user/osi-runs".into(),
            default_partition: Some("cpu".into()),
            default_account: None,
            remote_osi_bin: "openscienceinfra".into(),
            remote_acp_cmd: Some("claude-agent-acp".into()),
        };
        let saved = mgr.hpc_save_environment(cluster.clone()).unwrap();
        assert_eq!(saved.len(), 1);

        let thread = mgr
            .create_thread(CreateThreadRequest {
                project_id: Some("liver-study".into()),
                title: Some("HPC batch".into()),
                mode: Some("mission_control".into()),
                provider: AgentProviderKind::OllamaLocal,
                model: None,
                parent_thread_id: None,
                isolation_kind: None,
                environment_id: Some("hpc-cluster".into()),
            })
            .unwrap();

        let recipe_yaml = r#"osi: 1
project:
  id: liver-study
  title: Liver Study
engines:
  lab-skills: 0.1.0
inputs:
  plate:
    type: osi.refs/1
    refs: osi-refs.json
steps:
  - id: step_qpcr
    op: lab-skills.qpcr_quant/1
    in:
      config: inputs.plate
    out:
      table: Stats/qpcr.json
    resources:
      cpus: 4
      mem_gb: 16.0
      time_min: 45
outputs:
  - step_qpcr.table
"#;

        let approver = mgr.clone();
        let tid = thread.thread_id.clone();
        let approve_task = tokio::spawn(async move {
            for _ in 0..100 {
                let pending = approver.list_approvals(Some(&tid), true).unwrap();
                if let Some(first) = pending.first() {
                    assert_eq!(first.kind, "slurm_submit");
                    approver
                        .resolve_approval(ResolveApprovalRequest {
                            approval_id: first.approval_id.clone(),
                            approved: true,
                            option_id: None,
                        })
                        .unwrap();
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            panic!("Timed out waiting for slurm_submit approval");
        });

        let ssh = MockSsh {
            uploaded: Mutex::new(BTreeMap::new()),
        };
        let job = mgr
            .hpc_submit_slurm_recipe_with_transport(
                SubmitSlurmRecipeRequest {
                    environment_id: "hpc-cluster".into(),
                    thread_id: thread.thread_id.clone(),
                    project_id: Some("liver-study".into()),
                    recipe_yaml: recipe_yaml.into(),
                },
                &ssh,
            )
            .await
            .unwrap();
        approve_task.await.unwrap();

        assert_eq!(job.slurm_job_id, "987654");
        assert!(ssh.uploaded.lock().unwrap().contains_key("osi.yaml"));

        let polled = mgr
            .hpc_refresh_job_with_transport(&job.remote_job_id, &ssh)
            .await
            .unwrap();
        assert_eq!(polled.status, "RUNNING");

        let pulled = mgr
            .hpc_pull_outputs_with_transport(&job.remote_job_id, &ssh)
            .await
            .unwrap();
        assert!(pulled.blinded);
        assert!(!pulled.calibrated);
        assert_eq!(pulled.file_count, 1);

        // StrictOffline must block all HPC commands
        mgr.on_strict_offline_changed(true).unwrap();
        assert_eq!(
            mgr.hpc_refresh_job_with_transport(&job.remote_job_id, &ssh)
                .await
                .unwrap_err()
                .code,
            ErrorCode::StrictOfflineBlocked
        );
    }

    #[test]
    fn ed25519_companion_pairing_approvals_reject_replay_and_strict_offline() {
        use ed25519_dalek::SigningKey;
        use rand::RngCore;

        let dir = tempdir().unwrap();
        let (mgr, _events) = make_manager(dir.path(), PrivacyTier::SummaryOnly, ProviderOverrides::default());

        let challenge = mgr.companion_create_pairing("https://mac.tailnet.ts.net:9443").unwrap();
        assert!(challenge.pairing_uri.starts_with("osi-pair://v1?"));

        let mut dev_secret = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut dev_secret);
        let dev_sk = SigningKey::from_bytes(&dev_secret);
        let dev_pub_hex = hex::encode(dev_sk.verifying_key().to_bytes());

        let device = mgr
            .companion_complete_pairing(CompletePairingRequest {
                pairing_code: challenge.pairing_code.clone(),
                device_name: "Lab Companion Phone".into(),
                device_public_key_hex: dev_pub_hex,
            })
            .unwrap();
        assert_eq!(device.device_name, "Lab Companion Phone");

        // Create a pending approval and resolve it with a valid Ed25519 signature from the paired device
        let thread = mgr
            .create_thread(CreateThreadRequest {
                project_id: Some("liver-study".into()),
                title: Some("Remote check".into()),
                mode: None,
                provider: AgentProviderKind::OllamaLocal,
                model: None,
                parent_thread_id: None,
                isolation_kind: None,
                environment_id: None,
            })
            .unwrap();
        let payload = json!({ "app": "sigcurve", "tool": "export" });
        let pending = mgr
            .store()
            .create_approval(&thread.thread_id, "osi_act_plan", "Export graph", &payload)
            .unwrap();
        let payload_sha = osi_core::canonical::canonical_sha256(&payload).unwrap();

        let signed = sign_remote_approval_for_key(
            &dev_sk,
            &device.device_id,
            &pending.approval_id,
            true,
            &payload_sha,
            "nonce_unique_0001",
        );
        let resolved = mgr
            .companion_verify_and_resolve_approval(signed.clone())
            .unwrap();
        assert_eq!(resolved.status, "approved");

        // Replay attempt fails closed!
        let pending2 = mgr
            .store()
            .create_approval(&thread.thread_id, "osi_act_plan", "Second", &payload)
            .unwrap();
        let replayed = sign_remote_approval_for_key(
            &dev_sk,
            &device.device_id,
            &pending2.approval_id,
            true,
            &payload_sha,
            "nonce_unique_0001",
        );
        assert_eq!(
            mgr.companion_verify_and_resolve_approval(replayed)
                .unwrap_err()
                .code,
            ErrorCode::PrivacyDenied
        );

        // StrictOffline blocks companion pairing & verification
        mgr.on_strict_offline_changed(true).unwrap();
        assert_eq!(
            mgr.companion_create_pairing("https://mac.tailnet.ts.net:9443")
                .unwrap_err()
                .code,
            ErrorCode::StrictOfflineBlocked
        );
    }
}
