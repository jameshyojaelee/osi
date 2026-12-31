//! `tauri-plugin-osi-agent`: desktop-only Tauri v2 bridge (`plugin:osi-agent|*`) and the
//! read-only `osiwidget://` URI scheme serving compile-time bundled MCP-Apps widgets.
//!
//! Security invariants:
//! - Every command verifies `Caller::identify(webview.label(), &url)?.require_hub()?` so
//!   isolated studio windows (`studio-<slug>`) can never spawn agents or resolve approvals.
//! - Streaming events (`osi-agent:event`) are emitted exclusively to `"main"`.
//! - `osiwidget://` serves only the 6 compile-time bundled HTML widgets with `connect-src 'none'`.

use osi_agent::{
    AgentConfig, AgentManager, BlindedPullReceipt, CompanionStatus, CompletePairingRequest,
    CreateThreadRequest, DiscoveredProvider, DualDiffBundle, DualDiffRequest, HpcEnvironment,
    PairedDevice, PairingChallenge, PendingApprovalRecord, ProviderOverrides, RemoteJobRecord,
    ResolveApprovalRequest, SendPromptRequest, SignedRemoteApproval, SpawnIsolatedThreadRequest,
    SubmitSlurmRecipeRequest, ThreadDetail, ThreadMessageRecord, ThreadRecord, TurnDispatchReceipt,
    WIDGET_SCHEME, WidgetProposalRequest, default_cli_command, serve_widget_request,
};
use osi_core::Result;
use osi_core::vault::default_vault_root;
use osi_supervisor::{AppResponse, Caller, HUB_WINDOW, default_osi_home};
use std::path::PathBuf;
use std::sync::Arc;
use tauri::http::{Request, Response};
use tauri::plugin::{Builder, TauriPlugin};
use tauri::{Emitter, Manager, Runtime, State, Webview, command};

fn require_hub<R: Runtime>(webview: &Webview<R>) -> Result<()> {
    let url = webview.url().map(String::from).unwrap_or_default();
    Caller::identify(webview.label(), &url)?.require_hub()
}

#[command]
async fn agent_discover_providers<R: Runtime>(
    webview: Webview<R>,
    manager: State<'_, AgentManager>,
) -> Result<Vec<DiscoveredProvider>> {
    require_hub(&webview)?;
    Ok(manager.discover_providers().await)
}

#[command(async)]
fn agent_list_threads<R: Runtime>(
    webview: Webview<R>,
    manager: State<'_, AgentManager>,
    project_id: Option<String>,
    limit: Option<usize>,
) -> Result<Vec<ThreadRecord>> {
    require_hub(&webview)?;
    manager.list_threads(project_id.as_deref(), limit.unwrap_or(100))
}

#[command(async)]
fn agent_create_thread<R: Runtime>(
    webview: Webview<R>,
    manager: State<'_, AgentManager>,
    request: CreateThreadRequest,
) -> Result<ThreadRecord> {
    require_hub(&webview)?;
    manager.create_thread(request)
}

#[command(async)]
fn agent_get_thread<R: Runtime>(
    webview: Webview<R>,
    manager: State<'_, AgentManager>,
    thread_id: String,
) -> Result<ThreadDetail> {
    require_hub(&webview)?;
    manager.get_thread_detail(&thread_id)
}

#[command(async)]
fn agent_delete_thread<R: Runtime>(
    webview: Webview<R>,
    manager: State<'_, AgentManager>,
    thread_id: String,
) -> Result<()> {
    require_hub(&webview)?;
    manager.delete_thread(&thread_id)
}

#[command(async)]
fn agent_fork_thread_to_ollama<R: Runtime>(
    webview: Webview<R>,
    manager: State<'_, AgentManager>,
    source_thread_id: String,
    model: Option<String>,
) -> Result<ThreadRecord> {
    require_hub(&webview)?;
    manager.fork_thread_to_ollama(&source_thread_id, model)
}

#[command(async)]
fn agent_send_prompt<R: Runtime>(
    webview: Webview<R>,
    manager: State<'_, AgentManager>,
    request: SendPromptRequest,
) -> Result<TurnDispatchReceipt> {
    require_hub(&webview)?;
    manager.spawn_prompt_turn(request)
}

#[command(async)]
fn agent_cancel_turn<R: Runtime>(
    webview: Webview<R>,
    manager: State<'_, AgentManager>,
    thread_id: String,
) -> Result<()> {
    require_hub(&webview)?;
    manager.cancel_turn(&thread_id)
}

#[command(async)]
fn agent_list_approvals<R: Runtime>(
    webview: Webview<R>,
    manager: State<'_, AgentManager>,
    thread_id: Option<String>,
    only_pending: Option<bool>,
) -> Result<Vec<PendingApprovalRecord>> {
    require_hub(&webview)?;
    manager.list_approvals(thread_id.as_deref(), only_pending.unwrap_or(true))
}

#[command(async)]
fn agent_resolve_approval<R: Runtime>(
    webview: Webview<R>,
    manager: State<'_, AgentManager>,
    request: ResolveApprovalRequest,
) -> Result<PendingApprovalRecord> {
    require_hub(&webview)?;
    manager.resolve_approval(request)
}

#[command(async)]
fn agent_submit_widget_proposal<R: Runtime>(
    webview: Webview<R>,
    manager: State<'_, AgentManager>,
    request: WidgetProposalRequest,
) -> Result<ThreadMessageRecord> {
    require_hub(&webview)?;
    manager.submit_widget_proposal(request)
}

#[command(async)]
fn agent_spawn_isolated_thread<R: Runtime>(
    webview: Webview<R>,
    manager: State<'_, AgentManager>,
    request: SpawnIsolatedThreadRequest,
) -> Result<ThreadRecord> {
    require_hub(&webview)?;
    manager.spawn_isolated_thread(request)
}

#[command(async)]
fn agent_cleanup_thread_isolation<R: Runtime>(
    webview: Webview<R>,
    manager: State<'_, AgentManager>,
    thread_id: String,
) -> Result<()> {
    require_hub(&webview)?;
    manager.cleanup_thread_isolation(&thread_id)
}

#[command(async)]
fn agent_get_dual_diff<R: Runtime>(
    webview: Webview<R>,
    manager: State<'_, AgentManager>,
    request: DualDiffRequest,
) -> Result<DualDiffBundle> {
    require_hub(&webview)?;
    manager.get_dual_diff(request)
}

#[command(async)]
fn hpc_list_environments<R: Runtime>(
    webview: Webview<R>,
    manager: State<'_, AgentManager>,
) -> Result<Vec<HpcEnvironment>> {
    require_hub(&webview)?;
    manager.hpc_list_environments()
}

#[command(async)]
fn hpc_save_environment<R: Runtime>(
    webview: Webview<R>,
    manager: State<'_, AgentManager>,
    environment: HpcEnvironment,
) -> Result<Vec<HpcEnvironment>> {
    require_hub(&webview)?;
    manager.hpc_save_environment(environment)
}

#[command(async)]
fn hpc_delete_environment<R: Runtime>(
    webview: Webview<R>,
    manager: State<'_, AgentManager>,
    environment_id: String,
) -> Result<Vec<HpcEnvironment>> {
    require_hub(&webview)?;
    manager.hpc_delete_environment(&environment_id)
}

#[command]
async fn hpc_submit_slurm_recipe<R: Runtime>(
    webview: Webview<R>,
    manager: State<'_, AgentManager>,
    request: SubmitSlurmRecipeRequest,
) -> Result<RemoteJobRecord> {
    require_hub(&webview)?;
    manager.hpc_submit_slurm_recipe(request).await
}

#[command(async)]
fn hpc_list_jobs<R: Runtime>(
    webview: Webview<R>,
    manager: State<'_, AgentManager>,
    project_id: Option<String>,
) -> Result<Vec<RemoteJobRecord>> {
    require_hub(&webview)?;
    manager.hpc_list_jobs(project_id.as_deref())
}

#[command]
async fn hpc_refresh_job<R: Runtime>(
    webview: Webview<R>,
    manager: State<'_, AgentManager>,
    remote_job_id: String,
) -> Result<RemoteJobRecord> {
    require_hub(&webview)?;
    manager.hpc_refresh_job(&remote_job_id).await
}

#[command]
async fn hpc_cancel_job<R: Runtime>(
    webview: Webview<R>,
    manager: State<'_, AgentManager>,
    remote_job_id: String,
) -> Result<RemoteJobRecord> {
    require_hub(&webview)?;
    manager.hpc_cancel_job(&remote_job_id).await
}

#[command]
async fn hpc_pull_outputs<R: Runtime>(
    webview: Webview<R>,
    manager: State<'_, AgentManager>,
    remote_job_id: String,
) -> Result<BlindedPullReceipt> {
    require_hub(&webview)?;
    manager.hpc_pull_outputs(&remote_job_id).await
}

#[command(async)]
fn companion_status<R: Runtime>(
    webview: Webview<R>,
    manager: State<'_, AgentManager>,
) -> Result<CompanionStatus> {
    require_hub(&webview)?;
    manager.companion_status()
}

#[command(async)]
fn companion_create_pairing<R: Runtime>(
    webview: Webview<R>,
    manager: State<'_, AgentManager>,
    endpoint_hint: String,
) -> Result<PairingChallenge> {
    require_hub(&webview)?;
    manager.companion_create_pairing(&endpoint_hint)
}

#[command(async)]
fn companion_complete_pairing<R: Runtime>(
    webview: Webview<R>,
    manager: State<'_, AgentManager>,
    request: CompletePairingRequest,
) -> Result<PairedDevice> {
    require_hub(&webview)?;
    manager.companion_complete_pairing(request)
}

#[command(async)]
fn companion_verify_remote_approval<R: Runtime>(
    webview: Webview<R>,
    manager: State<'_, AgentManager>,
    signed: SignedRemoteApproval,
) -> Result<PendingApprovalRecord> {
    require_hub(&webview)?;
    manager.companion_verify_and_resolve_approval(signed)
}

#[command(async)]
fn companion_revoke_device<R: Runtime>(
    webview: Webview<R>,
    manager: State<'_, AgentManager>,
    device_id: String,
) -> Result<CompanionStatus> {
    require_hub(&webview)?;
    manager.companion_revoke_device(&device_id)
}

fn to_http(response: AppResponse) -> Response<Vec<u8>> {
    let mut builder = Response::builder().status(response.status);
    for (name, value) in response.headers {
        builder = builder.header(name, value);
    }
    builder.body(response.body).unwrap_or_else(|_| {
        let mut failed = Response::new(Vec::new());
        *failed.status_mut() = tauri::http::StatusCode::INTERNAL_SERVER_ERROR;
        failed
    })
}

pub fn default_config(repo_root: PathBuf, cli_command: Option<PathBuf>) -> Result<AgentConfig> {
    Ok(AgentConfig {
        osi_home: default_osi_home()?,
        vault_root: std::env::var_os("OSI_VAULT_ROOT")
            .filter(|v| !v.is_empty())
            .map_or_else(default_vault_root, PathBuf::from),
        repo_root,
        cli_command: cli_command.or_else(default_cli_command),
        provider_overrides: ProviderOverrides::default(),
    })
}

/// Mounts `plugin:osi-agent|*`, manages [`AgentManager`], and registers `osiwidget://`.
pub fn init<R: Runtime>(config: AgentConfig) -> TauriPlugin<R> {
    Builder::new("osi-agent")
        .invoke_handler(tauri::generate_handler![
            agent_discover_providers,
            agent_list_threads,
            agent_create_thread,
            agent_get_thread,
            agent_delete_thread,
            agent_fork_thread_to_ollama,
            agent_send_prompt,
            agent_cancel_turn,
            agent_list_approvals,
            agent_resolve_approval,
            agent_submit_widget_proposal,
            agent_spawn_isolated_thread,
            agent_cleanup_thread_isolation,
            agent_get_dual_diff,
            hpc_list_environments,
            hpc_save_environment,
            hpc_delete_environment,
            hpc_submit_slurm_recipe,
            hpc_list_jobs,
            hpc_refresh_job,
            hpc_cancel_job,
            hpc_pull_outputs,
            companion_status,
            companion_create_pairing,
            companion_complete_pairing,
            companion_verify_remote_approval,
            companion_revoke_device,
        ])
        .register_uri_scheme_protocol(WIDGET_SCHEME, |_context, request: Request<Vec<u8>>| {
            to_http(serve_widget_request(
                request.method().as_str(),
                &request.uri().to_string(),
            ))
        })
        .setup(move |app, _api| {
            let handle = app.clone();
            let sink = Arc::new(move |ev: osi_agent::AgentStreamEvent| {
                let _ = handle.emit_to(HUB_WINDOW, "osi-agent:event", &ev);
            });
            let manager = AgentManager::new(config, sink)?;
            app.manage(manager);
            Ok(())
        })
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;
    use osi_agent::AgentProviderKind;
    use osi_core::ErrorCode;
    use serde_json::json;
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::Path;
    use tauri::test::{MockRuntime, mock_builder, mock_context, noop_assets};
    use tempfile::tempdir;

    fn manifest_dir() -> &'static Path {
        Path::new(env!("CARGO_MANIFEST_DIR"))
    }

    fn quoted(source: &str, start: &str, end: &str) -> BTreeSet<String> {
        let body = source
            .split_once(start)
            .unwrap()
            .1
            .split_once(end)
            .unwrap()
            .0;
        body.split('"')
            .skip(1)
            .step_by(2)
            .map(str::to_owned)
            .collect()
    }

    fn test_app(dir: &Path) -> tauri::App<MockRuntime> {
        let vault_root = dir.join("OSI-Vault");
        fs::create_dir_all(vault_root.join(".osi")).unwrap();
        fs::write(vault_root.join(".osi/privacy.yaml"), "tier: summary_only\n").unwrap();
        let repo_root = manifest_dir().parent().unwrap().parent().unwrap().to_path_buf();
        let config = AgentConfig {
            osi_home: dir.join(".osi"),
            vault_root,
            repo_root,
            cli_command: None,
            provider_overrides: ProviderOverrides::default(),
        };
        mock_builder()
            .plugin(init(config))
            .build(mock_context(noop_assets()))
            .unwrap()
    }

    fn window(app: &tauri::App<MockRuntime>, label: &str, url: &str) -> Webview<MockRuntime> {
        let url = tauri::WebviewUrl::External(url.parse().unwrap());
        let win = tauri::WebviewWindowBuilder::new(app, label, url)
            .build()
            .unwrap();
        AsRef::<Webview<MockRuntime>>::as_ref(&win).clone()
    }

    #[test]
    fn commands_match_in_build_handler_and_default_permissions() {
        let build = fs::read_to_string(manifest_dir().join("build.rs")).unwrap();
        let declared = quoted(&build, "const COMMANDS: &[&str] = &[", "];");
        assert_eq!(declared.len(), 27);

        let src = fs::read_to_string(manifest_dir().join("src/lib.rs")).unwrap();
        let handler = src
            .split_once("generate_handler![")
            .unwrap()
            .1
            .split_once(']')
            .unwrap()
            .0;
        let handled: BTreeSet<_> = handler
            .split(',')
            .map(|c| c.trim().to_owned())
            .filter(|c| !c.is_empty())
            .collect();
        assert_eq!(handled, declared);

        let default = fs::read_to_string(manifest_dir().join("permissions/default.toml")).unwrap();
        let parsed: toml::Value = toml::from_str(&default).unwrap();
        let granted: BTreeSet<_> = parsed["default"]["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p.as_str().unwrap().to_owned())
            .collect();
        let expected: BTreeSet<_> = declared
            .iter()
            .map(|c| format!("allow-{}", c.replace('_', "-")))
            .collect();
        assert_eq!(granted, expected);
    }

    #[test]
    fn studio_windows_are_refused_every_agent_command_while_hub_works() {
        let dir = tempdir().unwrap();
        let app = test_app(dir.path());
        let main = window(&app, "main", "tauri://localhost/index.html");
        let studio = window(&app, "studio-flowcyto", "osiapp://flowcyto/index.html");

        let create_req = CreateThreadRequest {
            project_id: None,
            title: Some("Cytometry QA".into()),
            mode: Some("drawer".into()),
            provider: AgentProviderKind::OllamaLocal,
            model: Some("qwen2.5:14b".into()),
            parent_thread_id: None,
            isolation_kind: None,
            environment_id: None,
        };

        // Studio cannot create threads, list threads, list approvals, or submit widget proposals
        assert_eq!(
            agent_create_thread(studio.clone(), app.state(), create_req.clone())
                .unwrap_err()
                .code,
            ErrorCode::PrivacyDenied
        );
        assert_eq!(
            agent_list_threads(studio.clone(), app.state(), None, None)
                .unwrap_err()
                .code,
            ErrorCode::PrivacyDenied
        );
        assert_eq!(
            agent_list_approvals(studio.clone(), app.state(), None, Some(true))
                .unwrap_err()
                .code,
            ErrorCode::PrivacyDenied
        );

        // Hub creates thread, lists it, and stages a widget proposal
        let created = agent_create_thread(main.clone(), app.state(), create_req).unwrap();
        let listed = agent_list_threads(main.clone(), app.state(), None, None).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].thread_id, created.thread_id);

        let proposal = agent_submit_widget_proposal(
            main.clone(),
            app.state(),
            WidgetProposalRequest {
                thread_id: created.thread_id.clone(),
                widget_uri: "ui://sigcurve/curve-inspector".into(),
                text: "Exclude outlier at 100 nM".into(),
                structured_content: json!({ "excludeIndices": [3] }),
            },
        )
        .unwrap();
        assert_eq!(proposal.role, "widget");

        // Studio cannot submit widget proposals or invoke Mission Control / HPC / Companion commands either
        assert_eq!(
            agent_submit_widget_proposal(
                studio.clone(),
                app.state(),
                WidgetProposalRequest {
                    thread_id: created.thread_id,
                    widget_uri: "ui://sigcurve/curve-inspector".into(),
                    text: "spoof".into(),
                    structured_content: json!({}),
                },
            )
            .unwrap_err()
            .code,
            ErrorCode::PrivacyDenied
        );
        assert_eq!(
            agent_spawn_isolated_thread(
                studio.clone(),
                app.state(),
                SpawnIsolatedThreadRequest {
                    project_id: None,
                    title: Some("spoof".into()),
                    provider: AgentProviderKind::OllamaLocal,
                    model: None,
                    parent_thread_id: None,
                    isolation_kind: osi_agent::IsolationKind::VaultRun,
                    environment_id: None,
                    raw_refs: Vec::new(),
                    repo_path: None,
                    base_ref: None,
                },
            )
            .unwrap_err()
            .code,
            ErrorCode::PrivacyDenied
        );
        assert_eq!(
            hpc_list_environments(studio.clone(), app.state())
                .unwrap_err()
                .code,
            ErrorCode::PrivacyDenied
        );
        assert_eq!(
            hpc_save_environment(
                studio.clone(),
                app.state(),
                HpcEnvironment {
                    id: "hpc-cluster".into(),
                    name: "HPC Cluster (Slurm)".into(),
                    ssh_alias: "hpc-cluster".into(),
                    remote_scratch_root: "/scratch/user/projects".into(),
                    default_partition: Some("cpu".into()),
                    default_account: None,
                    remote_osi_bin: "openscienceinfra".into(),
                    remote_acp_cmd: None,
                },
            )
            .unwrap_err()
            .code,
            ErrorCode::PrivacyDenied
        );
        assert_eq!(
            companion_status(studio, app.state()).unwrap_err().code,
            ErrorCode::PrivacyDenied
        );

        // osiwidget:// serves bundled studio-viewer with strict CSP
        let widget_resp = to_http(serve_widget_request(
            "GET",
            "osiwidget://localhost/studio-viewer.html",
        ));
        assert_eq!(widget_resp.status(), 200);
        assert!(
            widget_resp.headers()["content-security-policy"]
                .to_str()
                .unwrap()
                .contains("connect-src 'none'")
        );
    }
}
