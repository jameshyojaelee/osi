//! `tauri-plugin-osi-store`: thin desktop Tauri v2 bridge (`plugin:osi-store|*`) and the
//! `osiapp://` scheme for installed studios.
//!
//! Every rule is in [`osi_supervisor::hub`]. The commands only find out which window is calling
//! and forward the arguments. Errors reach the page as `error.v1` JSON without paths.

use osi_core::Result;
use osi_core::envelope::OsiRunEnvelope;
use osi_core::recipe::Compiled;
use osi_core::vault::default_vault_root;
use osi_platform_core::agent_installer::{ClientStatus, ConnectReport};
use osi_platform_core::permissions::UpgradeConsentToken;
use osi_platform_core::proxy::{
    ElnApiRequest, OllamaApiRequest, ProxyApiResponse, ReqwestTransport,
};
use osi_supervisor::{
    ActOutcome, AppResponse, Caller, ConnectRequest, HostPlatform, HubBackend, HubBrokerActRequest,
    HubBrokerApproveRequest, HubBrokerRunRequest, HubCompileRecipeRequest, HubConfig,
    HubPackDescriptor, InstallReceipt, InstalledApps, PackagePaths, PermissionPreview,
    RollbackReceipt, WindowIsolationPolicy, default_osi_home,
};
use std::path::PathBuf;
use tauri::http::{Request, Response};
use tauri::plugin::{Builder, TauriPlugin};
use tauri::{Manager, Runtime, State, Webview, command};

/// The host decides who calls: from the webview handle, never from an argument.
fn caller<R: Runtime>(webview: &Webview<R>) -> Result<Caller> {
    let url = webview.url().map(String::from).unwrap_or_default();
    Caller::identify(webview.label(), &url)
}

// `async` keeps disk access, signature checks and the MCP handshake off the UI thread.

#[command(async)]
fn store_list_installed<R: Runtime>(
    webview: Webview<R>,
    hub: State<'_, HubBackend>,
) -> Result<InstalledApps> {
    hub.list_installed(&caller(&webview)?)
}

#[command(async)]
fn store_preview_permission_diff<R: Runtime>(
    webview: Webview<R>,
    hub: State<'_, HubBackend>,
    app_id: String,
    version: Option<String>,
) -> Result<PermissionPreview> {
    hub.preview_permission_diff(&caller(&webview)?, &app_id, version.as_deref())
}

#[command(async)]
fn store_install_verified<R: Runtime>(
    webview: Webview<R>,
    hub: State<'_, HubBackend>,
    app_id: String,
    version: Option<String>,
    consent: Option<UpgradeConsentToken>,
) -> Result<InstallReceipt> {
    hub.install_verified(
        &caller(&webview)?,
        &app_id,
        version.as_deref(),
        consent.as_ref(),
    )
}

#[command(async)]
fn store_rollback_app<R: Runtime>(
    webview: Webview<R>,
    hub: State<'_, HubBackend>,
    app_id: String,
) -> Result<RollbackReceipt> {
    hub.rollback_app(&caller(&webview)?, &app_id)
}

#[command(async)]
fn store_get_window_isolation_policy<R: Runtime>(
    webview: Webview<R>,
    hub: State<'_, HubBackend>,
    app_id: String,
) -> Result<WindowIsolationPolicy> {
    hub.window_isolation_policy(&caller(&webview)?, &app_id)
}

#[command]
async fn proxy_eln_request<R: Runtime>(
    webview: Webview<R>,
    hub: State<'_, HubBackend>,
    request: ElnApiRequest,
) -> Result<ProxyApiResponse> {
    hub.eln_request(&caller(&webview)?, &ReqwestTransport, &request)
        .await
}

#[command]
async fn proxy_ollama_request<R: Runtime>(
    webview: Webview<R>,
    hub: State<'_, HubBackend>,
    request: OllamaApiRequest,
) -> Result<ProxyApiResponse> {
    hub.ollama_request(&caller(&webview)?, &ReqwestTransport, &request)
        .await
}

#[command(async)]
fn connect_inspect_clients<R: Runtime>(
    webview: Webview<R>,
    hub: State<'_, HubBackend>,
) -> Result<Vec<ClientStatus>> {
    hub.inspect_clients(&caller(&webview)?)
}

#[command(async)]
fn connect_run<R: Runtime>(
    webview: Webview<R>,
    hub: State<'_, HubBackend>,
    request: ConnectRequest,
) -> Result<ConnectReport> {
    hub.connect(&caller(&webview)?, &request)
}

#[command(async)]
fn hub_broker_list_packs<R: Runtime>(
    webview: Webview<R>,
    hub: State<'_, HubBackend>,
) -> Result<Vec<HubPackDescriptor>> {
    hub.broker_list_packs(&caller(&webview)?)
}

#[command(async)]
fn hub_broker_run<R: Runtime>(
    webview: Webview<R>,
    hub: State<'_, HubBackend>,
    request: HubBrokerRunRequest,
) -> Result<OsiRunEnvelope> {
    hub.broker_run(&caller(&webview)?, &request)
}

#[command(async)]
fn hub_broker_act_plan<R: Runtime>(
    webview: Webview<R>,
    hub: State<'_, HubBackend>,
    request: HubBrokerActRequest,
) -> Result<ActOutcome> {
    hub.broker_act_plan(&caller(&webview)?, &request)
}

#[command(async)]
fn hub_broker_act_approve<R: Runtime>(
    webview: Webview<R>,
    hub: State<'_, HubBackend>,
    request: HubBrokerApproveRequest,
) -> Result<ActOutcome> {
    hub.broker_act_approve(&caller(&webview)?, &request)
}

#[command(async)]
fn hub_compile_recipe<R: Runtime>(
    webview: Webview<R>,
    hub: State<'_, HubBackend>,
    request: HubCompileRecipeRequest,
) -> Result<Compiled> {
    hub.compile_recipe(&caller(&webview)?, &request)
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

/// `$OSI_HOME` or `~/.osi`, and `$OSI_VAULT_ROOT` or `~/OSI-Vault`. `repo_root` holds the packs
/// and `cli_command` is the bundled `openscienceinfra` binary.
pub fn default_config(repo_root: PathBuf, cli_command: Option<PathBuf>) -> Result<HubConfig> {
    Ok(HubConfig {
        osi_home: default_osi_home()?,
        vault_root: std::env::var_os("OSI_VAULT_ROOT")
            .filter(|v| !v.is_empty())
            .map_or_else(default_vault_root, PathBuf::from),
        repo_root,
        platform: HostPlatform::current(),
        packages: PackagePaths::default(),
        cli_command,
        client_home: None,
    })
}

/// The plugin with the locations the host chose. Host code reaches the backend through
/// `app.state::<HubBackend>()`, for example to open a studio from its window policy.
pub fn init<R: Runtime>(config: HubConfig) -> TauriPlugin<R> {
    Builder::new("osi-store")
        .invoke_handler(tauri::generate_handler![
            store_list_installed,
            store_preview_permission_diff,
            store_install_verified,
            store_rollback_app,
            store_get_window_isolation_policy,
            proxy_eln_request,
            proxy_ollama_request,
            connect_inspect_clients,
            connect_run,
            hub_broker_list_packs,
            hub_broker_run,
            hub_broker_act_plan,
            hub_broker_act_approve,
            hub_compile_recipe,
        ])
        .register_uri_scheme_protocol("osiapp", |context, request: Request<Vec<u8>>| {
            let hub = context.app_handle().state::<HubBackend>();
            to_http(hub.serve(
                request.method().as_str(),
                &request.uri().to_string(),
                context.webview_label(),
            ))
        })
        .setup(move |app, _api| {
            app.manage(HubBackend::new(config)?);
            Ok(())
        })
        .build()
}

#[cfg(test)]
mod tests;
