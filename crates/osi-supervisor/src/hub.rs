//! What the desktop Hub's webviews may ask the store, the proxy and the agent installer to do.
//!
//! `tauri-plugin-osi-store` only forwards calls to [`HubBackend`], so every rule is here and can
//! be tested without a webview. The privacy policy is read from the vault before each use. No
//! call changes the policy, the vault root or the location of any file.

use crate::broker::{
    ActOutcome, ActRequest, Broker, LiveExecutor, PackCatalog, PreflightReport, RunRequest,
};
use crate::installer::InstallReceipt;
use crate::jobs::JobStore;
use crate::store::{
    AppResponse, DynamicStore, HostPlatform, InstalledApps, OsiAppProtocolHandler, PackageFiles,
    PackagePaths, PermissionPreview, WindowIsolationPolicy, window_label_for,
};
use osi_core::caller::classify_caller_url;
use osi_core::canonical::canonical_sha256;
use osi_core::envelope::OsiRunEnvelope;
use osi_core::manifest::Capability;
use osi_core::privacy::{PrivacyShield, PrivacyTier};
use osi_core::recipe::{Compiled, Packs, Target as RecipeTarget, parse_recipe};
use osi_core::vault::Vault;
use osi_core::{ErrorCode, OsiError, Result};
use osi_platform_core::agent_installer::{
    AgentTarget, ClientStatus, ConnectOptions, ConnectReport, inspect_all_clients_with_home,
    run_connect,
};
use osi_platform_core::permissions::UpgradeConsentToken;
use osi_platform_core::proxy::{
    ElnApiRequest, OllamaApiRequest, ProxyApiResponse, ProxyState, ProxyTransport,
    eln_request_host, execute_eln_request, execute_ollama_request,
};
use osi_platform_core::vault_facade::VaultFacade;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Label Tauri gives to the main window.
pub const HUB_WINDOW: &str = "main";

/// Who is calling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Caller {
    Hub,
    Studio(String),
}

impl Caller {
    /// `label` and `url` must come from the host's webview handle, never from the page.
    pub fn identify(label: &str, url: &str) -> Result<Self> {
        let by_label = label.strip_prefix(&window_label_for(""));
        match (by_label, studio_in_url(url)) {
            (Some(a), Some(b)) if a != b => Err(denied("Studio window shows another studio")),
            (Some(slug), _) => {
                if url == "about:blank" || classify_caller_url(url).ok().flatten().as_deref() == Some(slug) {
                    Ok(Self::Studio(slug.to_owned()))
                } else {
                    Err(denied("Studio window navigated outside its own origin"))
                }
            }
            // Without a studio label the URL is the only evidence, so a foreign origin with a
            // `/studios/<slug>/` path must not count.
            (None, Some(slug)) if classify_caller_url(url).ok().flatten().as_deref() == Some(slug) => {
                Ok(Self::Studio(slug.to_owned()))
            }
            (None, None) if label == HUB_WINDOW && is_hub_url(url) => Ok(Self::Hub),
            _ => Err(denied("Unknown caller")),
        }
    }

    pub fn require_hub(&self) -> Result<()> {
        match self {
            Self::Hub => Ok(()),
            Self::Studio(_) => Err(denied("Only the Hub can manage apps and AI clients")),
        }
    }
}

/// The host and the path of a URL.
fn split_url(url: &str) -> Option<(&str, &str, &str)> {
    let (scheme, rest) = url.split_once("://")?;
    let rest = rest.split(['?', '#']).next()?;
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    Some((scheme, host, path))
}

/// `osiapp://<slug>/`, its WebView2 spelling, or `/studios/<slug>/` in a shared webview.
fn studio_in_url(url: &str) -> Option<&str> {
    let (scheme, host, path) = split_url(url)?;
    if scheme == "osiapp" {
        return Some(host);
    }
    if let Some(slug) = host.strip_prefix("osiapp.") {
        return Some(slug);
    }
    path.strip_prefix("studios/")?.split('/').next()
}

fn valid_port(port: &str) -> bool {
    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
}

/// A page of the Hub's own origin outside `/studios/`. Tauri decodes `%73tudios` and merges `//`
/// when it looks up a file, so only strict Hub origins and plain paths count (no userinfo `@`,
/// no foreign schemes, no non-default ports on `tauri.localhost`).
fn is_hub_url(url: &str) -> bool {
    if url.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b'\\') {
        return false;
    }
    let Some((raw_scheme, raw_host, path)) = split_url(url) else {
        return false;
    };
    if raw_host.contains('@') {
        return false;
    }
    let scheme = raw_scheme.to_ascii_lowercase();
    let host = raw_host.to_ascii_lowercase();
    let allowed_origin = match scheme.as_str() {
        "tauri" => host == "localhost",
        "http" => {
            host == "tauri.localhost"
                || host == "localhost"
                || host == "127.0.0.1"
                || host.strip_prefix("localhost:").is_some_and(valid_port)
                || host.strip_prefix("127.0.0.1:").is_some_and(valid_port)
        }
        "https" => host == "tauri.localhost",
        _ => false,
    };
    if !allowed_origin {
        return false;
    }
    let is_plain = |segment: &str| {
        !segment.is_empty()
            && segment != "."
            && segment != ".."
            && segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            && !segment.eq_ignore_ascii_case("studios")
    };
    let path = path.strip_suffix('/').unwrap_or(path);
    path.is_empty() || path.split('/').all(is_plain)
}

fn denied(message: &'static str) -> OsiError {
    OsiError::new(ErrorCode::PrivacyDenied, message)
}

/// Fixed when the Hub starts.
#[derive(Debug, Clone)]
pub struct HubConfig {
    pub osi_home: PathBuf,
    pub vault_root: PathBuf,
    pub repo_root: PathBuf,
    pub platform: HostPlatform,
    pub packages: PackagePaths,
    /// The `openscienceinfra` binary that AI clients should start. Looked up on `PATH` if absent.
    pub cli_command: Option<PathBuf>,
    /// Home directory whose AI client configs are managed. The user's own when absent.
    pub client_home: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConnectRequest {
    /// Client names, or `all`.
    pub targets: Vec<String>,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RollbackReceipt {
    pub app_id: String,
    pub active_version: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HubPackDescriptor {
    pub id: String,
    pub name: String,
    pub version: String,
    pub discipline: String,
    pub runtime: String,
    pub privacy_floor: PrivacyTier,
    pub preflight: PreflightReport,
    pub capabilities: Vec<Capability>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HubBrokerRunRequest {
    pub project: Option<String>,
    pub app: String,
    pub tool: String,
    pub args: Value,
    pub design: Option<Value>,
    #[serde(default)]
    pub inferential: bool,
    #[serde(default)]
    pub require_calibration: bool,
    #[serde(default)]
    pub dry_run: bool,
    pub target_path: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HubBrokerActRequest {
    pub project: Option<String>,
    pub app: String,
    pub tool: String,
    pub args: Value,
    pub target_path: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HubBrokerApproveRequest {
    pub project: Option<String>,
    pub plan_id: String,
    pub app: String,
    pub tool: String,
    pub args: Value,
    pub args_sha256: String,
    pub target_path: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HubCompileRecipeRequest {
    pub project: Option<String>,
    pub recipe_yaml: String,
    pub target: RecipeTarget,
}

#[derive(Debug)]
pub struct HubBackend {
    config: HubConfig,
    store: DynamicStore,
    proxy: ProxyState,
}

impl HubBackend {
    pub fn new(config: HubConfig) -> Result<Self> {
        Ok(Self {
            store: DynamicStore::new(&config.osi_home)?,
            proxy: ProxyState::new(),
            config,
        })
    }

    /// For host code that pins the eLabFTW server a person approved.
    pub fn proxy(&self) -> &ProxyState {
        &self.proxy
    }

    pub fn vault_root(&self) -> &Path {
        &self.config.vault_root
    }

    pub fn osi_home(&self) -> &Path {
        &self.config.osi_home
    }

    pub fn platform(&self) -> HostPlatform {
        self.config.platform
    }

    pub fn privacy_tier(&self) -> PrivacyTier {
        self.tier()
    }

    pub fn is_strict_offline(&self) -> bool {
        self.is_offline()
    }

    /// The vault's tier now. A vault that cannot be opened counts as `strict_offline`.
    fn tier(&self) -> PrivacyTier {
        VaultFacade::open(&self.config.vault_root)
            .map_or(PrivacyTier::StrictOffline, |vault| vault.tier())
    }

    fn is_offline(&self) -> bool {
        self.tier() == PrivacyTier::StrictOffline
    }

    pub fn list_installed(&self, caller: &Caller) -> Result<InstalledApps> {
        caller.require_hub()?;
        self.store.list_installed()
    }

    pub fn preview_permission_diff(
        &self,
        caller: &Caller,
        app_id: &str,
        version: Option<&str>,
    ) -> Result<PermissionPreview> {
        caller.require_hub()?;
        self.store
            .preview_permission_diff(&self.package(app_id, version)?.package())
    }

    pub fn install_verified(
        &self,
        caller: &Caller,
        app_id: &str,
        version: Option<&str>,
        consent: Option<&UpgradeConsentToken>,
    ) -> Result<InstallReceipt> {
        caller.require_hub()?;
        self.store
            .install_app(&self.package(app_id, version)?.package(), consent)
    }

    pub fn rollback_app(&self, caller: &Caller, app_id: &str) -> Result<RollbackReceipt> {
        caller.require_hub()?;
        Ok(RollbackReceipt {
            active_version: self.store.rollback_app(app_id)?,
            app_id: app_id.to_owned(),
        })
    }

    pub fn window_isolation_policy(
        &self,
        caller: &Caller,
        app_id: &str,
    ) -> Result<WindowIsolationPolicy> {
        caller.require_hub()?;
        self.window_policy(app_id)
    }

    /// Answer one `osiapp://` request of the webview with this label.
    pub fn serve(&self, method: &str, uri: &str, window_label: &str) -> AppResponse {
        OsiAppProtocolHandler::new(self.store.clone()).handle(
            method,
            uri,
            Some(window_label),
            self.is_offline(),
        )
    }

    pub async fn eln_request<T: ProxyTransport>(
        &self,
        caller: &Caller,
        transport: &T,
        request: &ElnApiRequest,
    ) -> Result<ProxyApiResponse> {
        self.proxy.apply_policy(&PrivacyShield::new(self.tier()));
        if let Caller::Studio(slug) = caller {
            let policy = self.window_policy(slug)?;
            if policy.strict_offline {
                return Err(OsiError::new(
                    ErrorCode::StrictOfflineBlocked,
                    "Strict offline policy blocks this operation",
                ));
            }
            let capability = policy.capability;
            if !capability.allows_command("osi-store:proxy_eln_request")
                || !capability.allows_host(&eln_request_host(&self.proxy, request)?)
            {
                return Err(denied("The studio's manifest does not list this host"));
            }
        }
        execute_eln_request(&self.proxy, transport, request).await
    }

    pub async fn ollama_request<T: ProxyTransport>(
        &self,
        caller: &Caller,
        transport: &T,
        request: &OllamaApiRequest,
    ) -> Result<ProxyApiResponse> {
        self.proxy.apply_policy(&PrivacyShield::new(self.tier()));
        if let Caller::Studio(slug) = caller {
            if !self
                .window_policy(slug)?
                .capability
                .allows_command("osi-store:proxy_ollama_request")
            {
                return Err(denied("The studio's manifest does not list local Ollama"));
            }
        }
        execute_ollama_request(&self.proxy, transport, request).await
    }

    pub fn inspect_clients(&self, caller: &Caller) -> Result<Vec<ClientStatus>> {
        caller.require_hub()?;
        Ok(inspect_all_clients_with_home(
            &self.config.vault_root,
            &self.config.repo_root,
            self.config.client_home.as_deref(),
        ))
    }

    /// Write AI client configs. The page picks the clients; command, vault and tier are the host's.
    pub fn connect(&self, caller: &Caller, request: &ConnectRequest) -> Result<ConnectReport> {
        caller.require_hub()?;
        let mut targets = Vec::new();
        for name in &request.targets {
            for target in AgentTarget::parse(name)? {
                if !targets.contains(&target) {
                    targets.push(target);
                }
            }
        }
        if targets.is_empty() {
            return Err(OsiError::invalid("Pick at least one AI client"));
        }
        let mut options = ConnectOptions::for_targets(
            targets,
            self.config.vault_root.clone(),
            self.config.repo_root.clone(),
        );
        options.dry_run = request.dry_run;
        options.privacy = self.tier();
        options.home_override = self.config.client_home.clone();
        if let Some(command) = &self.config.cli_command {
            options.command = command.to_string_lossy().into_owned();
        }
        run_connect(&options)
    }

    pub fn broker_list_packs(&self, caller: &Caller) -> Result<Vec<HubPackDescriptor>> {
        caller.require_hub()?;
        let catalog = PackCatalog::load_with_osi_home(
            &self.config.repo_root,
            Some(&self.config.osi_home),
        )?;
        let mut out: Vec<HubPackDescriptor> = catalog
            .iter()
            .map(|(_, pack)| HubPackDescriptor {
                id: pack.manifest.id.clone(),
                name: pack.manifest.name.clone(),
                version: pack.manifest.version.clone(),
                discipline: pack.manifest.discipline.clone(),
                runtime: pack.manifest.runtime.clone(),
                privacy_floor: pack.privacy_floor,
                preflight: catalog.preflight_pack(pack),
                capabilities: pack.manifest.capabilities.clone(),
            })
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    pub fn broker_run(
        &self,
        caller: &Caller,
        request: &HubBrokerRunRequest,
    ) -> Result<OsiRunEnvelope> {
        caller.require_hub()?;
        let (vault, effective_tier) = self.open_project_vault(request.project.as_deref())?;
        let mut broker = self.open_broker(&vault, effective_tier)?;
        let env = broker.run(RunRequest {
            session_id: "hub-desktop".into(),
            app: request.app.clone(),
            tool: request.tool.clone(),
            args: request.args.clone(),
            input_id: None,
            design: request.design.clone(),
            inferential: request.inferential,
            require_calibration: request.require_calibration,
            dry_run: request.dry_run,
            host_launched: true,
            attested_local_model: true,
            target_path: request.target_path.as_deref().map(PathBuf::from),
        })?;
        if !request.dry_run {
            let run_policy_rel = format!("Runs/{}/osi-run-policy.json", env.run_id);
            let run_policy_bytes = serde_json::to_vec_pretty(&json!({
                "schemaVersion": "osi-run-policy.v1",
                "runId": env.run_id,
                "privacyTier": effective_tier,
            }))?;
            vault.write_atomic(&run_policy_rel, &run_policy_bytes)?;
            let run_rel = format!("Runs/{}/osi-run.json", env.run_id);
            let run_bytes = serde_json::to_vec_pretty(&env)?;
            vault.write_atomic(&run_rel, &run_bytes)?;
        }
        Ok(env)
    }

    pub fn broker_act_plan(
        &self,
        caller: &Caller,
        request: &HubBrokerActRequest,
    ) -> Result<ActOutcome> {
        caller.require_hub()?;
        let (vault, effective_tier) = self.open_project_vault(request.project.as_deref())?;
        let mut broker = self.open_broker(&vault, effective_tier)?;
        broker.act(ActRequest {
            session_id: "hub-desktop".into(),
            app: request.app.clone(),
            tool: request.tool.clone(),
            args: request.args.clone(),
            plan_id: None,
            approval_token: None,
            host_launched: true,
            attested_local_model: true,
            target_path: request.target_path.as_deref().map(PathBuf::from),
        })
    }

    pub fn broker_act_approve(
        &self,
        caller: &Caller,
        request: &HubBrokerApproveRequest,
    ) -> Result<ActOutcome> {
        caller.require_hub()?;
        let computed = canonical_sha256(&request.args)?;
        if computed != request.args_sha256 {
            return Err(OsiError::new(
                ErrorCode::PrivacyDenied,
                "Approved arguments digest does not match request payload",
            ));
        }
        let (vault, effective_tier) = self.open_project_vault(request.project.as_deref())?;
        let mut broker = self.open_broker(&vault, effective_tier)?;
        let token = broker.jobs().issue_app_approval(
            &request.app,
            &request.tool,
            &computed,
            None,
            60,
        )?;
        broker.act(ActRequest {
            session_id: "hub-desktop".into(),
            app: request.app.clone(),
            tool: request.tool.clone(),
            args: request.args.clone(),
            plan_id: Some(request.plan_id.clone()),
            approval_token: Some(token),
            host_launched: true,
            attested_local_model: true,
            target_path: request.target_path.as_deref().map(PathBuf::from),
        })
    }

    pub fn compile_recipe(
        &self,
        caller: &Caller,
        request: &HubCompileRecipeRequest,
    ) -> Result<Compiled> {
        caller.require_hub()?;
        let (vault, _) = self.open_project_vault(request.project.as_deref())?;
        let catalog = PackCatalog::load_with_osi_home(
            &self.config.repo_root,
            Some(&self.config.osi_home),
        )?;
        let packs: Packs = catalog
            .iter()
            .map(|(slug, loaded)| (slug.clone(), loaded.manifest.clone()))
            .collect();
        let recipe = parse_recipe(&request.recipe_yaml)?;
        recipe.compile(request.target, &packs, &vault)
    }

    fn open_project_vault(&self, project: Option<&str>) -> Result<(Vault, PrivacyTier)> {
        let base = Vault::new(&self.config.vault_root)?;
        let clean = project.map(str::trim).filter(|s| !s.is_empty());
        let vault = base.project(clean)?;
        let proj_policy = vault.root().join(".osi").join("privacy.yaml");
        let proj_tier = if proj_policy.is_file() {
            PrivacyShield::from_policy(&proj_policy).tier
        } else {
            PrivacyTier::SummaryOnly
        };
        let effective = PrivacyShield::effective(&[self.tier(), proj_tier], None).tier;
        Ok((vault, effective))
    }

    fn open_broker(&self, vault: &Vault, effective_tier: PrivacyTier) -> Result<Broker<LiveExecutor>> {
        let catalog = PackCatalog::load_with_osi_home(
            &self.config.repo_root,
            Some(&self.config.osi_home),
        )?;
        let jobs = JobStore::open(vault.root())?;
        let executor = LiveExecutor::new(catalog.clone(), Duration::from_secs(60));
        let mut broker = Broker::with_executor(vault.clone(), catalog, jobs, executor, effective_tier);
        if effective_tier == PrivacyTier::StrictOffline {
            broker.set_force_offline_worker_env(true);
        }
        Ok(broker)
    }

    fn package(&self, app_id: &str, version: Option<&str>) -> Result<PackageFiles> {
        PackageFiles::load(
            &self.config.osi_home,
            &self.config.packages,
            app_id,
            version,
        )
    }

    fn window_policy(&self, app_id: &str) -> Result<WindowIsolationPolicy> {
        WindowIsolationPolicy::new(&self.store, app_id, self.config.platform, self.is_offline())
    }
}
