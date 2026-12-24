//! The rules between the desktop webviews and the host: who may call what, and when.

mod support;

use osi_core::{ErrorCode, OsiError, Result};
use osi_platform_core::permissions::UpgradeConsentToken;
use osi_platform_core::proxy::{
    ElnApiRequest, OllamaApiRequest, OutboundRequest, OutboundResponse, ProxyTransport,
};
use osi_supervisor::{Caller, ConnectRequest, HostPlatform, HubBackend, HubConfig, PackagePaths};
use serde_json::json;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use support::{Fixture, Release};

/// Answers every request itself and counts them.
#[derive(Default)]
struct FakeNet(AtomicUsize);

impl ProxyTransport for FakeNet {
    async fn resolve(&self, _: &str, _: u16) -> Result<Vec<IpAddr>> {
        Ok(vec![Ipv4Addr::new(104, 18, 1, 1).into()])
    }
    async fn send(&self, _: OutboundRequest) -> Result<OutboundResponse> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(OutboundResponse {
            status: 200,
            ..Default::default()
        })
    }
}

fn run<T>(future: impl Future<Output = T>) -> T {
    let mut future = pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(value) = future.as_mut().poll(&mut context) {
            return value;
        }
    }
}

struct Hub {
    fx: Fixture,
    backend: HubBackend,
}

impl Hub {
    fn new(policy: Option<&str>) -> Self {
        let fx = Fixture::new();
        let vault = fx.home.path().join("OSI-Vault");
        fs::create_dir_all(vault.join(".osi")).unwrap();
        fs::create_dir_all(fx.home.path().join("user")).unwrap();
        let backend = HubBackend::new(HubConfig {
            osi_home: fx.osi_home(),
            vault_root: vault,
            repo_root: Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."),
            platform: HostPlatform::Linux,
            packages: PackagePaths::default(),
            cli_command: Some("/opt/osi/openscienceinfra".into()),
            client_home: Some(fx.home.path().join("user")),
        })
        .unwrap();
        let hub = Self { fx, backend };
        if let Some(tier) = policy {
            hub.set_policy(tier);
        }
        hub
    }

    fn policy_file(&self) -> PathBuf {
        self.fx.home.path().join("OSI-Vault/.osi/privacy.yaml")
    }

    fn set_policy(&self, tier: &str) {
        fs::write(self.policy_file(), format!("tier: {tier}\n")).unwrap();
    }

    fn eln(
        &self,
        caller: &Caller,
        net: &FakeNet,
        url: &str,
    ) -> std::result::Result<u16, ErrorCode> {
        let request: ElnApiRequest =
            serde_json::from_value(json!({"provider": "notion", "url": url, "method": "GET"}))
                .unwrap();
        run(self.backend.eln_request(caller, net, &request))
            .map(|r| r.status)
            .map_err(|e| e.code)
    }

    fn ollama(&self, caller: &Caller, net: &FakeNet) -> std::result::Result<u16, ErrorCode> {
        let request: OllamaApiRequest = serde_json::from_value(
            json!({"url": "http://127.0.0.1:11434/api/tags", "method": "GET"}),
        )
        .unwrap();
        run(self.backend.ollama_request(caller, net, &request))
            .map(|r| r.status)
            .map_err(|e| e.code)
    }
}

fn studio(slug: &str) -> Caller {
    Caller::Studio(slug.into())
}

fn code<T>(result: std::result::Result<T, OsiError>) -> ErrorCode {
    result.err().expect("the call must be refused").code
}

#[test]
fn the_caller_is_the_window_and_its_url_never_a_claim() {
    let ok = |label, url| Caller::identify(label, url).unwrap();
    for url in [
        "tauri://localhost",
        "http://tauri.localhost/index.html",
        "http://localhost:1420/",
        "tauri://localhost/settings/privacy/?tab=2#top",
    ] {
        assert_eq!(ok("main", url), Caller::Hub, "{url}");
    }
    assert_eq!(
        ok("studio-sigcurve", "osiapp://sigcurve/index.html"),
        studio("sigcurve")
    );
    assert_eq!(
        ok("studio-sigcurve", "http://osiapp.sigcurve/index.html"),
        studio("sigcurve")
    );
    assert_eq!(ok("studio-sigcurve", "about:blank"), studio("sigcurve"));
    // A studio shown inside the main window is still a studio.
    assert_eq!(
        ok("main", "tauri://localhost/studios/flowcyto/index.html"),
        studio("flowcyto")
    );
    assert_eq!(ok("main", "osiapp://flowcyto/"), studio("flowcyto"));
    for (label, url) in [
        ("studio-sigcurve", "osiapp://flowcyto/"),
        ("main", "https://example.org/"),
        ("main", "https://localhost.example.org/"),
        ("main", "about:blank"),
        ("other", "tauri://localhost"),
        // Tauri would serve FlowCyto's files for each of these.
        ("main", "tauri://localhost/%73tudios/flowcyto/index.html"),
        ("main", "tauri://localhost//studios/flowcyto/index.html"),
        ("main", "tauri://localhost/Studios/flowcyto/index.html"),
        ("main", "tauri://localhost/x/studios/flowcyto/"),
        ("main", "tauri://localhost//studios/pstash/"),
        ("main", "tauri://localhost/%73tudios/pstash/"),
        // Somebody else's page cannot name itself after a studio.
        ("main", "https://example.org/studios/flowcyto/"),
        ("main", "http://osiapp.flowcyto.example.org/"),
        // Userinfo, unexpected ports, foreign schemes, and studio windows on foreign pages must fail closed.
        ("main", "http://tauri.localhost:80@evil.example/"),
        ("main", "http://tauri.localhost:8080/"),
        ("main", "https://localhost:9999/x"),
        ("main", "evil://localhost/"),
        ("studio-pstash", "https://evil.example/"),
    ] {
        assert_eq!(
            code(Caller::identify(label, url)),
            ErrorCode::PrivacyDenied,
            "{label} {url}"
        );
    }
}

#[test]
fn only_the_hub_manages_apps_and_ai_clients() {
    let hub = Hub::new(Some("summary_only"));
    let release = Release::new("sigcurve", "0.3.2", |_| {});
    hub.fx.publish(1, &[&release]);
    let (backend, app) = (&hub.backend, studio("sigcurve"));
    let request = ConnectRequest {
        targets: vec!["all".into()],
        dry_run: true,
    };
    for refused in [
        code(backend.list_installed(&app)),
        code(backend.preview_permission_diff(&app, "sigcurve", None)),
        code(backend.install_verified(&app, "sigcurve", None, None)),
        code(backend.rollback_app(&app, "sigcurve")),
        code(backend.window_isolation_policy(&app, "sigcurve")),
        code(backend.inspect_clients(&app)),
        code(backend.connect(&app, &request)),
    ] {
        assert_eq!(refused, ErrorCode::PrivacyDenied);
    }
    assert!(
        backend
            .list_installed(&Caller::Hub)
            .unwrap()
            .apps
            .is_empty()
    );
}

#[test]
fn an_escalating_upgrade_needs_the_consent_the_preview_describes() {
    let hub = Hub::new(Some("summary_only"));
    let old = Release::new("sigcurve", "0.3.2", |_| {});
    let new = Release::new("sigcurve", "0.4.0", |m| {
        m["permissions"]["subprocess"] = true.into()
    });
    hub.fx.publish(1, &[&old]);
    let caller = Caller::Hub;
    hub.backend
        .install_verified(&caller, "sigcurve", None, None)
        .unwrap();
    hub.fx.publish(2, &[&new]);

    let preview = hub
        .backend
        .preview_permission_diff(&caller, "sigcurve", Some("0.4.0"))
        .unwrap();
    assert!(preview.requires_consent && preview.diff.subprocess_escalated);
    let install = |token: Option<&UpgradeConsentToken>| {
        hub.backend
            .install_verified(&caller, "sigcurve", Some("0.4.0"), token)
    };
    assert_eq!(code(install(None)), ErrorCode::ApprovalRequired);
    let wrong = UpgradeConsentToken::new("sigcurve", "0.3.2", "0.4.0", &"0".repeat(64));
    assert_eq!(code(install(Some(&wrong))), ErrorCode::ApprovalRequired);
    assert_eq!(hub.fx.active("sigcurve"), "0.3.2");

    let token = UpgradeConsentToken::new("sigcurve", "0.3.2", "0.4.0", &preview.diff.diff_sha256);
    install(Some(&token)).unwrap();
    assert_eq!(hub.fx.active("sigcurve"), "0.4.0");
    assert_eq!(
        hub.backend
            .rollback_app(&caller, "sigcurve")
            .unwrap()
            .active_version,
        "0.3.2"
    );

    let unknown = hub
        .backend
        .install_verified(&caller, "sigcurve", Some("9.9.9"), None);
    assert_eq!(code(unknown), ErrorCode::NotFound);
}

#[test]
fn proxy_calls_follow_the_vault_policy_and_the_signed_manifest() {
    let hub = Hub::new(None);
    let sigcurve = Release::new("sigcurve", "0.3.2", |_| {});
    let flowcyto = Release::new("flowcyto", "0.1.13", |m| {
        m["permissions"]["networkAllowlist"] = json!(["127.0.0.1:11434"]);
    });
    let pstash = Release::new("pstash", "0.1.0", |m| {
        m["permissions"]["networkAllowlist"] = json!(["api.notion.com"]);
        m["privacyFloor"] = "strict_offline".into();
    });
    let bondsmith = Release::new("bondsmith", "0.1.0", |m| {
        m["permissions"]["networkAllowlist"] = json!(["*.benchling.com"]);
    });
    hub.fx
        .publish(1, &[&sigcurve, &flowcyto, &pstash, &bondsmith]);
    for slug in ["sigcurve", "flowcyto", "pstash", "bondsmith"] {
        hub.backend
            .install_verified(&Caller::Hub, slug, None, None)
            .unwrap();
    }
    let net = FakeNet::default();
    let notion = "https://api.notion.com/v1/users/me";
    let sent = || net.0.load(Ordering::SeqCst);

    // No policy, and then a broken one: offline for everybody, the Hub included.
    for policy in [None, Some("tier: whatever\n")] {
        if let Some(text) = policy {
            fs::write(hub.policy_file(), text).unwrap();
        }
        assert_eq!(
            hub.eln(&Caller::Hub, &net, notion),
            Err(ErrorCode::StrictOfflineBlocked)
        );
        assert_eq!(
            hub.eln(&studio("sigcurve"), &net, notion),
            Err(ErrorCode::StrictOfflineBlocked)
        );
    }
    assert_eq!(sent(), 0);

    hub.set_policy("summary_only");
    assert_eq!(hub.eln(&studio("sigcurve"), &net, notion), Ok(200));
    assert_eq!(hub.eln(&Caller::Hub, &net, notion), Ok(200));
    assert_eq!(hub.ollama(&studio("flowcyto"), &net), Ok(200));
    assert_eq!(sent(), 3);

    // Not in the manifest, not installed, or offline by the app's own choice.
    assert_eq!(
        hub.eln(&studio("bondsmith"), &net, notion),
        Err(ErrorCode::PrivacyDenied)
    );
    assert_eq!(
        hub.eln(&studio("flowcyto"), &net, notion),
        Err(ErrorCode::PrivacyDenied)
    );
    assert_eq!(
        hub.ollama(&studio("sigcurve"), &net),
        Err(ErrorCode::PrivacyDenied)
    );
    assert_eq!(
        hub.eln(&studio("figsmith"), &net, notion),
        Err(ErrorCode::NotFound)
    );
    assert_eq!(
        hub.eln(&studio("pstash"), &net, notion),
        Err(ErrorCode::StrictOfflineBlocked)
    );
    assert_eq!(sent(), 3);

    // An edit of the policy counts from the next call.
    hub.set_policy("strict_offline");
    assert_eq!(
        hub.eln(&studio("sigcurve"), &net, notion),
        Err(ErrorCode::StrictOfflineBlocked)
    );
    assert_eq!(sent(), 3);

    // A vault that went missing has no policy at all.
    hub.set_policy("summary_only");
    fs::rename(
        hub.fx.home.path().join("OSI-Vault"),
        hub.fx.home.path().join("moved"),
    )
    .unwrap();
    assert_eq!(
        hub.eln(&Caller::Hub, &net, notion),
        Err(ErrorCode::StrictOfflineBlocked)
    );
    assert_eq!(sent(), 3);
}

#[test]
fn a_studio_window_gets_its_own_files_and_the_policy_of_the_moment() {
    let hub = Hub::new(None);
    let sigcurve = Release::new("sigcurve", "0.3.2", |_| {});
    let offline = Release::new("pstash", "0.1.0", |m| {
        m["permissions"]["networkAllowlist"] = json!(["api.notion.com"]);
        m["privacyFloor"] = "strict_offline".into();
    });
    hub.fx.publish(1, &[&sigcurve, &offline]);
    hub.backend
        .install_verified(&Caller::Hub, "pstash", None, None)
        .unwrap();
    hub.backend
        .install_verified(&Caller::Hub, "sigcurve", None, None)
        .unwrap();
    let get = |label: &str| {
        hub.backend
            .serve("GET", "osiapp://sigcurve/index.html", label)
    };
    let csp = |label: &str| {
        get(label)
            .header("Content-Security-Policy")
            .unwrap()
            .to_owned()
    };

    assert!(csp("studio-sigcurve").contains("connect-src 'none'"));
    assert!(
        hub.backend
            .window_isolation_policy(&Caller::Hub, "sigcurve")
            .unwrap()
            .strict_offline
    );
    hub.set_policy("summary_only");
    assert!(csp("studio-sigcurve").contains("https://api.notion.com"));
    let page = hub
        .backend
        .serve("GET", "osiapp://pstash/index.html", "studio-pstash");
    let csp = page.header("Content-Security-Policy").unwrap();
    assert!(
        csp.contains("connect-src 'none'"),
        "the app chose to stay offline"
    );
    assert_eq!(get("studio-flowcyto").status, 403);
    assert_eq!(get("main").status, 403);
}

#[test]
fn connect_writes_the_hosts_command_vault_and_tier() {
    let hub = Hub::new(Some("strict_offline"));
    let connect = |targets: &[&str], dry_run| {
        let targets = targets.iter().map(|t| (*t).to_owned()).collect();
        hub.backend
            .connect(&Caller::Hub, &ConnectRequest { targets, dry_run })
    };
    assert_eq!(code(connect(&[], true)), ErrorCode::InvalidArgument);
    assert_eq!(code(connect(&["emacs"], true)), ErrorCode::InvalidArgument);
    let report = connect(&["cursor", "all"], true).unwrap();
    assert!(report.dry_run);
    assert_eq!(
        report.targets.len(),
        8,
        "a client named twice is written once"
    );
    let user = hub.fx.home.path().join("user");
    assert!(
        report
            .targets
            .iter()
            .all(|t| !t.written && t.config_path.starts_with(&user))
    );
    assert!(
        fs::read_dir(&user).unwrap().next().is_none(),
        "a dry run writes nothing"
    );
    assert_eq!(hub.backend.inspect_clients(&Caller::Hub).unwrap().len(), 8);

    // A page cannot add its own command or paths.
    let extra = json!({"targets": ["cursor"], "command": "/tmp/evil"});
    assert!(serde_json::from_value::<ConnectRequest>(extra).is_err());
}
