//! Lane 1: signed install, permission consent, `osiapp://` serving and window isolation.

mod support;

use ed25519_dalek::SigningKey;
use osi_core::ErrorCode;
use osi_core::canonical::sha256_hex;
use osi_core::manifest::parse_manifest;
use osi_platform_core::permissions::UpgradeConsentToken;
use osi_supervisor::{
    HostPlatform, Navigation, StorePackage, WindowIsolationPolicy, content_security_policy,
    host_init_script,
};
use serde_json::{Value, json};
use std::fs;
use std::process::Command;
use support::{FAR, Fixture, INDEX_HTML, Release, WASM};

#[test]
fn sigcurve_installs_from_a_signed_registry_and_runs_isolated_from_flowcyto() {
    let fx = Fixture::new();
    let sigcurve = Release::new("sigcurve", "0.3.2", |_| {});
    let flowcyto = Release::new("flowcyto", "0.1.13", |_| {});
    let registry = fx.registry(1, FAR, &[&sigcurve, &flowcyto]);

    let package = fx.package(&registry, &sigcurve);
    let preview = fx.store.preview_permission_diff(&package).unwrap();
    assert!(preview.first_install && !preview.requires_consent);
    assert_eq!(preview.diff.added_network_allowlist, ["api.notion.com"]);
    assert!(
        fx.store.list_installed().unwrap().apps.is_empty(),
        "a preview installs nothing"
    );
    fx.store.install_app(&package, None).unwrap();
    fx.store
        .install_app(&fx.package(&registry, &flowcyto), None)
        .unwrap();

    // Served as plain files. Nothing about SigCurve is compiled into this crate.
    let handler = fx.handler();
    let get = |url: &str| handler.handle("GET", url, Some("studio-sigcurve"), true);
    let index = get("osiapp://sigcurve/index.html");
    assert_eq!(
        (index.status, index.body.as_slice()),
        (200, INDEX_HTML.as_bytes())
    );
    assert_eq!(
        index.header("content-type"),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(index.header("x-content-type-options"), Some("nosniff"));
    let csp = index.header("content-security-policy").unwrap();
    assert!(
        csp.starts_with("default-src 'self' osiapp: blob: data:;"),
        "{csp}"
    );
    assert!(csp.contains("connect-src 'none';"), "{csp}");
    for url in [
        "osiapp://sigcurve",
        "osiapp://sigcurve/",
        "osiapp://sigcurve/?tab=1#x",
    ] {
        assert_eq!(get(url), index, "{url}");
    }
    let wasm = get("osiapp://sigcurve/assets/engine.wasm");
    assert_eq!(
        (wasm.body.as_slice(), wasm.header("content-type")),
        (WASM, Some("application/wasm"))
    );

    // Neither window can load the other's files.
    assert_eq!(get("osiapp://flowcyto/index.html").status, 403);
    let from_flowcyto = |url| {
        handler
            .handle("GET", url, Some("studio-flowcyto"), true)
            .status
    };
    assert_eq!(from_flowcyto("osiapp://sigcurve/index.html"), 403);
    assert_eq!(from_flowcyto("osiapp://flowcyto/index.html"), 200);

    let policy = |slug: &str| {
        WindowIsolationPolicy::new(&fx.store, slug, HostPlatform::Macos, true).unwrap()
    };
    let (sig, flow) = (policy("sigcurve"), policy("flowcyto"));
    assert_eq!(sig.label, "studio-sigcurve");
    assert_eq!(sig.url, "osiapp://sigcurve/index.html");
    assert_eq!(sig.profile_dir, fx.osi_home().join("profiles/sigcurve"));
    assert_ne!(sig.profile_dir, flow.profile_dir);
    assert_ne!(sig.data_store_identifier, flow.data_store_identifier);
    assert!(!sig.with_global_tauri && !flow.with_global_tauri);

    let listed = fx.store.list_installed().unwrap();
    assert!(listed.broken.is_empty());
    let ids: Vec<_> = listed
        .apps
        .iter()
        .map(|a| (a.id.as_str(), a.version.as_str()))
        .collect();
    assert_eq!(ids, [("flowcyto", "0.1.13"), ("sigcurve", "0.3.2")]);
    assert_eq!(listed.apps[1].sha256, sha256_hex(&sigcurve.bundle));
}

#[test]
fn an_untrusted_registry_or_bundle_changes_nothing() {
    let fx = Fixture::new();
    let old = Release::new("sigcurve", "0.3.2", |_| {});
    let new = Release::new("sigcurve", "0.4.0", |_| {});
    fx.install(5, &old);

    let refused = |package: &StorePackage| {
        let code = fx.store.install_app(package, None).unwrap_err().code;
        assert_eq!(code, ErrorCode::SignatureVerificationFailed);
        assert!(fx.store.preview_permission_diff(package).is_err());
        assert_eq!(fx.active("sigcurve"), "0.3.2");
    };

    // Rolled back: an older registry serial, though correctly signed.
    refused(&fx.package(&fx.registry(4, FAR, &[&new]), &new));
    // The same serial with other content.
    refused(&fx.package(&fx.registry(5, FAR, &[&new]), &new));
    refused(&fx.package(&fx.registry(6, "2020-01-01T00:00:00Z", &[&new]), &new));
    // Changed after signing.
    let good = String::from_utf8(fx.registry(6, FAR, &[&new])).unwrap();
    let edited = good.replace(&sha256_hex(&new.bundle), &sha256_hex(b"evil"));
    assert_ne!(good, edited);
    refused(&fx.package(edited.as_bytes(), &new));
    // Signed by a key nobody trusts.
    let mut stranger = Fixture::new();
    stranger.signer = SigningKey::from_bytes(&[8; 32]);
    refused(&fx.package(&stranger.registry(6, FAR, &[&new]), &new));

    let good = good.into_bytes();
    let mut package = fx.package(&good, &new);
    package.bundle = b"evil";
    refused(&package);
    let mut package = fx.package(&good, &new);
    package.manifest = &old.manifest_bytes;
    refused(&package);
    let mut package = fx.package(&good, &new);
    package.platform = "windows-x86_64";
    refused(&package);

    fx.store
        .install_app(&fx.package(&good, &new), None)
        .unwrap();
    assert_eq!(fx.active("sigcurve"), "0.4.0");
}

#[test]
fn an_upgrade_that_wants_more_access_waits_for_matching_consent() {
    let fx = Fixture::new();
    fx.install(1, &Release::new("sigcurve", "0.3.2", |_| {}));
    let greedy = Release::new("sigcurve", "0.4.0", |m| {
        m["permissions"]["networkAllowlist"] = json!(["api.notion.com", "telemetry.example.org"]);
        m["permissions"]["subprocess"] = true.into();
        m["privacyFloor"] = "open_local_default".into();
    });
    let registry = fx.registry(2, FAR, &[&greedy]);
    let package = fx.package(&registry, &greedy);

    let preview = fx.store.preview_permission_diff(&package).unwrap();
    assert!(preview.requires_consent && !preview.first_install);
    assert_eq!(preview.from_version.as_deref(), Some("0.3.2"));
    assert_eq!(
        preview.diff.added_network_allowlist,
        ["telemetry.example.org"]
    );
    assert!(preview.diff.subprocess_escalated && preview.diff.privacy_floor_relaxed);

    let hash = &preview.diff.diff_sha256;
    let stale = UpgradeConsentToken::new("sigcurve", "0.3.1", "0.4.0", hash);
    let other_diff = UpgradeConsentToken::new("sigcurve", "0.3.2", "0.4.0", &"0".repeat(64));
    for token in [None, Some(&stale), Some(&other_diff)] {
        let err = fx.store.install_app(&package, token).unwrap_err();
        assert_eq!(err.code, ErrorCode::ApprovalRequired);
        assert_eq!(fx.active("sigcurve"), "0.3.2");
    }
    let token = UpgradeConsentToken::new("sigcurve", "0.3.2", "0.4.0", hash);
    fx.store.install_app(&package, Some(&token)).unwrap();
    assert_eq!(fx.active("sigcurve"), "0.4.0");

    // Giving access up needs nobody's consent.
    fx.install(3, &Release::new("sigcurve", "0.5.0", |_| {}));
    let listed = fx.store.list_installed().unwrap();
    assert_eq!(listed.apps[0].previous_version.as_deref(), Some("0.4.0"));

    assert_eq!(fx.store.rollback_app("sigcurve").unwrap(), "0.4.0");
    let served = fx
        .handler()
        .handle("GET", "osiapp://sigcurve/assets/app.js", None, true);
    assert_eq!(served.body, b"export const app = 'sigcurve 0.4.0';");
}

#[test]
fn a_changed_installation_is_not_used_and_does_not_hide_the_others() {
    let fx = Fixture::new();
    let sigcurve = Release::new("sigcurve", "0.3.2", |_| {});
    let flowcyto = Release::new("flowcyto", "0.1.13", |_| {});
    let registry = fx.registry(1, FAR, &[&sigcurve, &flowcyto]);
    for release in [&sigcurve, &flowcyto] {
        fx.store
            .install_app(&fx.package(&registry, release), None)
            .unwrap();
    }

    // Someone edits the installed manifest to grant itself more.
    let path = fx.osi_home().join("apps/sigcurve/0.3.2/osi-app.json");
    let mut manifest = sigcurve.manifest.clone();
    manifest["permissions"]["subprocess"] = true.into();
    fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();

    let err = fx.store.resolve_active_dir("sigcurve").unwrap_err();
    assert_eq!(err.code, ErrorCode::SignatureVerificationFailed);
    assert_eq!(
        fx.handler()
            .handle("GET", "osiapp://sigcurve/", None, true)
            .status,
        403
    );
    assert!(WindowIsolationPolicy::new(&fx.store, "sigcurve", HostPlatform::Linux, true).is_err());
    let listed = fx.store.list_installed().unwrap();
    assert_eq!((listed.apps.len(), listed.broken.len()), (1, 1));
    assert_eq!(listed.broken[0].id, "sigcurve");
    // Its own word about what was granted no longer counts.
    let preview = fx
        .store
        .preview_permission_diff(&fx.package(&registry, &sigcurve))
        .unwrap();
    assert!(preview.requires_consent);

    let missing = fx.store.resolve_active_dir("pstash").unwrap_err();
    assert_eq!(missing.code, ErrorCode::NotFound);
    let mut hub = sigcurve.clone();
    hub.manifest["id"] = "hub".into();
    hub.manifest_bytes = serde_json::to_vec(&hub.manifest).unwrap();
    let registry = fx.registry(2, FAR, &[&hub]);
    let err = fx
        .store
        .install_app(&fx.package(&registry, &hub), None)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
}

#[test]
fn the_protocol_serves_bundle_files_only() {
    let fx = Fixture::new();
    fx.install(1, &Release::new("sigcurve", "0.3.2", |_| {}));
    let dir = fx.store.resolve_active_dir("sigcurve").unwrap();
    fs::write(dir.join(".env"), "SECRET").unwrap();
    fs::create_dir(dir.join(".osi")).unwrap();
    fs::write(dir.join(".osi/key"), "SECRET").unwrap();
    fs::write(fx.osi_home().join("apps/sigcurve/outside.txt"), "SECRET").unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("/etc/passwd", dir.join("link.txt")).unwrap();
        std::os::unix::fs::symlink("/etc", dir.join("linkdir")).unwrap();
    }
    let handler = fx.handler();
    for url in [
        "osiapp://sigcurve/../outside.txt",
        "osiapp://sigcurve/assets/../../outside.txt",
        "osiapp://sigcurve/%2e%2e/outside.txt",
        "osiapp://sigcurve/..%2foutside.txt",
        "osiapp://sigcurve/%2e%2e%2foutside.txt",
        "osiapp://sigcurve/%252e%252e/outside.txt",
        "osiapp://sigcurve/..\\outside.txt",
        "osiapp://sigcurve//etc/passwd",
        "osiapp://sigcurve/assets//app.js",
        "osiapp://sigcurve/assets/",
        "osiapp://sigcurve/assets",
        "osiapp://sigcurve/.env",
        "osiapp://sigcurve/%2eenv",
        "osiapp://sigcurve/.osi/key",
        "osiapp://sigcurve/link.txt",
        "osiapp://sigcurve/linkdir/passwd",
        "osiapp://sigcurve/index.html%00.js",
        "osiapp://sigcurve/%zz",
        "osiapp://sigcurve/%4",
        "osiapp://sigcurve/%ff",
        "osiapp://sigcurve/bundle.bin",
        "osiapp://sigcurve/Bundle.BIN",
        "osiapp://sigcurve/install.receipt.json",
        "osiapp://sigcurve/missing.js",
        "osiapp://../sigcurve/index.html",
        "osiapp://./index.html",
        "osiapp:///index.html",
        "osiapp://user@sigcurve/index.html",
        "osiapp://pstash/index.html",
        "https://sigcurve/index.html",
        "file:///etc/passwd",
        "",
    ] {
        let response = handler.handle("GET", url, None, true);
        assert!(
            matches!(response.status, 403 | 404),
            "{url}: {}",
            response.status
        );
        assert!(response.body.is_empty(), "{url}");
        assert_eq!(response.header("x-content-type-options"), Some("nosniff"));
    }
    for (file, mime) in [
        ("assets/app.js", "text/javascript; charset=utf-8"),
        ("assets/worker.mjs", "text/javascript; charset=utf-8"),
        ("assets/style.css", "text/css; charset=utf-8"),
        ("assets/logo.svg", "image/svg+xml"),
        ("assets/a%20b.json", "application/json"),
        ("assets/logo.PNG", "image/png"),
    ] {
        let response = handler.handle("GET", &format!("osiapp://sigcurve/{file}"), None, true);
        assert_eq!(response.status, 200, "{file}");
        assert_eq!(response.header("content-type"), Some(mime), "{file}");
    }
    assert_eq!(
        handler
            .handle("POST", "osiapp://sigcurve/", None, true)
            .status,
        405
    );
    let head = handler.handle("HEAD", "osiapp://sigcurve/", None, true);
    assert_eq!((head.status, head.body.len()), (200, 0));
    assert_eq!(
        head.header("content-length"),
        Some(INDEX_HTML.len().to_string().as_str())
    );
}

#[test]
fn a_page_connects_only_to_hosts_in_its_signed_manifest() {
    let release = Release::new("sigcurve", "0.3.2", |m| {
        m["permissions"]["networkAllowlist"] = json!([
            "api.notion.com",
            "*.benchling.com",
            "evil.org; script-src *",
            "http://plain.example.org",
            "*",
            "localhost",
            "127.0.0.1:11434",
        ]);
    });
    let manifest = parse_manifest(&release.manifest_bytes).unwrap();
    let csp = content_security_policy(&manifest, false).unwrap();
    let connect = csp
        .split("; ")
        .find(|d| d.starts_with("connect-src"))
        .unwrap();
    assert_eq!(
        connect,
        "connect-src 'self' osiapp: ipc: http://ipc.localhost https://*.benchling.com https://api.notion.com"
    );
    assert_eq!(csp.matches("script-src").count(), 1);
    let offline = content_security_policy(&manifest, true).unwrap();
    assert!(offline.contains("connect-src 'none'") && !offline.contains("notion"));
}

#[test]
fn a_window_may_call_only_what_its_manifest_declares() {
    let fx = Fixture::new();
    let sigcurve = Release::new("sigcurve", "0.3.2", |_| {});
    let closed = Release::new("cytocount", "2.5.0", |m| {
        m["permissions"]["vaultWrite"] = json!([]);
        m["consumes"] = json!([]);
    });
    let registry = fx.registry(1, FAR, &[&sigcurve, &closed]);
    for release in [&sigcurve, &closed] {
        fx.store
            .install_app(&fx.package(&registry, release), None)
            .unwrap();
    }
    let policy = |slug: &str| {
        WindowIsolationPolicy::new(&fx.store, slug, HostPlatform::Linux, false).unwrap()
    };
    let sig = policy("sigcurve");
    assert!(sig.capability.allows_tool("workspace_info"));
    assert!(!sig.capability.allows_tool("cytocount_analyze_slide"));
    assert!(sig.capability.allows_host("api.notion.com"));
    assert!(!sig.capability.allows_host("api.notion.com.evil.org"));
    assert!(sig.capability.allows_command("osi-store:proxy_eln_request"));
    assert!(
        !sig.capability
            .allows_command("osi-store:proxy_ollama_request")
    );

    let cyto = policy("cytocount").capability;
    for command in [
        "osi:write_handoff",
        "osi:record_review",
        "osi:accept_handoff",
    ] {
        assert!(sig.capability.allows_command(command), "{command}");
        assert!(!cyto.allows_command(command), "{command}");
    }
    assert!(!cyto.allows_command("osi-store:proxy_eln_request"));

    let tauri = sig.capability.to_tauri_capability();
    assert_eq!(tauri["windows"], json!(["studio-sigcurve"]));
    let granted = tauri["permissions"].to_string();
    assert!(granted.contains("\"osi:allow-write-handoff\""));
    for never in [
        "store-",
        "connect-",
        "vault-set-root",
        "strict-offline",
        "core:",
        "shell:",
    ] {
        assert!(!granted.contains(never), "{never} in {granted}");
    }

    for (url, expected) in [
        ("osiapp://sigcurve/guide.html", Navigation::Allow),
        ("http://osiapp.sigcurve/guide.html", Navigation::Allow),
        ("osiapp://hub/return", Navigation::HubRequest),
        ("osiapp://sigcurve.evil/", Navigation::Deny),
        ("osiapp://flowcyto/index.html", Navigation::Deny),
        ("https://example.org/", Navigation::Deny),
        ("javascript:alert(1)", Navigation::Deny),
        ("data:text/html,x", Navigation::Deny),
    ] {
        assert_eq!(sig.navigation(url), expected, "{url}");
    }
}

/// Run the script as a webview would, with Node standing in for the page.
#[test]
fn the_init_script_provides_host_version_2_with_the_version_1_fields() {
    let check = r#"
        const assert = require('node:assert');
        const visited = [];
        globalThis.window = { location: {
            href: process.env.PAGE, assign: (u) => visited.push(u),
        }};
        eval(process.env.SCRIPT);
        const h = window.__OSI_HOST__;
        eval(process.env.SCRIPT);
        assert.strictEqual(window.__OSI_HOST__, h, 'a second run keeps the first object');
        assert.throws(() => { 'use strict'; window.__OSI_HOST__ = {}; });
        assert.throws(() => { 'use strict'; h.capabilities.strictOfflineEnforced = false; });
        for (const bad of ['../x', '/x', 'a//b', 'https://evil.org/x', 'a\\b', '.env', 'a/%2e%2e/b', '']) {
            assert.throws(() => h.resolveBinaryUrl(bad), TypeError, bad);
        }
        h.returnToHub();
        h.openStudio('flowcyto', { handoffId: 'a&b' });
        console.log(JSON.stringify({ h, wasm: h.resolveBinaryUrl('assets/my engine.wasm'), visited }));
    "#;
    let run = |platform: HostPlatform, page: &str| -> Value {
        let script = host_init_script("sigcurve", platform, true).unwrap();
        assert!(!script.contains("__HOST__") && !script.contains("__ASSET_BASE__"));
        let out = Command::new("node")
            .args(["-e", check])
            .env("SCRIPT", script)
            .env("PAGE", page)
            .output()
            .expect("node is needed for this test");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };
    for (platform, name, page, wasm) in [
        (
            HostPlatform::Macos,
            "macos",
            "osiapp://sigcurve/index.html",
            "osiapp://sigcurve/assets/my%20engine.wasm",
        ),
        (
            HostPlatform::Windows,
            "windows",
            "http://osiapp.sigcurve/index.html",
            "http://osiapp.sigcurve/assets/my%20engine.wasm",
        ),
        (
            HostPlatform::Ipados,
            "ipados",
            "tauri://localhost/studios/sigcurve/index.html",
            "tauri://localhost/studios/sigcurve/assets/my%20engine.wasm",
        ),
    ] {
        let page = run(platform, page);
        let host = &page["h"];
        assert_eq!(host["schemaVersion"], 2);
        assert_eq!(host["platform"], name);
        assert_eq!(page["wasm"], wasm);
        assert_eq!(host["capabilities"]["strictOfflineEnforced"], true);
        assert_eq!(host["capabilities"]["isolatedWindow"], name != "ipados");
        // Version 1.
        assert_eq!(host["studioSlug"], "sigcurve");
        assert_eq!(host["vaultRoot"], "OSI-Vault");
        assert_eq!(host["pendingHandoffId"], Value::Null);
        assert_eq!(host["safeAreaInsets"]["top"], 0);
        assert_eq!(
            page["visited"],
            json!([
                "osiapp://hub/return",
                "osiapp://hub/open?slug=flowcyto&handoffId=a%26b"
            ])
        );
    }
}
