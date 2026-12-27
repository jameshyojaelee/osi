#[path = "../../osi-supervisor/tests/support/mod.rs"]
mod support;

use super::*;
use osi_core::{ErrorCode, OsiError};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use support::{Fixture, INDEX_HTML, Release};
use tauri::test::{MockRuntime, mock_builder, mock_context, noop_assets};
use tauri::utils::acl::capability::Capability;

fn crates() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap()
}

/// Every string literal between `start` and `end` in the source.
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

fn declared_commands(plugin: &str) -> BTreeSet<String> {
    let build = fs::read_to_string(crates().join(plugin).join("build.rs")).unwrap();
    quoted(&build, "const COMMANDS: &[&str] = &[", "];")
}

fn app(fx: &Fixture) -> tauri::App<MockRuntime> {
    let user = fx.home.path().join("user");
    fs::create_dir_all(&user).unwrap();
    let config = HubConfig {
        osi_home: fx.osi_home(),
        vault_root: fx.home.path().join("OSI-Vault"),
        repo_root: crates().parent().unwrap().to_path_buf(),
        platform: HostPlatform::Linux,
        packages: PackagePaths::default(),
        cli_command: None,
        client_home: Some(user),
    };
    mock_builder()
        .plugin(init(config))
        .build(mock_context(noop_assets()))
        .unwrap()
}

fn window(app: &tauri::App<MockRuntime>, label: &str, url: &str) -> Webview<MockRuntime> {
    let url = tauri::WebviewUrl::External(url.parse().unwrap());
    let window = tauri::WebviewWindowBuilder::new(app, label, url)
        .build()
        .unwrap();
    AsRef::<Webview<MockRuntime>>::as_ref(&window).clone()
}

fn code<T>(result: std::result::Result<T, OsiError>) -> ErrorCode {
    result.err().expect("the call must be refused").code
}

#[test]
fn commands_match_in_build_handler_and_default_permissions() {
    let commands = declared_commands("tauri-plugin-osi-store");
    let source = fs::read_to_string(crates().join("tauri-plugin-osi-store/src/lib.rs")).unwrap();
    let handler = source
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
    assert_eq!(handled, commands);

    let default =
        fs::read_to_string(crates().join("tauri-plugin-osi-store/permissions/default.toml"));
    let default: toml::Value = toml::from_str(&default.unwrap()).unwrap();
    let granted: BTreeSet<_> = default["default"]["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p.as_str().unwrap().to_owned())
        .collect();
    let expected: BTreeSet<_> = commands
        .iter()
        .map(|c| format!("allow-{}", c.replace('_', "-")))
        .collect();
    assert_eq!(granted, expected);
    for forbidden in ["vault_set_root", "set_strict_offline", "set_privacy_tier"] {
        assert!(
            !commands.contains(forbidden) && !source.contains(forbidden),
            "{forbidden}"
        );
    }
}

#[test]
fn a_studio_capability_is_valid_for_tauri_and_names_real_commands() {
    let fx = Fixture::new();
    let releases = [
        Release::new("sigcurve", "0.3.2", |_| {}),
        Release::new("flowcyto", "0.1.13", |m| {
            m["permissions"]["networkAllowlist"] = json!(["127.0.0.1:11434"]);
        }),
    ];
    fx.publish(1, &[&releases[0], &releases[1]]);
    let app = app(&fx);
    let main = window(&app, "main", "tauri://localhost/");
    let mut used = BTreeSet::new();
    for slug in ["sigcurve", "flowcyto"] {
        store_install_verified(main.clone(), app.state(), slug.into(), None, None).unwrap();
        let policy =
            store_get_window_isolation_policy(main.clone(), app.state(), slug.into()).unwrap();
        let value: Value = policy.capability.to_tauri_capability();
        let capability: Capability = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(capability.windows, [format!("studio-{slug}")]);
        assert_eq!(
            capability.permissions.len(),
            policy.capability.commands.len()
        );
        used.extend(policy.capability.commands);
    }
    for command in &used {
        let (plugin, name) = command.split_once(':').unwrap();
        assert!(
            declared_commands(&format!("tauri-plugin-{plugin}")).contains(name),
            "{command}"
        );
    }
    assert!(used.contains("osi-store:proxy_eln_request"));
    assert!(used.contains("osi-store:proxy_ollama_request"));
    assert!(
        !used
            .iter()
            .any(|c| c.contains(":store_") || c.contains(":connect_"))
    );
}

#[test]
fn the_window_decides_what_a_command_does() {
    let fx = Fixture::new();
    fx.publish(1, &[&Release::new("sigcurve", "0.3.2", |_| {})]);
    let app = app(&fx);
    let main = window(&app, "main", "tauri://localhost/");
    let studio = window(&app, "studio-sigcurve", "osiapp://sigcurve/index.html");

    let preview =
        store_preview_permission_diff(main.clone(), app.state(), "sigcurve".into(), None).unwrap();
    assert!(preview.first_install);
    store_install_verified(main.clone(), app.state(), "sigcurve".into(), None, None).unwrap();
    assert_eq!(
        store_list_installed(main.clone(), app.state())
            .unwrap()
            .apps
            .len(),
        1
    );
    assert_eq!(
        connect_inspect_clients(main.clone(), app.state())
            .unwrap()
            .len(),
        9
    );

    assert_eq!(
        code(store_list_installed(studio.clone(), app.state())),
        ErrorCode::PrivacyDenied
    );
    let rollback = store_rollback_app(studio.clone(), app.state(), "sigcurve".into());
    assert_eq!(code(rollback), ErrorCode::PrivacyDenied);
    let request = ConnectRequest {
        targets: vec!["cursor".into()],
        dry_run: true,
    };
    assert_eq!(
        code(connect_run(studio.clone(), app.state(), request.clone())),
        ErrorCode::PrivacyDenied
    );
    assert!(connect_run(main, app.state(), request).unwrap().dry_run);

    // This vault does not exist, so there is no policy and nothing leaves the machine.
    let request = serde_json::from_value(
        json!({"provider": "notion", "url": "https://api.notion.com/v1/users/me", "method": "GET"}),
    )
    .unwrap();
    let refused = tauri::async_runtime::block_on(proxy_eln_request(studio, app.state(), request));
    assert_eq!(code(refused), ErrorCode::StrictOfflineBlocked);

    let page = to_http(app.state::<HubBackend>().serve(
        "GET",
        "osiapp://sigcurve/index.html",
        "studio-sigcurve",
    ));
    assert_eq!(page.status(), 200);
    assert_eq!(page.body(), INDEX_HTML.as_bytes());
    assert!(
        page.headers()["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("connect-src 'none'")
    );
}

#[test]
fn hub_broker_and_recipe_commands_require_hub_and_list_real_packs() {
    let fx = Fixture::new();
    let app = app(&fx);
    let main = window(&app, "main", "tauri://localhost/");
    let studio = window(&app, "studio-sigcurve", "osiapp://sigcurve/index.html");

    // Studio windows cannot list broker packs, run/approve tools, or compile recipes
    assert_eq!(
        code(hub_broker_list_packs(studio.clone(), app.state())),
        ErrorCode::PrivacyDenied
    );
    let run_req = HubBrokerRunRequest {
        project: None,
        app: "lab-skills".into(),
        tool: "qpcr_quant".into(),
        args: json!({}),
        design: None,
        inferential: false,
        require_calibration: false,
        dry_run: true,
        target_path: None,
    };
    assert_eq!(
        code(hub_broker_run(studio.clone(), app.state(), run_req)),
        ErrorCode::PrivacyDenied
    );
    let approve_req = HubBrokerApproveRequest {
        project: None,
        plan_id: "plan_1".into(),
        app: "lab-skills".into(),
        tool: "qpcr_quant".into(),
        args: json!({}),
        args_sha256: "0".repeat(64),
        target_path: None,
    };
    assert_eq!(
        code(hub_broker_act_approve(studio.clone(), app.state(), approve_req.clone())),
        ErrorCode::PrivacyDenied
    );
    // Hub also refuses approval when args_sha256 mismatches payload
    assert_eq!(
        code(hub_broker_act_approve(main.clone(), app.state(), approve_req)),
        ErrorCode::PrivacyDenied
    );

    let packs = hub_broker_list_packs(main.clone(), app.state()).unwrap();
    assert!(!packs.is_empty(), "workspace packs/ should load into Hub catalog");
    assert!(packs.iter().any(|p| p.id == "lab-skills"));

    // Studio cannot call hub_compile_recipe
    let compile_req = HubCompileRecipeRequest {
        project: None,
        recipe_yaml: "osi: 1".into(),
        target: osi_core::recipe::Target::Slurm,
    };
    assert_eq!(
        code(hub_compile_recipe(studio, app.state(), compile_req)),
        ErrorCode::PrivacyDenied
    );
}
