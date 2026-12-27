//! The AI client installer against a sandbox home and scripted MCP servers.
#![cfg(unix)]

use osi_core::ErrorCode;
use osi_platform_core::agent_installer::{
    AgentTarget, ConnectOptions, run_connect, verify_live_mcp_handshake,
};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::tempdir;

const TOOLS: &str = r#"{"name":"osi_inspect"},{"name":"osi_find"},{"name":"osi_run"},{"name":"osi_act"},{"name":"osi_job"},{"name":"osi_vault"},{"name":"osi_open_gui"},{"name":"osi_install"}"#;

/// A shell script that answers `initialize` and `tools/list`, after running `extra`.
fn server(dir: &Path, extra: &str, tools: &str) -> String {
    let path = dir.join("server.sh");
    let script = format!(
        "{extra}\nread -r line\necho '{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{}}}}'\n\
         read -r line\nread -r line\necho '{{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{{\"tools\":[{tools}]}}}}'\nread -r line\n"
    );
    fs::write(&path, script).unwrap();
    path.to_string_lossy().into_owned()
}

#[test]
fn the_handshake_accepts_only_a_clean_server_with_every_tool() {
    let dir = tempdir().unwrap();
    let probe = |extra: &str, tools: &str| {
        let script = server(dir.path(), extra, tools);
        verify_live_mcp_handshake("sh", &[script], dir.path())
    };
    let proof = probe("", TOOLS).unwrap();
    assert!(proof.verified);
    assert_eq!((proof.tools_count, proof.stray_stdout_count), (8, 0));

    let refused = |extra, tools| probe(extra, tools).unwrap_err().code;
    assert_eq!(
        refused("echo 'server ready'", TOOLS),
        ErrorCode::SubprocessError
    );
    assert_eq!(
        refused("", r#"{"name":"osi_inspect"}"#),
        ErrorCode::NotFound
    );
    assert_eq!(refused("exit 0", TOOLS), ErrorCode::SubprocessError);
    let missing = verify_live_mcp_handshake("/no/such/openscienceinfra", &[], dir.path());
    assert_eq!(missing.unwrap_err().code, ErrorCode::SubprocessError);
}

/// Every file below `dir` with its mode and content.
fn snapshot(dir: &Path) -> Vec<(PathBuf, u32, Vec<u8>)> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(snapshot(&path));
        } else {
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            files.push((path.clone(), mode, fs::read(&path).unwrap()));
        }
    }
    files.sort();
    files
}

/// A home with one Cursor config, and options that connect `targets` to a server script.
fn sandbox(dir: &Path, targets: Vec<AgentTarget>, extra: &str) -> (PathBuf, ConnectOptions) {
    let home = dir.join("home");
    let cursor = home.join(".cursor/mcp.json");
    fs::create_dir_all(cursor.parent().unwrap()).unwrap();
    fs::write(&cursor, r#"{"mcpServers":{"mine":{"command":"echo"}}}"#).unwrap();
    fs::set_permissions(&cursor, fs::Permissions::from_mode(0o640)).unwrap();
    let script = server(dir, extra, TOOLS);
    let command = dir.join("openscienceinfra");
    fs::write(&command, format!("#!/bin/sh\nexec sh '{script}'\n")).unwrap();
    fs::set_permissions(&command, fs::Permissions::from_mode(0o755)).unwrap();
    let mut options = ConnectOptions::for_targets(targets, dir.join("vault"), dir.to_path_buf());
    options.home_override = Some(home.clone());
    options.command = command.to_string_lossy().into_owned();
    (home, options)
}

#[test]
fn a_failed_handshake_puts_every_config_back() {
    let dir = tempdir().unwrap();
    let (home, options) = sandbox(dir.path(), AgentTarget::all().to_vec(), "exit 0");
    let before = snapshot(&home);
    assert_eq!(before.len(), 1);
    let err = run_connect(&options).unwrap_err();
    assert_eq!(err.code, ErrorCode::SubprocessError);
    assert!(!err.message.contains("restored"), "{}", err.message);
    // The old Cursor file has its content and mode, and no new file is left behind.
    assert_eq!(snapshot(&home), before);

    // The same home connects once the server works, so the test above did write files.
    server(dir.path(), "", TOOLS);
    let report = run_connect(&options).unwrap();
    assert!(report.targets.iter().all(|t| t.written));
    assert_eq!(snapshot(&home).len(), 10, "9 configs and 1 backup");
}

#[test]
fn an_error_before_the_handshake_also_puts_configs_back() {
    let dir = tempdir().unwrap();
    let targets = vec![AgentTarget::Cursor, AgentTarget::Codex];
    let (home, options) = sandbox(dir.path(), targets, "");
    fs::create_dir(home.join(".codex")).unwrap();
    fs::write(home.join(".codex/config.toml"), "not [ toml").unwrap();
    let before = snapshot(&home);
    assert_eq!(
        run_connect(&options).unwrap_err().code,
        ErrorCode::InvalidArgument
    );
    assert_eq!(snapshot(&home), before);
}

#[test]
fn a_config_the_client_saved_meanwhile_is_not_overwritten() {
    let dir = tempdir().unwrap();
    let cursor = dir.path().join("home/.cursor/mcp.json");
    // Stands for a running client that saves its settings while the handshake is under way.
    let extra = format!("printf saved-by-client > '{}'\nexit 0", cursor.display());
    let (home, options) = sandbox(dir.path(), vec![AgentTarget::Cursor], &extra);
    let original = fs::read(&cursor).unwrap();
    let err = run_connect(&options).unwrap_err();
    assert_eq!(err.code, ErrorCode::SubprocessError);
    assert!(err.message.contains("could not be restored"));
    assert_eq!(fs::read(&cursor).unwrap(), b"saved-by-client");
    let files = snapshot(&home);
    assert_eq!(files.len(), 2);
    assert!(files.iter().any(|(_, _, bytes)| *bytes == original));
}

#[test]
fn an_explicit_home_ignores_the_config_folders_of_the_real_user() {
    const DECOY: &str = "OSI_TEST_DECOY";
    let Some(decoy) = std::env::var_os(DECOY) else {
        // Run this test again in a child process whose environment points at a decoy folder.
        let decoy = tempdir().unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap());
        child.args([
            "--exact",
            "an_explicit_home_ignores_the_config_folders_of_the_real_user",
        ]);
        for key in [
            DECOY,
            "CODEX_HOME",
            "XDG_CONFIG_HOME",
            "CLAUDE_CONFIG_DIR",
            "GEMINI_CLI_HOME",
            "APPDATA",
        ] {
            child.env(key, decoy.path());
        }
        let out = child.output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
        return;
    };

    let dir = tempdir().unwrap();
    let home = dir.path().join("home");
    fs::create_dir(&home).unwrap();
    let mut options = ConnectOptions::for_targets(
        AgentTarget::all().to_vec(),
        dir.path().join("vault"),
        dir.path().to_path_buf(),
    );
    options.home_override = Some(home.clone());
    options.dry_run = true;
    let report = run_connect(&options).unwrap();
    assert_eq!(report.targets.len(), 9);
    for target in &report.targets {
        assert!(
            target.config_path.starts_with(&home),
            "{}",
            target.config_path.display()
        );
    }
    assert!(
        fs::read_dir(decoy).unwrap().next().is_none(),
        "the decoy folder was written to"
    );
}

#[test]
fn reconnect_overwrites_stale_osi_env_prunes_pins_and_handles_jsonc_codex_inline_fifo_and_rel_tmp() {
    use osi_core::privacy::PrivacyTier;
    use osi_platform_core::agent_installer::{
        inspect_all_clients_with_home, reject_symlinks_in_path,
    };

    let dir = tempdir().unwrap();
    let home = dir.path().join("home");
    fs::create_dir_all(home.join(".cursor")).unwrap();
    fs::create_dir_all(home.join(".codex")).unwrap();

    // Seed VS Code / Cursor JSONC with comments, trailing commas, and a string containing `//`
    let cursor_path = home.join(".cursor/mcp.json");
    fs::write(
        &cursor_path,
        r#"{
  // leading comment
  "mcpServers": {
    /* keep sibling server */
    "other": {
      "command": "node",
      "args": ["https://example.invalid//path"],
    },
    "openscienceinfra": {
      "command": "old",
      "args": [],
      "env": {
        "USER_CUSTOM": "keep-me",
        "OSI_PRIVACY_TIER": "open_local_default",
        "OSI_PINNED_APPS": "sigcurve",
        "OSI_VAULT_ROOT": "/old/vault",
      },
    },
  },
}
"#,
    )
    .unwrap();

    // Seed Codex TOML with inline tables for mcp_servers and env
    let codex_path = home.join(".codex/config.toml");
    fs::write(
        &codex_path,
        r#"mcp_servers = { other = { command = "echo", args = ["hi"] }, openscienceinfra = { command = "old", args = [], env = { USER_CUSTOM = "keep-toml", OSI_PRIVACY_TIER = "open_local_default", OSI_PINNED_APPS = "sigcurve" } } }
"#,
    )
    .unwrap();

    let new_vault = dir.path().join("vault_new");
    let custom_osi_home = dir.path().join("osi_home_custom");
    let mut opts = ConnectOptions::for_targets(
        vec![AgentTarget::Cursor, AgentTarget::Codex],
        new_vault.clone(),
        dir.path().to_path_buf(),
    );
    opts.home_override = Some(home.clone());
    opts.codex_home_override = Some(home.join(".codex"));
    opts.privacy = PrivacyTier::StrictOffline;
    opts.pinned_slugs = Vec::new();
    opts.include_repo_arg = true;
    opts.osi_home_override = Some(custom_osi_home.clone());
    opts.dry_run = false;
    // Use scripted server for handshake
    let script = server(dir.path(), "", TOOLS);
    let command = dir.path().join("openscienceinfra");
    fs::write(&command, format!("#!/bin/sh\nexec sh '{script}'\n")).unwrap();
    fs::set_permissions(&command, fs::Permissions::from_mode(0o755)).unwrap();
    opts.command = command.to_string_lossy().into_owned();

    let report = run_connect(&opts).unwrap();
    assert!(report.ok && report.handshake.verified);

    // Cursor JSONC parsed, sibling kept, USER_CUSTOM kept, stale OSI_* overwritten/pruned
    let cursor_doc: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&cursor_path).unwrap()).unwrap();
    assert_eq!(
        cursor_doc["mcpServers"]["other"]["args"][0],
        "https://example.invalid//path"
    );
    let c_env = &cursor_doc["mcpServers"]["openscienceinfra"]["env"];
    assert_eq!(c_env["USER_CUSTOM"], "keep-me");
    assert_eq!(c_env["OSI_PRIVACY_TIER"], "strict_offline");
    assert_eq!(c_env["OSI_VAULT_ROOT"], new_vault.to_string_lossy().as_ref());
    assert_eq!(
        c_env["OSI_HOME"],
        custom_osi_home.to_string_lossy().as_ref()
    );
    assert!(
        c_env.get("OSI_PINNED_APPS").is_none(),
        "stale OSI_PINNED_APPS must be removed when unpinned"
    );
    let c_args = cursor_doc["mcpServers"]["openscienceinfra"]["args"]
        .as_array()
        .unwrap();
    assert!(c_args.iter().any(|v| v == "--osi-home"));
    assert!(c_args.iter().any(|v| v == "--repo"));

    // Codex inline TOML converted cleanly, sibling + USER_CUSTOM preserved, OSI_* written & pruned
    let codex_raw = fs::read_to_string(&codex_path).unwrap();
    let codex_doc: toml_edit::DocumentMut = codex_raw.parse().unwrap();
    assert!(codex_doc["mcp_servers"].get("other").is_some());
    let t_env = codex_doc["mcp_servers"]["openscienceinfra"]["env"]
        .as_table()
        .expect("env must be a valid TOML table");
    assert_eq!(t_env["USER_CUSTOM"].as_str(), Some("keep-toml"));
    assert_eq!(t_env["OSI_PRIVACY_TIER"].as_str(), Some("strict_offline"));
    assert!(t_env.get("OSI_PINNED_APPS").is_none());

    // Relative `./tmp` symlink must be rejected even on macOS
    let outside = dir.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.yaml"), "ok").unwrap();
    let cwd_dir = dir.path().join("cwd");
    fs::create_dir_all(&cwd_dir).unwrap();
    std::os::unix::fs::symlink(&outside, cwd_dir.join("tmp")).unwrap();
    let orig_cwd = std::env::current_dir().unwrap();
    std::env::set_current_dir(&cwd_dir).unwrap();
    let rel_err = reject_symlinks_in_path(Path::new("tmp/secret.yaml")).unwrap_err();
    std::env::set_current_dir(&orig_cwd).unwrap();
    assert_eq!(rel_err.code, ErrorCode::PathTraversal);

    // FIFO at ~/.cursor/mcp.json must NOT hang connect or doctor inspection
    let fifo_home = dir.path().join("fifo_home");
    fs::create_dir_all(fifo_home.join(".cursor")).unwrap();
    let fifo_path = fifo_home.join(".cursor/mcp.json");
    let mkfifo_status = Command::new("mkfifo").arg(&fifo_path).status().unwrap();
    assert!(mkfifo_status.success());

    let mut fifo_opts = ConnectOptions::for_targets(
        vec![AgentTarget::Cursor],
        dir.path().join("vault_fifo"),
        dir.path().to_path_buf(),
    );
    fifo_opts.home_override = Some(fifo_home.clone());
    fifo_opts.dry_run = true;
    let err = run_connect(&fifo_opts).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);

    let statuses = inspect_all_clients_with_home(
        &dir.path().join("vault_fifo"),
        dir.path(),
        Some(&fifo_home),
    );
    let cursor_st = statuses.iter().find(|s| s.target == "cursor").unwrap();
    assert!(!cursor_st.configured);
}

#[test]
fn t3_code_connect_preserves_existing_settings_with_0600() {
    use osi_platform_core::agent_installer::inspect_all_clients_with_home;
    use serde_json::Value;

    let dir = tempdir().unwrap();
    let (home, mut options) = sandbox(dir.path(), vec![AgentTarget::T3Code], "");
    let t3_settings = home.join(".t3/userdata/settings.json");
    fs::create_dir_all(t3_settings.parent().unwrap()).unwrap();
    fs::write(
        &t3_settings,
        r#"{"theme":"dark","mcpServers":{"existing":{"command":"npx","args":["-y","foo"]}}}"#,
    )
    .unwrap();
    options.t3_home_override = Some(home.join(".t3"));

    let report = run_connect(&options).unwrap();
    assert!(report.ok);
    assert!(report.handshake.verified);
    assert_eq!(report.targets.len(), 1);
    assert_eq!(report.targets[0].target, "t3-code");
    assert_eq!(report.targets[0].config_path, t3_settings);
    assert!(report.targets[0].backup_path.as_ref().is_some_and(|p| p.is_file()));
    assert_eq!(
        fs::metadata(&t3_settings).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let updated: Value = serde_json::from_str(&fs::read_to_string(&t3_settings).unwrap()).unwrap();
    assert_eq!(updated["theme"], "dark");
    assert_eq!(updated["mcpServers"]["existing"]["command"], "npx");
    assert!(updated["mcpServers"]["openscienceinfra"]["args"].is_array());

    let statuses = inspect_all_clients_with_home(&dir.path().join("vault"), dir.path(), Some(&home));
    let t3_status = statuses.iter().find(|s| s.target == "t3-code").unwrap();
    assert!(t3_status.configured);
    assert!(t3_status.permissions_secure);
}
