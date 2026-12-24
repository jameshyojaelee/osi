//! Build script for `tauri-plugin-osi`.
//!
//! Generates ACL permissions (`allow-*` / `deny-*`) for the 10 `plugin:osi|*`
//! commands without conflicting with `plugin:osi-platform|*`.

const COMMANDS: &[&str] = &[
    "get_default_vault_root",
    "resolve_vault_path",
    "read_vault_summary",
    "accept_handoff",
    "write_handoff",
    "validate_design",
    "record_review",
    "get_privacy_tier",
    "request_thumbnail_approval",
    "get_job_status",
];

fn main() {
    tauri_plugin::Builder::new(COMMANDS).build();
}
