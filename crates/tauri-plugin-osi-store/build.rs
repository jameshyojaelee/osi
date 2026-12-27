//! Generates the ACL permissions (`allow-*` / `deny-*`) for the `plugin:osi-store|*` commands.

const COMMANDS: &[&str] = &[
    "store_list_installed",
    "store_preview_permission_diff",
    "store_install_verified",
    "store_rollback_app",
    "store_get_window_isolation_policy",
    "proxy_eln_request",
    "proxy_ollama_request",
    "connect_inspect_clients",
    "connect_run",
    "hub_broker_list_packs",
    "hub_broker_run",
    "hub_broker_act_plan",
    "hub_broker_act_approve",
    "hub_compile_recipe",
];

fn main() {
    tauri_plugin::Builder::new(COMMANDS).build();
}
