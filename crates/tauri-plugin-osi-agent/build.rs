//! Generates ACL permissions (`allow-*` / `deny-*`) for the 11 Hub-only `plugin:osi-agent|*` commands.

const COMMANDS: &[&str] = &[
    "agent_discover_providers",
    "agent_list_threads",
    "agent_create_thread",
    "agent_get_thread",
    "agent_delete_thread",
    "agent_fork_thread_to_ollama",
    "agent_send_prompt",
    "agent_cancel_turn",
    "agent_list_approvals",
    "agent_resolve_approval",
    "agent_submit_widget_proposal",
];

fn main() {
    tauri_plugin::Builder::new(COMMANDS).build();
}
