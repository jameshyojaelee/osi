//! Generates ACL permissions (`allow-*` / `deny-*`) for the 27 Hub-only `plugin:osi-agent|*` commands.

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
    "agent_spawn_isolated_thread",
    "agent_cleanup_thread_isolation",
    "agent_get_dual_diff",
    "hpc_list_environments",
    "hpc_save_environment",
    "hpc_delete_environment",
    "hpc_submit_slurm_recipe",
    "hpc_list_jobs",
    "hpc_refresh_job",
    "hpc_cancel_job",
    "hpc_pull_outputs",
    "companion_status",
    "companion_create_pairing",
    "companion_complete_pairing",
    "companion_verify_remote_approval",
    "companion_revoke_device",
];

fn main() {
    tauri_plugin::Builder::new(COMMANDS).build();
}
