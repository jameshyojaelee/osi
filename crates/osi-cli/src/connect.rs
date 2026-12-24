//! `openscienceinfra connect`. The installer lives in `osi-platform-core`, shared with the Hub.

pub use osi_platform_core::agent_installer::*;

/// Inspect all 8 AI client config locations for `openscienceinfra doctor`.
pub fn inspect_all_clients() -> Vec<ClientStatus> {
    inspect_all_clients_with_home(
        &osi_core::vault::default_vault_root(),
        &crate::resolve_repo_root(None),
        None,
    )
}
