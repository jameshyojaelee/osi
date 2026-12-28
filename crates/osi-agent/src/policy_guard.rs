//! Privacy & Strict Offline policy guard + active child process-group kill switch.

use crate::providers::AgentProviderKind;
use osi_core::privacy::{PrivacyShield, PrivacyTier};
use osi_core::{ErrorCode, OsiError, Result};
use osi_supervisor::kill_process_group;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const KILL_GRACE: Duration = Duration::from_millis(1500);

#[derive(Debug, Clone)]
pub struct ActiveSessionProcess {
    pub thread_id: String,
    pub pgid: i32,
    pub local_offline_attested: bool,
}

/// Tracks every active agent child process group so toggling `StrictOffline` ON or cancelling a
/// turn terminates non-local ACP process trees immediately.
#[derive(Debug, Default, Clone)]
pub struct ActiveProcessRegistry {
    inner: Arc<Mutex<HashMap<String, ActiveSessionProcess>>>,
}

impl ActiveProcessRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&self, thread_id: impl Into<String>, pgid: i32, local_offline_attested: bool) {
        let id = thread_id.into();
        if let Ok(mut map) = self.inner.lock() {
            map.insert(
                id.clone(),
                ActiveSessionProcess {
                    thread_id: id,
                    pgid,
                    local_offline_attested,
                },
            );
        }
    }

    pub fn unregister(&self, thread_id: &str) {
        if let Ok(mut map) = self.inner.lock() {
            map.remove(thread_id);
        }
    }

    pub fn active_count(&self) -> usize {
        self.inner.lock().map(|m| m.len()).unwrap_or(0)
    }

    pub fn kill_thread(&self, thread_id: &str) -> bool {
        let entry = self
            .inner
            .lock()
            .ok()
            .and_then(|mut map| map.remove(thread_id));
        if let Some(proc) = entry {
            if proc.pgid > 0 {
                kill_process_group(proc.pgid, KILL_GRACE);
            }
            return true;
        }
        false
    }

    /// Synchronously kills all active non-local (cloud ACP) child process groups and returns
    /// the thread IDs that were terminated.
    pub fn kill_all_non_local(&self) -> Vec<String> {
        let victims: Vec<ActiveSessionProcess> = self
            .inner
            .lock()
            .map(|mut map| {
                let ids: Vec<String> = map
                    .iter()
                    .filter(|(_, p)| !p.local_offline_attested)
                    .map(|(k, _)| k.clone())
                    .collect();
                ids.into_iter().filter_map(|id| map.remove(&id)).collect()
            })
            .unwrap_or_default();

        let mut killed = Vec::with_capacity(victims.len());
        for proc in victims {
            if proc.pgid > 0 {
                kill_process_group(proc.pgid, KILL_GRACE);
            }
            killed.push(proc.thread_id);
        }
        killed
    }
}

/// Evaluate effective privacy tier across host policy, project policy, and any referenced file
/// paths (auto-escalating clinical slides like `.svs`, `.ndpi`, `.dcm`, `.qptiff` to `StrictOffline`).
pub fn effective_privacy_for_paths(
    host_tier: PrivacyTier,
    project_tier: PrivacyTier,
    referenced_paths: &[impl AsRef<Path>],
) -> PrivacyShield {
    let mut shield = PrivacyShield::effective(&[host_tier, project_tier], None);
    for p in referenced_paths {
        let next = PrivacyShield::effective(&[shield.tier], Some(p.as_ref()));
        if next.tier > shield.tier {
            shield = next;
        }
    }
    shield
}

/// Authoritative Rust gate: refuses non-local providers whenever the effective privacy tier is
/// `StrictOffline` (including clinical WSI auto-escalation).
pub fn check_provider_allowed(
    effective: PrivacyShield,
    provider: AgentProviderKind,
) -> Result<()> {
    effective.check_client(true, provider.is_local_offline_attested())
}

/// Refuse exposing a clinical slide path to any non-local provider via `fs/read_text_file` or attachments.
pub fn check_path_allowed_for_provider(
    host_tier: PrivacyTier,
    project_tier: PrivacyTier,
    provider: AgentProviderKind,
    path: &Path,
) -> Result<()> {
    let shield = PrivacyShield::effective(&[host_tier, project_tier], Some(path));
    if shield.tier == PrivacyTier::StrictOffline && !provider.is_local_offline_attested() {
        return Err(OsiError::new(
            ErrorCode::StrictOfflineBlocked,
            "Strict offline or clinical slide policy blocks external AI access to this file",
        ));
    }
    Ok(())
}
