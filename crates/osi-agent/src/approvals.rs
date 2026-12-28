//! In-flight human approval coordinator bridging SQLite `pending_approvals` and live async turns.

use crate::events::{AgentStreamEvent, EventSink};
use crate::thread_store::{PendingApprovalRecord, ThreadStore};
use osi_core::{ErrorCode, OsiError, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::oneshot;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalDecision {
    pub approved: bool,
    pub option_id: Option<String>,
}

struct WaitingApproval {
    thread_id: String,
    tx: oneshot::Sender<ApprovalDecision>,
}

#[derive(Clone)]
pub struct ApprovalBroker {
    store: ThreadStore,
    sink: EventSink,
    waiters: Arc<Mutex<HashMap<String, WaitingApproval>>>,
}

impl ApprovalBroker {
    pub fn new(store: ThreadStore, sink: EventSink) -> Self {
        Self {
            store,
            sink,
            waiters: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Persist a pending approval, notify the Hub UI, and suspend until the human approves,
    /// denies, or the timeout elapses.
    pub async fn request_and_wait(
        &self,
        thread_id: &str,
        kind: &str,
        summary: &str,
        payload: &Value,
        timeout: Duration,
    ) -> Result<(PendingApprovalRecord, ApprovalDecision)> {
        let record = self
            .store
            .create_approval(thread_id, kind, summary, payload)?;
        let _ = self
            .store
            .update_thread_status(thread_id, "needs_approval");

        let (tx, rx) = oneshot::channel();
        if let Ok(mut map) = self.waiters.lock() {
            map.insert(
                record.approval_id.clone(),
                WaitingApproval {
                    thread_id: thread_id.to_owned(),
                    tx,
                },
            );
        }

        (self.sink)(AgentStreamEvent::ApprovalRequested {
            thread_id: thread_id.to_owned(),
            approval_id: record.approval_id.clone(),
            kind: record.kind.clone(),
            summary: record.summary.clone(),
            payload: record.payload.clone(),
        });

        let decision = match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(dec)) => dec,
            Ok(Err(_)) => ApprovalDecision {
                approved: false,
                option_id: None,
            },
            Err(_) => {
                if let Ok(mut map) = self.waiters.lock() {
                    map.remove(&record.approval_id);
                }
                let _ = self.store.resolve_approval(&record.approval_id, false);
                ApprovalDecision {
                    approved: false,
                    option_id: None,
                }
            }
        };

        Ok((record, decision))
    }

    pub fn resolve(
        &self,
        approval_id: &str,
        approved: bool,
        option_id: Option<String>,
    ) -> Result<PendingApprovalRecord> {
        let updated = self.store.resolve_approval(approval_id, approved)?;
        if let Ok(mut map) = self.waiters.lock() {
            if let Some(waiting) = map.remove(approval_id) {
                let _ = waiting.tx.send(ApprovalDecision {
                    approved,
                    option_id,
                });
            }
        }
        (self.sink)(AgentStreamEvent::ApprovalResolved {
            thread_id: updated.thread_id.clone(),
            approval_id: updated.approval_id.clone(),
            approved,
        });
        Ok(updated)
    }

    pub fn deny_all_for_thread(&self, thread_id: &str) {
        let ids: Vec<String> = self
            .waiters
            .lock()
            .map(|map| {
                map.iter()
                    .filter(|(_, w)| w.thread_id == thread_id)
                    .map(|(k, _)| k.clone())
                    .collect()
            })
            .unwrap_or_default();
        for id in ids {
            let _ = self.resolve(&id, false, None);
        }
    }

    pub fn deny_all_for_threads(&self, thread_ids: &[String]) {
        for tid in thread_ids {
            self.deny_all_for_thread(tid);
        }
    }

    pub fn ensure_pending(&self, approval_id: &str) -> Result<PendingApprovalRecord> {
        let rec = self.store.get_approval(approval_id)?;
        if rec.status != "pending" {
            return Err(OsiError::new(
                ErrorCode::InvalidArgument,
                "Approval already resolved",
            ));
        }
        Ok(rec)
    }
}
