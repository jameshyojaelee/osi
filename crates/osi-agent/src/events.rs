//! Streaming events emitted by `osi-agent` to the Hub UI (`osi-agent:event`).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentStreamEvent {
    MessageDelta {
        thread_id: String,
        delta: String,
    },
    ThoughtDelta {
        thread_id: String,
        delta: String,
    },
    PlanUpdated {
        thread_id: String,
        entries: Vec<PlanStep>,
    },
    ToolCallStarted {
        thread_id: String,
        tool_call_id: String,
        title: String,
        kind: String,
        input: Value,
    },
    ToolCallUpdated {
        thread_id: String,
        tool_call_id: String,
        status: String,
        output: Option<Value>,
    },
    ApprovalRequested {
        thread_id: String,
        approval_id: String,
        kind: String,
        summary: String,
        payload: Value,
    },
    ApprovalResolved {
        thread_id: String,
        approval_id: String,
        approved: bool,
    },
    WidgetPayload {
        thread_id: String,
        resource_uri: String,
        widget_kind: String,
        tool_result: Value,
    },
    TurnFinished {
        thread_id: String,
        stop_reason: String,
        final_text: String,
    },
    TurnError {
        thread_id: String,
        code: String,
        message: String,
    },
    OfflineLocked {
        killed_sessions: usize,
        locked_threads: Vec<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanStep {
    pub content: String,
    pub status: String,
    #[serde(default)]
    pub priority: Option<String>,
}

pub type EventSink = Arc<dyn Fn(AgentStreamEvent) + Send + Sync>;

pub fn noop_sink() -> EventSink {
    Arc::new(|_| {})
}
