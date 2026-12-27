use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct AuditEvent {
    pub timestamp: String,
    pub actor: String,
    pub action: String,
    pub revision: u64,
    pub success: bool,
    pub detail: Option<String>,
}

pub struct AuditLog {
    capacity: usize,
    events: Mutex<VecDeque<Arc<AuditEvent>>>,
}

impl AuditLog {
    pub fn new(capacity: usize) -> Arc<Self> {
        Self {
            capacity,
            events: Mutex::new(VecDeque::with_capacity(capacity.min(1024))),
        }
        .into()
    }

    pub fn record(
        &self,
        actor: &str,
        action: &str,
        revision: u64,
        success: bool,
        detail: Option<String>,
    ) {
        let event = Arc::new(AuditEvent {
            timestamp: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
                .to_string(),
            actor: actor.to_owned(),
            action: action.to_owned(),
            revision,
            success,
            detail,
        });
        if let Ok(mut events) = self.events.lock() {
            if events.len() == self.capacity {
                events.pop_front();
            }
            events.push_back(event);
        }
    }

    pub fn recent(&self, limit: usize) -> Vec<Arc<AuditEvent>> {
        self.events
            .lock()
            .map(|events| events.iter().rev().take(limit).cloned().collect())
            .unwrap_or_default()
    }
}
