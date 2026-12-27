use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use serde::Serialize;
use tokio::sync::broadcast;
use usque_gateway_core::FlowEvent;

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct LogSummary {
    pub accepted: u64,
    pub rejected: u64,
    pub direct: u64,
    pub tunneled: u64,
    pub dropped_events: u64,
}

#[derive(Default)]
struct Counters {
    accepted: AtomicU64,
    rejected: AtomicU64,
    direct: AtomicU64,
    tunneled: AtomicU64,
    dropped_events: AtomicU64,
}

pub struct EventLog {
    capacity: usize,
    events: Mutex<VecDeque<Arc<FlowEvent>>>,
    sender: broadcast::Sender<Arc<FlowEvent>>,
    counters: Counters,
}

impl EventLog {
    pub fn new(capacity: usize) -> Arc<Self> {
        let (sender, _) = broadcast::channel(capacity);
        Arc::new(Self {
            capacity,
            events: Mutex::new(VecDeque::with_capacity(capacity.min(1024))),
            sender,
            counters: Counters::default(),
        })
    }

    pub fn emit(&self, event: FlowEvent) {
        match event.action.as_str() {
            "reject" => {
                self.counters.rejected.fetch_add(1, Ordering::Relaxed);
            }
            "direct" => {
                self.counters.direct.fetch_add(1, Ordering::Relaxed);
            }
            "tunnel" | "wireguard" => {
                self.counters.tunneled.fetch_add(1, Ordering::Relaxed);
            }
            _ => {
                self.counters.accepted.fetch_add(1, Ordering::Relaxed);
            }
        }
        let event = Arc::new(event);
        if let Ok(mut events) = self.events.lock() {
            if events.len() == self.capacity {
                events.pop_front();
            }
            events.push_back(Arc::clone(&event));
        }
        if self.sender.send(event).is_err() {
            self.counters.dropped_events.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn recent(&self, limit: usize) -> Vec<Arc<FlowEvent>> {
        self.events
            .lock()
            .map(|events| events.iter().rev().take(limit).cloned().collect())
            .unwrap_or_default()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Arc<FlowEvent>> {
        self.sender.subscribe()
    }

    pub fn summary(&self) -> LogSummary {
        LogSummary {
            accepted: self.counters.accepted.load(Ordering::Relaxed),
            rejected: self.counters.rejected.load(Ordering::Relaxed),
            direct: self.counters.direct.load(Ordering::Relaxed),
            tunneled: self.counters.tunneled.load(Ordering::Relaxed),
            dropped_events: self.counters.dropped_events.load(Ordering::Relaxed),
        }
    }
}
