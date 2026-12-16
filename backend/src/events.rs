//! In-process event bus feeding the SSE endpoint.

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use serde::Serialize;
use tokio::sync::broadcast;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LogLine {
    pub id: i64,
    pub ts: i64,
    pub level: String,
    pub source: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanEvent {
    pub id: i64,
    #[serde(rename = "type")]
    pub kind: String,
    pub status: String,
    /// `[done, total]` targets, for deep scans in progress.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub progress: Option<[usize; 2]>,
}

#[derive(Debug, Clone)]
pub enum BusEvent {
    State {
        version: u64,
    },
    Log(LogLine),
    Scan(ScanEvent),
    /// An alert was opened or escalated (browser notification).
    Alert(crate::store::alerts::AlertDto),
    /// An alert resolved itself (for notifications; not sent to browsers).
    AlertResolved(crate::store::alerts::AlertDto),
}

/// Broadcast bus + monotonically increasing state version.
#[derive(Clone)]
pub struct EventBus {
    tx: broadcast::Sender<BusEvent>,
    version: Arc<AtomicU64>,
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new()
    }
}

impl EventBus {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(256);
        Self {
            tx,
            version: Arc::new(AtomicU64::new(1)),
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<BusEvent> {
        self.tx.subscribe()
    }

    pub fn version(&self) -> u64 {
        self.version.load(Ordering::SeqCst)
    }

    /// Marks the state as changed and notifies subscribers.
    pub fn state_changed(&self) -> u64 {
        let version = self.version.fetch_add(1, Ordering::SeqCst) + 1;
        // A send error only means nobody is listening.
        let _ = self.tx.send(BusEvent::State { version });
        version
    }

    pub fn publish(&self, ev: BusEvent) {
        let _ = self.tx.send(ev);
    }
}
