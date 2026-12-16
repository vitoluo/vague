use tokio::sync::{broadcast, watch};

const LOG_BROADCAST_CAPACITY: usize = 1024;

/// 服务端经 IPC 推送的单条日志记录。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HelperLogLine {
    pub time: String,
    pub level: String,
    pub message: String,
}

pub(crate) struct ClientTelemetry {
    memory_bytes: watch::Sender<u64>,
    logs_tx: broadcast::Sender<HelperLogLine>,
}

impl ClientTelemetry {
    pub(crate) fn new() -> Self {
        let (memory_bytes, _) = watch::channel(0);
        let (logs_tx, _) = broadcast::channel(LOG_BROADCAST_CAPACITY);
        Self {
            memory_bytes,
            logs_tx,
        }
    }

    pub(crate) fn memory_bytes(&self) -> u64 {
        *self.memory_bytes.borrow()
    }

    pub(crate) fn update_memory(&self, bytes: u64) {
        self.memory_bytes.send_replace(bytes);
    }

    pub(crate) fn clear_memory(&self) {
        self.memory_bytes.send_replace(0);
    }

    pub(crate) fn push_log(&self, line: HelperLogLine) {
        let _ = self.logs_tx.send(line);
    }

    pub(crate) fn subscribe_logs(&self) -> broadcast::Receiver<HelperLogLine> {
        self.logs_tx.subscribe()
    }
}
