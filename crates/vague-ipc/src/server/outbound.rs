use std::sync::{
    Mutex,
    atomic::{AtomicU64, Ordering},
};

use tokio::sync::Notify;

use crate::{
    ControlMessage, DataPlaneState, IpcFrame, TrackerSnapshot, encode_tracker_snapshot_chunks,
    protocol::{FramedWriter, ServerSendQueue, send_split},
    IpcError,
};

/// 服务端优先级出站队列句柄，供业务会话控制器推送响应与遥测帧。
pub struct ServerOutbound {
    next_push_stream_id: AtomicU64,
    queue: Mutex<ServerSendQueue>,
    pub(super) notify: Notify,
}

impl ServerOutbound {
    #[cfg(any(test, feature = "integration-tests"))]
    #[doc(hidden)]
    pub fn new() -> Self {
        Self::new_inner()
    }

    #[cfg(not(any(test, feature = "integration-tests")))]
    pub(super) fn new() -> Self {
        Self::new_inner()
    }

    fn new_inner() -> Self {
        Self {
            next_push_stream_id: AtomicU64::new(2),
            queue: Mutex::new(ServerSendQueue::new()),
            notify: Notify::new(),
        }
    }

    pub fn next_push_stream_id(&self) -> u64 {
        self.next_push_stream_id.fetch_add(2, Ordering::Relaxed)
    }

    pub fn enqueue(&self, frame: IpcFrame) {
        self.queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push_frame(frame);
        self.notify.notify_one();
    }

    pub fn enqueue_all(&self, frames: Vec<IpcFrame>) {
        if frames.is_empty() {
            return;
        }
        {
            let mut queue = self
                .queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for frame in frames {
                queue.push_frame(frame);
            }
        }
        self.notify.notify_one();
    }

    pub fn push_state(&self, state: DataPlaneState) {
        let stream_id = self.next_push_stream_id();
        self.enqueue(IpcFrame::push(
            stream_id,
            ControlMessage::DataPlaneState { state },
        ));
    }

    pub fn push_memory(&self, bytes: u64) {
        let stream_id = self.next_push_stream_id();
        self.queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .replace_memory(IpcFrame::push(stream_id, ControlMessage::Memory { bytes }));
        self.notify.notify_one();
    }

    pub fn push_log(&self, time: String, level: String, message: String) {
        let stream_id = self.next_push_stream_id();
        self.queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push_log(IpcFrame::push(
                stream_id,
                ControlMessage::Log {
                    time,
                    level,
                    message,
                },
            ));
        self.notify.notify_one();
    }

    pub fn replace_tracker(&self, snapshot: &TrackerSnapshot) {
        let stream_id = self.next_push_stream_id();
        match encode_tracker_snapshot_chunks(stream_id, snapshot) {
            Ok(chunks) => {
                self.queue
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .replace_tracker_chunks(chunks);
                self.notify.notify_one();
            }
            Err(error) => {
                vague_common::log::error(format_args!("编码追踪器推送快照失败：{error}"));
            }
        }
    }

    #[cfg(any(test, feature = "integration-tests"))]
    #[doc(hidden)]
    pub fn pop_next(&self) -> Option<IpcFrame> {
        self.pop_next_inner()
    }

    pub(super) fn pop_next_inner(&self) -> Option<IpcFrame> {
        self.queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop_next_with(|| self.next_push_stream_id())
    }
}

#[cfg(any(test, feature = "integration-tests"))]
impl Default for ServerOutbound {
    fn default() -> Self {
        Self::new()
    }
}

pub(super) async fn run_server_writer(
    writer: &mut FramedWriter,
    outbound: &ServerOutbound,
) -> IpcError {
    loop {
        if let Some(frame) = outbound.pop_next_inner() {
            if let Err(error) = send_split(writer, &frame).await {
                return error;
            }
        } else {
            outbound.notify.notified().await;
        }
    }
}
