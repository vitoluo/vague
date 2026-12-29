use std::collections::VecDeque;

#[cfg(feature = "server")]
use super::message::ControlMessage;
use super::types::{FramePriority, IpcFrame};

#[cfg(feature = "server")]
const MAX_STREAM_LOG_QUEUE: usize = 1024;
#[cfg(feature = "server")]
const STREAM_SLOT_COUNT: u8 = 4;

/// 客户端优先级 FIFO 发送队列（`Control > Normal > Stream`，无合并槽）。
#[cfg(feature = "client")]
pub(crate) struct ClientSendQueue<W> {
    control: VecDeque<(IpcFrame, Option<W>)>,
    normal: VecDeque<(IpcFrame, Option<W>)>,
    stream_rules: VecDeque<(IpcFrame, Option<W>)>,
}

#[cfg(feature = "client")]
impl<W> Default for ClientSendQueue<W> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "client")]
impl<W> ClientSendQueue<W> {
    pub(crate) fn new() -> Self {
        Self {
            control: VecDeque::new(),
            normal: VecDeque::new(),
            stream_rules: VecDeque::new(),
        }
    }

    /// 按帧优先级入队等待发送。
    pub(crate) fn push_frame(&mut self, frame: IpcFrame, waiter: Option<W>) {
        match frame.message.priority() {
            FramePriority::Control => self.control.push_back((frame, waiter)),
            FramePriority::Normal => self.normal.push_back((frame, waiter)),
            FramePriority::Stream => self.stream_rules.push_back((frame, waiter)),
        }
    }

    /// 按 `Control > Normal > Stream` 弹出下一帧及其等待方。
    pub(crate) fn pop_next(&mut self) -> Option<(IpcFrame, Option<W>)> {
        self.control
            .pop_front()
            .or_else(|| self.normal.pop_front())
            .or_else(|| self.stream_rules.pop_front())
    }

    /// 弹出全部尚未发出的等待方，供连接断开或停止时统一释放。
    pub(crate) fn drain_waiters(&mut self) -> Vec<W> {
        let mut drained = Vec::new();
        for queue in [&mut self.control, &mut self.normal, &mut self.stream_rules] {
            while let Some((_, waiter)) = queue.pop_front() {
                if let Some(waiter) = waiter {
                    drained.push(waiter);
                }
            }
        }
        drained
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.control.is_empty() && self.normal.is_empty() && self.stream_rules.is_empty()
    }
}

/// 服务端优先级发送队列（保留遥测流式去重与日志有界丢弃）。
#[cfg(feature = "server")]
pub(crate) struct ServerSendQueue {
    control: VecDeque<IpcFrame>,
    normal: VecDeque<IpcFrame>,
    stream_rules: VecDeque<IpcFrame>,
    stream_tracker: VecDeque<IpcFrame>,
    stream_log: VecDeque<IpcFrame>,
    stream_memory: Option<IpcFrame>,
    dropped_logs: u64,
    stream_turn: u8,
}

#[cfg(feature = "server")]
impl Default for ServerSendQueue {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "server")]
impl ServerSendQueue {
    pub(crate) fn new() -> Self {
        Self {
            control: VecDeque::new(),
            normal: VecDeque::new(),
            stream_rules: VecDeque::new(),
            stream_tracker: VecDeque::new(),
            stream_log: VecDeque::new(),
            stream_memory: None,
            dropped_logs: 0,
            stream_turn: 0,
        }
    }

    /// 按帧优先级入队服务端响应或推送帧。
    pub(crate) fn push_frame(&mut self, frame: IpcFrame) {
        match frame.message.priority() {
            FramePriority::Control => self.control.push_back(frame),
            FramePriority::Normal => self.normal.push_back(frame),
            FramePriority::Stream => self.stream_rules.push_back(frame),
        }
    }

    /// 整体替换尚未发出的 `TrackerSnapshotChunk` 分片，不影响 `RulesChunk`。
    pub(crate) fn replace_tracker_chunks(&mut self, chunks: Vec<IpcFrame>) {
        self.stream_tracker.clear();
        self.stream_tracker.extend(chunks);
    }

    /// 仅保留最新内存采样帧。
    pub(crate) fn replace_memory(&mut self, frame: IpcFrame) {
        self.stream_memory = Some(frame);
    }

    /// 有界入队日志帧；队列满时丢弃最旧日志并累计丢弃计数。
    pub(crate) fn push_log(&mut self, frame: IpcFrame) {
        if self.stream_log.len() >= MAX_STREAM_LOG_QUEUE {
            self.stream_log.pop_front();
            self.dropped_logs = self.dropped_logs.saturating_add(1);
        }
        self.stream_log.push_back(frame);
    }

    /// 按 `Control > Normal > Stream` 弹出下一帧，丢弃汇总日志在出队时生成流 ID。
    pub(crate) fn pop_next_with(&mut self, mut next_push_stream_id: impl FnMut() -> u64) -> Option<IpcFrame> {
        if let Some(frame) = self.control.pop_front() {
            return Some(frame);
        }
        if let Some(frame) = self.normal.pop_front() {
            return Some(frame);
        }
        if self.dropped_logs > 0 {
            let dropped = std::mem::take(&mut self.dropped_logs);
            return Some(IpcFrame::push(
                next_push_stream_id(),
                ControlMessage::Log {
                    time: vague_common::log::shanghai_timestamp(),
                    level: "WARN".to_owned(),
                    message: format!("IPC 日志发送队列已满，已丢弃 {dropped} 条日志"),
                },
            ));
        }
        self.pop_next_stream()
    }

    fn pop_next_stream(&mut self) -> Option<IpcFrame> {
        for offset in 0..STREAM_SLOT_COUNT {
            let slot = (self.stream_turn + offset) % STREAM_SLOT_COUNT;
            let popped = match slot {
                0 => self.stream_rules.pop_front(),
                1 => self.stream_tracker.pop_front(),
                2 => self.stream_log.pop_front(),
                _ => self.stream_memory.take(),
            };
            if let Some(frame) = popped {
                self.stream_turn = (slot + 1) % STREAM_SLOT_COUNT;
                return Some(frame);
            }
        }
        None
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.control.is_empty()
            && self.normal.is_empty()
            && self.stream_rules.is_empty()
            && self.stream_tracker.is_empty()
            && self.stream_log.is_empty()
            && self.stream_memory.is_none()
            && self.dropped_logs == 0
    }
}
