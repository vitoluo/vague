use std::collections::VecDeque;

use super::message::ControlMessage;
use super::types::{FramePriority, IpcFrame};

const MAX_STREAM_LOG_QUEUE: usize = 1024;
const STREAM_SLOT_COUNT: u8 = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CoalesceSlot {
    None,
    SetMode,
    SetBlockQuicProxy,
    GetRules,
    CloseAllConnections,
}

pub(crate) struct QueuedSend<W = ()> {
    pub(crate) frame: IpcFrame,
    pub(crate) waiters: Vec<W>,
    slot: CoalesceSlot,
}

/// 支持 `Control > Normal > Stream` 调度及四类消息单槽覆盖的发送队列。
pub(crate) struct PrioritySendQueue<W = ()> {
    control: VecDeque<QueuedSend<W>>,
    normal: VecDeque<QueuedSend<W>>,
    stream_rules: VecDeque<QueuedSend<W>>,
    stream_tracker: VecDeque<IpcFrame>,
    stream_log: VecDeque<IpcFrame>,
    stream_memory: Option<IpcFrame>,
    dropped_logs: u64,
    stream_turn: u8,
}

impl<W> Default for PrioritySendQueue<W> {
    fn default() -> Self {
        Self::new()
    }
}

impl<W> PrioritySendQueue<W> {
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

    /// 入队普通或控制帧（不触发单槽合并）。
    pub(crate) fn push_frame(&mut self, frame: IpcFrame, waiter: Option<W>) {
        let priority = frame.header.priority;
        let item = QueuedSend {
            frame,
            waiters: waiter.into_iter().collect(),
            slot: CoalesceSlot::None,
        };
        match priority {
            FramePriority::Control => self.control.push_back(item),
            FramePriority::Normal => self.normal.push_back(item),
            FramePriority::Stream => self.stream_rules.push_back(item),
        }
    }

    /// 客户端 `SetMode` 单槽覆盖：替换尚未发出的旧模式并返回被覆盖的旧等待方。
    pub(crate) fn push_set_mode(&mut self, frame: IpcFrame, waiter: W) -> Option<W> {
        self.push_replaced_normal(CoalesceSlot::SetMode, frame, waiter)
    }

    /// 客户端 `SetBlockQuicProxy` 单槽覆盖：替换尚未发出的旧开关并返回被覆盖的旧等待方。
    pub(crate) fn push_set_block_quic_proxy(&mut self, frame: IpcFrame, waiter: W) -> Option<W> {
        self.push_replaced_normal(CoalesceSlot::SetBlockQuicProxy, frame, waiter)
    }

    fn push_replaced_normal(
        &mut self,
        slot: CoalesceSlot,
        frame: IpcFrame,
        waiter: W,
    ) -> Option<W> {
        if let Some(existing) = self.normal.iter_mut().find(|entry| entry.slot == slot) {
            existing.frame = frame;
            let previous = existing.waiters.pop();
            existing.waiters.push(waiter);
            return previous;
        }
        self.normal.push_back(QueuedSend {
            frame,
            waiters: vec![waiter],
            slot,
        });
        None
    }

    /// 客户端 `GetRules` 单槽合并：若存在尚未发出的槽位则合并等待方并返回旧槽 `stream_id`。
    pub(crate) fn push_get_rules(&mut self, frame: IpcFrame, waiter: W) -> Option<u64> {
        self.push_merged_normal(CoalesceSlot::GetRules, frame, waiter)
    }

    /// 客户端 `CloseAllConnections` 单槽合并：若存在尚未发出的槽位则合并等待方并返回旧槽 `stream_id`。
    pub(crate) fn push_close_all(&mut self, frame: IpcFrame, waiter: W) -> Option<u64> {
        self.push_merged_normal(CoalesceSlot::CloseAllConnections, frame, waiter)
    }

    fn push_merged_normal(
        &mut self,
        slot: CoalesceSlot,
        frame: IpcFrame,
        waiter: W,
    ) -> Option<u64> {
        if let Some(existing) = self.normal.iter_mut().find(|entry| entry.slot == slot) {
            existing.waiters.push(waiter);
            return Some(existing.frame.header.stream_id);
        }
        self.normal.push_back(QueuedSend {
            frame,
            waiters: vec![waiter],
            slot,
        });
        None
    }

    /// 服务端 `TrackerSnapshotChunk` 单槽整体替换：丢弃尚未发完的旧快照分片，不影响 `RulesChunk`。
    pub(crate) fn replace_tracker_chunks(&mut self, chunks: Vec<IpcFrame>) {
        self.stream_tracker.clear();
        self.stream_tracker.extend(chunks);
    }

    /// 服务端 `Memory` 单槽覆盖：只保留最新内存采样帧。
    pub(crate) fn replace_memory(&mut self, frame: IpcFrame) {
        self.stream_memory = Some(frame);
    }

    /// 服务端 `Log` 有界入队：队列满时非阻塞丢弃最旧日志并累计丢弃计数。
    pub(crate) fn push_log(&mut self, frame: IpcFrame) {
        if self.stream_log.len() >= MAX_STREAM_LOG_QUEUE {
            self.stream_log.pop_front();
            self.dropped_logs = self.dropped_logs.saturating_add(1);
        }
        self.stream_log.push_back(frame);
    }

    /// 严格按 `Control > Normal > Stream` 弹出下一帧（客户端无服务端推送需求）。
    pub(crate) fn pop_next(&mut self) -> Option<(IpcFrame, Vec<W>)> {
        self.pop_next_with(|| 0)
    }

    /// 严格按 `Control > Normal > Stream` 弹出下一帧，并在弹出丢弃日志汇总时生成服务端推送流 ID。
    pub(crate) fn pop_next_with(
        &mut self,
        mut next_push_stream_id: impl FnMut() -> u64,
    ) -> Option<(IpcFrame, Vec<W>)> {
        if let Some(item) = self.control.pop_front() {
            return Some((item.frame, item.waiters));
        }
        if let Some(item) = self.normal.pop_front() {
            return Some((item.frame, item.waiters));
        }
        if self.dropped_logs > 0 {
            let dropped = std::mem::take(&mut self.dropped_logs);
            let summary = IpcFrame::push(
                next_push_stream_id(),
                ControlMessage::Log {
                    time: vague_common::log::shanghai_timestamp(),
                    level: "WARN".to_owned(),
                    message: format!("IPC 日志发送队列已满，已丢弃 {dropped} 条日志"),
                },
            );
            return Some((summary, Vec::new()));
        }
        self.pop_next_stream()
    }

    fn pop_next_stream(&mut self) -> Option<(IpcFrame, Vec<W>)> {
        for offset in 0..STREAM_SLOT_COUNT {
            let slot = (self.stream_turn + offset) % STREAM_SLOT_COUNT;
            let popped = match slot {
                0 => self
                    .stream_rules
                    .pop_front()
                    .map(|item| (item.frame, item.waiters)),
                1 => self
                    .stream_tracker
                    .pop_front()
                    .map(|frame| (frame, Vec::new())),
                2 => self.stream_log.pop_front().map(|frame| (frame, Vec::new())),
                _ => self.stream_memory.take().map(|frame| (frame, Vec::new())),
            };
            if let Some(item) = popped {
                self.stream_turn = (slot + 1) % STREAM_SLOT_COUNT;
                return Some(item);
            }
        }
        None
    }

    /// 弹出当前队列中尚未发出的全部等待方（用于连接关闭或停止时统一释放）。
    pub(crate) fn drain_waiters(&mut self) -> Vec<(u64, Vec<W>)> {
        let mut drained = Vec::new();
        for queue in [&mut self.control, &mut self.normal, &mut self.stream_rules] {
            while let Some(item) = queue.pop_front() {
                if !item.waiters.is_empty() {
                    drained.push((item.frame.header.stream_id, item.waiters));
                }
            }
        }
        self.stream_tracker.clear();
        self.stream_log.clear();
        self.stream_memory = None;
        self.dropped_logs = 0;
        drained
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
