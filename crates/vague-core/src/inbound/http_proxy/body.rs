use std::{
    error::Error,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use futures_util::task::AtomicWaker;
use http::header::HeaderName;
use hyper::body::{Body as HyperBody, Incoming, SizeHint};
use tokio::sync::OwnedSemaphorePermit;

use super::parse::remove_trailer_fields;

const EXPECT_CONTINUE_TIMEOUT: Duration = Duration::from_secs(1);
pub(super) const GATE_WAITING: u8 = 0;
pub(super) const GATE_OPEN: u8 = 1;
const GATE_FINAL: u8 = 2;

pub(super) type BoxError = Box<dyn Error + Send + Sync>;

pub(super) struct GateControl {
    state: AtomicU8,
    waker: AtomicWaker,
}

pub(super) struct CancellationSignal {
    cancelled: AtomicU8,
    waker: AtomicWaker,
}

pub(super) struct GateBody {
    incoming: Pin<Box<Incoming>>,
    control: Arc<GateControl>,
    timer: Option<Pin<Box<tokio::time::Sleep>>>,
    unknown_size: bool,
    trailer_blocklist: Vec<HeaderName>,
}

pub(super) enum BodyKind {
    Empty,
    Incoming {
        body: Incoming,
        trailer_blocklist: Vec<HeaderName>,
    },
}

pub struct SessionBody {
    pub(super) kind: BodyKind,
    pub(super) permit: Option<OwnedSemaphorePermit>,
    pub(super) close_signal: Option<tokio::sync::oneshot::Sender<()>>,
    pub(super) cancellation: Option<Arc<CancellationSignal>>,
}

impl GateControl {
    pub(super) fn new(state: u8) -> Self {
        Self {
            state: AtomicU8::new(state),
            waker: AtomicWaker::new(),
        }
    }

    fn state(&self) -> u8 {
        self.state.load(Ordering::Acquire)
    }

    pub(super) fn is_waiting(&self) -> bool {
        self.state() == GATE_WAITING
    }

    pub(super) fn open(&self) {
        if self
            .state
            .compare_exchange(GATE_WAITING, GATE_OPEN, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            self.waker.wake();
        }
    }

    pub(super) fn finish_without_body(&self) {
        if self
            .state
            .compare_exchange(
                GATE_WAITING,
                GATE_FINAL,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            self.waker.wake();
        }
    }
}

impl CancellationSignal {
    pub(super) fn new() -> Self {
        Self {
            cancelled: AtomicU8::new(0),
            waker: AtomicWaker::new(),
        }
    }

    pub(super) fn cancel(&self) {
        self.cancelled.store(1, Ordering::Release);
        self.waker.wake();
    }

    pub(super) fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire) != 0
    }
}

impl GateBody {
    pub(super) fn new(
        incoming: Incoming,
        control: Arc<GateControl>,
        unknown_size: bool,
        trailer_blocklist: Vec<HeaderName>,
    ) -> Self {
        Self {
            incoming: Box::pin(incoming),
            control,
            timer: None,
            unknown_size,
            trailer_blocklist,
        }
    }
}

impl HyperBody for GateBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        if self.control.is_waiting() {
            if self.timer.is_none() {
                self.timer = Some(Box::pin(tokio::time::sleep(EXPECT_CONTINUE_TIMEOUT)));
            }
            if self
                .timer
                .as_mut()
                .is_some_and(|timer| timer.as_mut().poll(context).is_ready())
            {
                self.control.open();
            }
            if self.control.is_waiting() {
                self.control.waker.register(context.waker());
                if self.control.is_waiting() {
                    return Poll::Pending;
                }
            }
        }
        if self.control.state() == GATE_FINAL {
            return Poll::Ready(None);
        }
        match self.incoming.as_mut().poll_frame(context) {
            Poll::Ready(Some(Ok(mut frame))) => {
                if let Some(trailers) = frame.trailers_mut() {
                    remove_trailer_fields(trailers, &self.trailer_blocklist);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            result => result,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.control.state() == GATE_FINAL
            || (self.control.state() == GATE_OPEN && self.incoming.is_end_stream())
    }

    fn size_hint(&self) -> SizeHint {
        if self.control.state() == GATE_FINAL {
            SizeHint::with_exact(0)
        } else if self.unknown_size {
            SizeHint::new()
        } else {
            self.incoming.size_hint()
        }
    }
}

/// 可重放/受限缓冲的上行 HTTP 请求体。
pub(super) enum ReplayableBody {
    Gate(GateBody),
    Buffered {
        data: Option<Bytes>,
    },
    StreamPrefix {
        prefix: std::collections::VecDeque<hyper::body::Frame<Bytes>>,
        prefix_bytes: u64,
        rest: Pin<Box<Incoming>>,
        trailer_blocklist: Vec<HeaderName>,
    },
}

impl HyperBody for ReplayableBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        match &mut *self {
            Self::Gate(gate) => Pin::new(gate).poll_frame(context),
            Self::Buffered { data } => match data.take() {
                Some(bytes) if !bytes.is_empty() => Poll::Ready(Some(Ok(hyper::body::Frame::data(bytes)))),
                _ => Poll::Ready(None),
            },
            Self::StreamPrefix {
                prefix,
                prefix_bytes,
                rest,
                trailer_blocklist,
            } => {
                if let Some(mut frame) = prefix.pop_front() {
                    if let Some(chunk) = frame.data_ref() {
                        *prefix_bytes = prefix_bytes.saturating_sub(chunk.len() as u64);
                    }
                    if let Some(trailers) = frame.trailers_mut() {
                        remove_trailer_fields(trailers, trailer_blocklist);
                    }
                    return Poll::Ready(Some(Ok(frame)));
                }
                match rest.as_mut().poll_frame(context) {
                    Poll::Ready(Some(Ok(mut frame))) => {
                        if let Some(trailers) = frame.trailers_mut() {
                            remove_trailer_fields(trailers, trailer_blocklist);
                        }
                        Poll::Ready(Some(Ok(frame)))
                    }
                    result => result,
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Gate(gate) => gate.is_end_stream(),
            Self::Buffered { data } => data.as_ref().is_none_or(Bytes::is_empty),
            Self::StreamPrefix { prefix, rest, .. } => prefix.is_empty() && rest.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Gate(gate) => gate.size_hint(),
            Self::Buffered { data } => {
                SizeHint::with_exact(data.as_ref().map_or(0, |b| b.len() as u64))
            }
            Self::StreamPrefix {
                prefix_bytes, rest, ..
            } => {
                let inner = rest.size_hint();
                let mut hint = SizeHint::new();
                hint.set_lower(inner.lower().saturating_add(*prefix_bytes));
                if let Some(upper) = inner.upper() {
                    hint.set_upper(upper.saturating_add(*prefix_bytes));
                }
                hint
            }
        }
    }
}

/// 预读请求体最多 `limit + 1` 字节以决定是否完整缓冲可重放；遇到 trailers 或超限时降级 `StreamPrefix`。
pub(super) async fn collect_replayable_body(
    mut incoming: Incoming,
    trailer_blocklist: Vec<HeaderName>,
    limit: usize,
    cancel: &mut tokio::sync::watch::Receiver<bool>,
) -> Option<(Option<Bytes>, ReplayableBody)> {
    let mut chunks: Vec<Bytes> = Vec::new();
    let mut total: usize = 0;

    loop {
        if *cancel.borrow() {
            return None;
        }
        let next = tokio::select! {
            biased;
            _ = cancel.changed() => return None,
            frame = std::future::poll_fn(|cx| Pin::new(&mut incoming).poll_frame(cx)) => frame,
        };
        match next {
            None => {
                let mut merged = bytes::BytesMut::with_capacity(total);
                for chunk in chunks {
                    merged.extend_from_slice(&chunk);
                }
                let frozen = merged.freeze();
                let body = ReplayableBody::Buffered {
                    data: (!frozen.is_empty()).then(|| frozen.clone()),
                };
                return Some((Some(frozen), body));
            }
            Some(Ok(frame)) => {
                if frame.is_trailers() {
                    let mut prefix: std::collections::VecDeque<_> =
                        chunks.into_iter().map(hyper::body::Frame::data).collect();
                    prefix.push_back(frame);
                    return Some((
                        None,
                        ReplayableBody::StreamPrefix {
                            prefix,
                            prefix_bytes: total as u64,
                            rest: Box::pin(incoming),
                            trailer_blocklist,
                        },
                    ));
                }
                if let Ok(data) = frame.into_data() {
                    total = total.saturating_add(data.len());
                    chunks.push(data);
                    if total > limit {
                        let prefix: std::collections::VecDeque<_> =
                            chunks.into_iter().map(hyper::body::Frame::data).collect();
                        return Some((
                            None,
                            ReplayableBody::StreamPrefix {
                                prefix,
                                prefix_bytes: total as u64,
                                rest: Box::pin(incoming),
                                trailer_blocklist,
                            },
                        ));
                    }
                }
            }
            Some(Err(_)) => return None,
        }
    }
}

impl SessionBody {
    pub(super) fn empty(
        permit: Option<OwnedSemaphorePermit>,
        close_signal: Option<tokio::sync::oneshot::Sender<()>>,
        cancellation: Option<Arc<CancellationSignal>>,
    ) -> Self {
        Self {
            kind: BodyKind::Empty,
            permit,
            close_signal,
            cancellation,
        }
    }

    pub(super) fn incoming(
        body: Incoming,
        trailer_blocklist: Vec<HeaderName>,
        permit: Option<OwnedSemaphorePermit>,
        close_signal: Option<tokio::sync::oneshot::Sender<()>>,
        cancellation: Option<Arc<CancellationSignal>>,
    ) -> Self {
        Self {
            kind: BodyKind::Incoming {
                body,
                trailer_blocklist,
            },
            permit,
            close_signal,
            cancellation,
        }
    }

    pub(super) fn finish(&mut self) {
        finish_body_fields(&mut self.permit, &mut self.close_signal);
    }
}

impl HyperBody for SessionBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this
            .cancellation
            .as_ref()
            .is_some_and(|signal| signal.is_cancelled())
        {
            this.finish();
            return Poll::Ready(None);
        }
        if let Some(signal) = &this.cancellation {
            signal.waker.register(context.waker());
            if signal.is_cancelled() {
                this.finish();
                return Poll::Ready(None);
            }
        }
        match &mut this.kind {
            BodyKind::Empty => {
                this.finish();
                Poll::Ready(None)
            }
            BodyKind::Incoming {
                body,
                trailer_blocklist,
            } => poll_incoming_body_frame(body, trailer_blocklist, context, &mut this.permit, &mut this.close_signal),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.cancellation
            .as_ref()
            .is_some_and(|signal| signal.is_cancelled())
            || match &self.kind {
                BodyKind::Empty => true,
                BodyKind::Incoming { body, .. } => body.is_end_stream(),
            }
    }

    fn size_hint(&self) -> SizeHint {
        match &self.kind {
            BodyKind::Empty => SizeHint::with_exact(0),
            BodyKind::Incoming { body, .. } => body.size_hint(),
        }
    }
}

fn poll_incoming_body_frame(
    body: &mut Incoming,
    trailer_blocklist: &[HeaderName],
    context: &mut Context<'_>,
    permit: &mut Option<OwnedSemaphorePermit>,
    close_signal: &mut Option<tokio::sync::oneshot::Sender<()>>,
) -> Poll<Option<Result<hyper::body::Frame<Bytes>, BoxError>>> {
    match Pin::new(body).poll_frame(context) {
        Poll::Ready(Some(Ok(mut frame))) => {
            if let Some(trailers) = frame.trailers_mut() {
                remove_trailer_fields(trailers, trailer_blocklist);
            }
            Poll::Ready(Some(Ok(frame)))
        }
        Poll::Ready(Some(Err(error))) => {
            finish_body_fields(permit, close_signal);
            Poll::Ready(Some(Err(Box::new(error))))
        }
        Poll::Ready(None) => {
            finish_body_fields(permit, close_signal);
            Poll::Ready(None)
        }
        Poll::Pending => Poll::Pending,
    }
}

fn finish_body_fields(
    permit: &mut Option<OwnedSemaphorePermit>,
    close_signal: &mut Option<tokio::sync::oneshot::Sender<()>>,
) {
    permit.take();
    if let Some(signal) = close_signal.take() {
        let _ = signal.send(());
    }
}

impl Drop for SessionBody {
    fn drop(&mut self) {
        self.finish();
    }
}
