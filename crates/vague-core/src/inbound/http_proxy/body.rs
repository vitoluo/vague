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
use crate::probe::{ProbeDetector, TempProbeCoordinator};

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
    pub(super) probe_transfer_end: Option<(Arc<ProbeDetector>, Arc<TempProbeCoordinator>, u64)>,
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
            probe_transfer_end: None,
        }
    }

    pub(super) fn incoming(
        body: Incoming,
        trailer_blocklist: Vec<HeaderName>,
        permit: Option<OwnedSemaphorePermit>,
        close_signal: Option<tokio::sync::oneshot::Sender<()>>,
        cancellation: Option<Arc<CancellationSignal>>,
        probe_transfer_end: Option<(Arc<ProbeDetector>, Arc<TempProbeCoordinator>, u64)>,
    ) -> Self {
        Self {
            kind: BodyKind::Incoming {
                body,
                trailer_blocklist,
            },
            permit,
            close_signal,
            cancellation,
            probe_transfer_end,
        }
    }

    pub(super) fn finish(&mut self) {
        if let Some((detector, temp_probe, id)) = self.probe_transfer_end.take() {
            detector.end_transfer(id);
            temp_probe.end_transfer(id);
        }
        self.permit.take();
        if let Some(signal) = self.close_signal.take() {
            let _ = signal.send(());
        }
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
            } => poll_incoming_body_frame(body, trailer_blocklist, context, &mut this.permit, &mut this.close_signal, &mut this.probe_transfer_end),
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

#[allow(clippy::too_many_arguments)]
fn poll_incoming_body_frame(
    body: &mut Incoming,
    trailer_blocklist: &[HeaderName],
    context: &mut Context<'_>,
    permit: &mut Option<OwnedSemaphorePermit>,
    close_signal: &mut Option<tokio::sync::oneshot::Sender<()>>,
    probe_transfer_end: &mut Option<(Arc<ProbeDetector>, Arc<TempProbeCoordinator>, u64)>,
) -> Poll<Option<Result<hyper::body::Frame<Bytes>, BoxError>>> {
    match Pin::new(body).poll_frame(context) {
        Poll::Ready(Some(Ok(mut frame))) => {
            if let Some(trailers) = frame.trailers_mut() {
                remove_trailer_fields(trailers, trailer_blocklist);
            }
            Poll::Ready(Some(Ok(frame)))
        }
        Poll::Ready(Some(Err(error))) => {
            finish_body_fields(permit, close_signal, probe_transfer_end);
            Poll::Ready(Some(Err(Box::new(error))))
        }
        Poll::Ready(None) => {
            finish_body_fields(permit, close_signal, probe_transfer_end);
            Poll::Ready(None)
        }
        Poll::Pending => Poll::Pending,
    }
}

fn finish_body_fields(
    permit: &mut Option<OwnedSemaphorePermit>,
    close_signal: &mut Option<tokio::sync::oneshot::Sender<()>>,
    probe_transfer_end: &mut Option<(Arc<ProbeDetector>, Arc<TempProbeCoordinator>, u64)>,
) {
    if let Some((detector, temp_probe, id)) = probe_transfer_end.take() {
        detector.end_transfer(id);
        temp_probe.end_transfer(id);
    }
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
