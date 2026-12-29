use std::{
    io,
    sync::{Arc, Mutex, Weak, atomic::Ordering},
};

use tokio::time::Instant;

use super::logical::{DeferredCleanup, PhysicalAssociation, UdpFlows};
use super::quic_probe::{maybe_register_quic_low_speed_on_recv, report_proxy_quic_first_downlink};
use super::{
    UdpCloseReason, UdpFlowEvent, UdpFlowObserver, UdpFlowOperations, UdpFlowSender,
    cancelled_error, closed_error, lock,
};
use crate::{
    TunSessionContext,
    outbound::{OutboundDatagram, OutboundTarget},
};

pub(super) async fn receive_loop(
    assoc: Arc<PhysicalAssociation>,
    flows: Weak<Mutex<UdpFlows>>,
    sender: Arc<dyn UdpFlowSender>,
    operations: Arc<dyn UdpFlowOperations>,
    mut session: TunSessionContext,
    observer: Option<Arc<dyn UdpFlowObserver>>,
) {
    if !wait_assoc_recv_ready(&assoc, &mut session).await {
        return;
    }
    let result = receive_loop_body(&assoc, &flows, &sender, &operations, &mut session, observer.as_deref()).await;
    finish_receive_loop(assoc, flows, result, observer);
}

async fn wait_assoc_recv_ready(assoc: &PhysicalAssociation, session: &mut TunSessionContext) -> bool {
    let mut stopped_rx = assoc.subscribe_stopped();
    let mut ready_rx = assoc.subscribe_recv_ready();
    while !*ready_rx.borrow() {
        if *stopped_rx.borrow() {
            return false;
        }
        tokio::select! {
            biased;
            _ = session.stopped() => return false,
            _ = stopped_rx.changed() => return false,
            changed = ready_rx.changed() => {
                if changed.is_err() {
                    return false;
                }
            }
        }
    }
    true
}

async fn receive_loop_body(
    assoc: &PhysicalAssociation,
    flows: &Weak<Mutex<UdpFlows>>,
    sender: &Arc<dyn UdpFlowSender>,
    operations: &Arc<dyn UdpFlowOperations>,
    session: &mut TunSessionContext,
    observer: Option<&dyn UdpFlowObserver>,
) -> io::Result<()> {
    let mut stopped_rx = assoc.subscribe_stopped();
    loop {
        if *stopped_rx.borrow() {
            return Err(closed_error());
        }
        let datagram: OutboundDatagram = tokio::select! {
            biased;
            _ = session.stopped() => return Err(cancelled_error()),
            _ = stopped_rx.changed() => return Err(closed_error()),
            received = assoc.session.recv() => match received {
                Ok(datagram) => datagram,
                Err(error) => return Err(error.into_io_error()),
            },
        };
        handle_inbound_datagram(assoc, flows, sender, operations, observer, datagram).await?;
    }
}

async fn handle_inbound_datagram(
    assoc: &PhysicalAssociation,
    flows: &Weak<Mutex<UdpFlows>>,
    sender: &Arc<dyn UdpFlowSender>,
    operations: &Arc<dyn UdpFlowOperations>,
    observer: Option<&dyn UdpFlowObserver>,
    datagram: OutboundDatagram,
) -> io::Result<()> {
    let Some((visible_source, _fake_ip, logical_key)) = assoc.match_return(&datagram.source) else {
        return Ok(());
    };
    let Some(flows_arc) = flows.upgrade() else {
        return Err(closed_error());
    };
    let Some(logical) = lock(&flows_arc).lookup_active_logical(&logical_key, Instant::now()) else {
        return Ok(());
    };
    logical.cancel_quic_timeout_on_inbound();
    let payload_len = datagram.payload.len();
    sender.send_to(visible_source, assoc.key.source, &datagram.payload).await?;
    maybe_register_quic_low_speed_on_recv(&logical, operations.as_ref());
    report_proxy_quic_first_downlink(&logical, operations.as_ref());
    logical.flow_counter.add_download(payload_len as u64);
    if let Some(counter) = &logical.counter {
        counter.add_download(payload_len as u64);
    }
    assoc.inbound_bytes.fetch_add(payload_len as u64, Ordering::Relaxed);
    if let Some(observer) = observer {
        let actual_source = match datagram.source {
            OutboundTarget::Ip(addr) => addr,
            OutboundTarget::Domain { .. } => visible_source,
        };
        observer.observe(UdpFlowEvent::Returned {
            flow_id: assoc.flow_id,
            client: assoc.key.source,
            actual_source,
            visible_source,
            outbound: assoc.key.outbound.clone(),
            association: assoc.association_kind(),
            bytes: payload_len,
        });
    }
    Ok(())
}

fn finish_receive_loop(
    assoc: Arc<PhysicalAssociation>,
    flows: Weak<Mutex<UdpFlows>>,
    result: io::Result<()>,
    observer: Option<Arc<dyn UdpFlowObserver>>,
) {
    let reason = assoc.current_close_reason().unwrap_or_else(|| match result {
        Ok(()) => UdpCloseReason::Stopped,
        Err(error) if error.kind() == io::ErrorKind::TimedOut => UdpCloseReason::Idle,
        Err(error) if error.kind() == io::ErrorKind::Interrupted => UdpCloseReason::Stopped,
        Err(error) if error.kind() == io::ErrorKind::NotFound => UdpCloseReason::MappingChanged,
        Err(error) => {
            crate::log::error(format_args!(
                "TUN UDP物理关联接收失败 flow_id={} source={}：{error}",
                assoc.flow_id, assoc.key.source,
            ));
            UdpCloseReason::SocketError
        }
    });
    assoc.stop(reason);
    if let Some(flows_arc) = flows.upgrade() {
        let mut cleanup = DeferredCleanup::default();
        lock(&flows_arc).remove_physical_and_logicals(&assoc.key, reason, &mut cleanup);
        cleanup.finish();
    } else {
        let _ = assoc.session.close();
    }
    if let Some(observer) = observer {
        observer.observe(UdpFlowEvent::Closed {
            flow_id: assoc.flow_id,
            source: assoc.key.source,
            outbound: assoc.key.outbound.clone(),
            association: assoc.association_kind(),
            reason,
            summary: assoc.summary(),
        });
    }
}
