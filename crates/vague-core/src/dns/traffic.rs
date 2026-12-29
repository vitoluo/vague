use std::{io, time::Duration};

use dnsbox::Message as WireMessage;
use guess::{DetectionStatus, Protocol};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::{Instant, timeout_at},
};

use crate::routing::RoutingEngine;

use super::query::DnsResolver;

const DNS_HEADER_LEN: usize = 12;
const DNS_TCP_PREFIX_LEN: usize = 2;
const DNS_TCP_MIN_FRAME_LEN: usize = DNS_HEADER_LEN + DNS_TCP_PREFIX_LEN;
const DNS_TCP_FRAME_BUDGET: Duration = Duration::from_secs(5);
const DNS_TCP_IDLE_BUDGET: Duration = Duration::from_secs(30);
const MAX_READ_SIZE: usize = 8192;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TcpDnsProbe {
    NeedMore,
    Dns,
    NotDns,
}

/// 在异步读取被取消时恢复缓冲区长度，防止已分配槽位被当成真实字节。
struct TruncateOnDrop<'a> {
    buf: &'a mut Vec<u8>,
    len: usize,
}

impl Drop for TruncateOnDrop<'_> {
    fn drop(&mut self) {
        self.buf.truncate(self.len);
    }
}

/// 保留用于协议识别的客户端前缀；普通流可原样取回，DNS流交给长度帧会话。
pub struct TcpDnsClassifier {
    buffered: Vec<u8>,
    first_byte_at: Option<Instant>,
    candidate: bool,
    probe: TcpDnsProbe,
}

impl Default for TcpDnsClassifier {
    fn default() -> Self {
        Self::new()
    }
}

impl TcpDnsClassifier {
    pub fn new() -> Self {
        Self {
            buffered: Vec::new(),
            first_byte_at: None,
            candidate: false,
            probe: TcpDnsProbe::NeedMore,
        }
    }

    pub fn probe(&self) -> TcpDnsProbe {
        self.probe
    }

    /// 按识别所需的最小字节数读取，便于与SS服务端读取并发而不多消费客户端数据。
    pub async fn read_next<R>(&mut self, reader: &mut R) -> io::Result<TcpDnsProbe>
    where
        R: AsyncRead + Unpin,
    {
        if self.probe != TcpDnsProbe::NeedMore {
            return Ok(self.probe);
        }

        let remaining = self.remaining_to_read();
        if remaining == 0 {
            return Ok(self.probe);
        }

        let deadline = self.candidate_deadline();
        let old_len = self.buffered.len();
        let read_limit = remaining.min(MAX_READ_SIZE);
        self.buffered.resize(old_len + read_limit, 0);
        // 保证未来被 tokio::select! 取消时也会截断预留空间，避免死循环。
        let mut guard = TruncateOnDrop {
            buf: &mut self.buffered,
            len: old_len,
        };
        #[allow(
            clippy::indexing_slicing,
            reason = "刚 resize 至 old_len + read_limit，old_len 恒 <= buf.len()"
        )]
        let tail = &mut guard.buf[old_len..];
        let read_result = if let Some(deadline) = deadline {
            match timeout_at(deadline, reader.read(tail)).await {
                Ok(result) => result,
                Err(_) => return Err(timeout_error("DNS TCP首帧组装超时")),
            }
        } else {
            reader.read(tail).await
        };

        let read = match read_result {
            Ok(read) => {
                guard.len = old_len + read;
                read
            }
            Err(error) => return Err(error),
        };
        drop(guard);

        if read == 0 {
            self.probe = TcpDnsProbe::NotDns;
            return Ok(self.probe);
        }

        self.evaluate_buffered();
        if let Some(deadline) = self.candidate_deadline()
            && Instant::now() >= deadline
            && self.probe == TcpDnsProbe::NeedMore
        {
            return Err(timeout_error("DNS TCP首帧组装超时"));
        }
        Ok(self.probe)
    }

    /// 取回分类期间已读的所有字节，供普通TCP流按原序回放。
    pub fn into_buffered(self) -> Vec<u8> {
        self.buffered
    }

    pub fn into_dns_session(self) -> Option<DnsTcpSession> {
        if self.probe != TcpDnsProbe::Dns {
            return None;
        }
        let &[len_hi, len_lo] = self.buffered.first_chunk::<DNS_TCP_PREFIX_LEN>()?;
        let first_len = u16::from_be_bytes([len_hi, len_lo]) as usize;
        let payload = self
            .buffered
            .get(DNS_TCP_PREFIX_LEN..DNS_TCP_PREFIX_LEN + first_len)?;

        Some(DnsTcpSession {
            first_payload: payload.to_vec(),
            first_byte_at: self.first_byte_at?,
        })
    }

    fn evaluate_buffered(&mut self) {
        if self.buffered.is_empty() || self.probe != TcpDnsProbe::NeedMore {
            return;
        }
        self.first_byte_at.get_or_insert_with(Instant::now);

        let Some(&[len_hi, len_lo]) = self.buffered.first_chunk::<DNS_TCP_PREFIX_LEN>() else {
            return;
        };
        let message_len = u16::from_be_bytes([len_hi, len_lo]) as usize;
        if message_len < DNS_HEADER_LEN {
            self.probe = TcpDnsProbe::NotDns;
            return;
        }

        // 长度前缀及DNS头未齐时，不使用guess的NoMatch结束识别。
        if self.buffered.len() < DNS_TCP_MIN_FRAME_LEN {
            return;
        }

        #[allow(
            clippy::indexing_slicing,
            reason = "已校验 self.buffered.len() >= DNS_TCP_MIN_FRAME_LEN > DNS_TCP_PREFIX_LEN"
        )]
        let payload = &self.buffered[DNS_TCP_PREFIX_LEN..];
        let status = Protocol::Dns.probe(payload);
        if status == DetectionStatus::NoMatch {
            self.probe = TcpDnsProbe::NotDns;
            return;
        }
        self.candidate = true;

        let frame_end = DNS_TCP_PREFIX_LEN + message_len;
        let Some(frame) = self.buffered.get(DNS_TCP_PREFIX_LEN..frame_end) else {
            return;
        };

        self.probe = if WireMessage::parse_validated(frame).is_ok() {
            TcpDnsProbe::Dns
        } else {
            TcpDnsProbe::NotDns
        };
    }

    fn remaining_to_read(&self) -> usize {
        let Some(&[len_hi, len_lo]) = self.buffered.first_chunk::<DNS_TCP_PREFIX_LEN>() else {
            return DNS_TCP_PREFIX_LEN - self.buffered.len();
        };
        let message_len = u16::from_be_bytes([len_hi, len_lo]) as usize;
        if message_len < DNS_HEADER_LEN {
            return 0;
        }
        if self.buffered.len() < DNS_TCP_MIN_FRAME_LEN {
            return DNS_TCP_MIN_FRAME_LEN - self.buffered.len();
        }
        if self.candidate {
            return (DNS_TCP_PREFIX_LEN + message_len).saturating_sub(self.buffered.len());
        }
        0
    }

    fn candidate_deadline(&self) -> Option<Instant> {
        self.candidate
            .then(|| self.first_byte_at.map(|at| at + DNS_TCP_FRAME_BUDGET))
            .flatten()
    }
}

/// 已确认的DNS/TCP连接；仅对DNS长度帧应用组帧和无进展期限。
pub struct DnsTcpSession {
    first_payload: Vec<u8>,
    first_byte_at: Instant,
}

impl DnsTcpSession {
    pub async fn serve<S>(self, stream: &mut S, resolver: &DnsResolver) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.serve_inner(stream, resolver, None, true, None).await
    }

    /// 服务TUN上的DNS/TCP连接，并将该流ID传入DNS处理日志。
    pub async fn serve_for_flow<S>(
        self,
        stream: &mut S,
        resolver: &DnsResolver,
        flow_id: u64,
    ) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.serve_inner(stream, resolver, Some(flow_id), true, None)
            .await
    }

    /// 服务TUN上的DNS/TCP连接，并按路由表预判直连 SVCB/HTTPS 是否透传上游。
    pub async fn serve_for_flow_with_routing<S>(
        self,
        stream: &mut S,
        resolver: &DnsResolver,
        flow_id: u64,
        routing: Option<&RoutingEngine>,
    ) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.serve_inner(stream, resolver, Some(flow_id), true, routing)
            .await
    }

    /// 服务排除流的DNS/TCP连接，返回真实记录且不生成Fake-IP。
    pub async fn serve_real_for_flow<S>(
        self,
        stream: &mut S,
        resolver: &DnsResolver,
        flow_id: u64,
    ) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.serve_inner(stream, resolver, Some(flow_id), false, None)
            .await
    }

    async fn serve_inner<S>(
        self,
        stream: &mut S,
        resolver: &DnsResolver,
        flow_id: Option<u64>,
        fake_ip: bool,
        routing: Option<&RoutingEngine>,
    ) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let first_frame_deadline = self.first_byte_at + DNS_TCP_FRAME_BUDGET;
        if Instant::now() >= first_frame_deadline {
            return Err(timeout_error("DNS TCP首帧组装超时"));
        }

        let mut last_progress = Instant::now();
        write_dns_response(
            stream,
            resolver,
            &self.first_payload,
            flow_id,
            fake_ip,
            routing,
            &mut last_progress,
        )
        .await?;

        loop {
            let mut prefix = [0_u8; DNS_TCP_PREFIX_LEN];
            let read = read_with_deadline(
                stream,
                &mut prefix,
                last_progress + DNS_TCP_IDLE_BUDGET,
                &mut last_progress,
            )
            .await?;
            if read == 0 {
                return Ok(());
            }

            let frame_started_at = last_progress;
            if let Some(prefix_tail) = prefix.get_mut(read..)
                && !prefix_tail.is_empty()
            {
                read_exact_frame(
                    stream,
                    prefix_tail,
                    frame_started_at + DNS_TCP_FRAME_BUDGET,
                    &mut last_progress,
                )
                .await?;
            }

            let message_len = u16::from_be_bytes(prefix) as usize;
            if message_len < DNS_HEADER_LEN {
                return Err(invalid_data("DNS TCP帧短于DNS头"));
            }

            let mut request = vec![0_u8; message_len];
            read_exact_frame(
                stream,
                &mut request,
                frame_started_at + DNS_TCP_FRAME_BUDGET,
                &mut last_progress,
            )
            .await?;
            write_dns_response(
                stream,
                resolver,
                &request,
                flow_id,
                fake_ip,
                routing,
                &mut last_progress,
            )
            .await?;
        }
    }
}

/// 判断完整UDP数据报是否为有效明文DNS；调用方负责保留响应的可见来源地址。
pub fn is_dns_datagram(datagram: &[u8]) -> bool {
    if !matches!(
        Protocol::Dns.probe(datagram),
        DetectionStatus::Match | DetectionStatus::Incomplete
    ) {
        return false;
    }
    WireMessage::parse_validated(datagram).is_ok()
}

async fn write_dns_response<S>(
    stream: &mut S,
    resolver: &DnsResolver,
    request: &[u8],
    flow_id: Option<u64>,
    fake_ip: bool,
    routing: Option<&RoutingEngine>,
    last_progress: &mut Instant,
) -> io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    let response = match (flow_id, fake_ip) {
        (Some(flow_id), true) => {
            resolver
                .query_wire_for_flow_with_routing(request, flow_id, routing)
                .await
        }
        (Some(flow_id), false) => resolver.query_wire_real_for_flow(request, flow_id).await,
        (None, true) => resolver.query_wire_with_routing(request, routing).await,
        (None, false) => resolver.query_wire_real(request).await,
    }
    .map_err(io::Error::other)?;
    if response.wire.len() > u16::MAX as usize {
        return Err(invalid_data("DNS TCP响应超过长度前缀上限"));
    }

    let mut framed = Vec::with_capacity(DNS_TCP_PREFIX_LEN + response.wire.len());
    framed.extend_from_slice(&(response.wire.len() as u16).to_be_bytes());
    framed.extend_from_slice(&response.wire);
    write_progress(stream, &framed, last_progress).await
}

async fn read_exact_frame<R>(
    reader: &mut R,
    mut remaining: &mut [u8],
    frame_deadline: Instant,
    last_progress: &mut Instant,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
{
    while !remaining.is_empty() {
        let deadline = frame_deadline.min(*last_progress + DNS_TCP_IDLE_BUDGET);
        let read = read_with_deadline(reader, remaining, deadline, last_progress).await?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "DNS TCP帧未接收完整",
            ));
        }
        remaining = remaining.get_mut(read..).unwrap_or(&mut []);
    }
    Ok(())
}

async fn read_with_deadline<R>(
    reader: &mut R,
    buffer: &mut [u8],
    deadline: Instant,
    last_progress: &mut Instant,
) -> io::Result<usize>
where
    R: AsyncRead + Unpin,
{
    let read = match timeout_at(deadline, reader.read(buffer)).await {
        Ok(result) => result?,
        Err(_) => return Err(timeout_error("DNS TCP读取无进展超时")),
    };
    if read > 0 {
        *last_progress = Instant::now();
    }
    Ok(read)
}

async fn write_progress<W>(
    writer: &mut W,
    mut remaining: &[u8],
    last_progress: &mut Instant,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    while !remaining.is_empty() {
        let deadline = *last_progress + DNS_TCP_IDLE_BUDGET;
        let written = match timeout_at(deadline, writer.write(remaining)).await {
            Ok(result) => result?,
            Err(_) => return Err(timeout_error("DNS TCP写入无进展超时")),
        };
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "DNS TCP响应写入失败",
            ));
        }
        remaining = remaining.get(written..).unwrap_or(&[]);
        *last_progress = Instant::now();
    }
    writer_flush(writer, last_progress).await
}

async fn writer_flush<W>(writer: &mut W, last_progress: &mut Instant) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    match timeout_at(*last_progress + DNS_TCP_IDLE_BUDGET, writer.flush()).await {
        Ok(result) => result,
        Err(_) => Err(timeout_error("DNS TCP刷新无进展超时")),
    }
}

fn timeout_error(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, message)
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
#[path = "traffic_test.rs"]
mod tests;
