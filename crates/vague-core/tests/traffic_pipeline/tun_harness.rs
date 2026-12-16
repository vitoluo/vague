use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::sync::mpsc;
use vague_core::tun::{UdpFlowEvent, UdpFlowObserver};

pub struct RecordingUdpObserver {
    pub events: mpsc::UnboundedSender<UdpFlowEvent>,
}

impl UdpFlowObserver for RecordingUdpObserver {
    fn observe(&self, event: UdpFlowEvent) {
        let _ = self.events.send(event);
    }
}

fn inet_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn ipv4_sum_slice(data: &[u8]) -> u32 {
    let mut sum = 0_u32;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    sum
}

fn build_ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, l4: &[u8]) -> Vec<u8> {
    let total_len = (20 + l4.len()) as u16;
    let mut pkt = vec![0_u8; total_len as usize];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000_u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = proto;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let csum = inet_checksum(ipv4_sum_slice(&pkt[..20]));
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    pkt[20..].copy_from_slice(l4);
    pkt
}

pub fn build_ipv4_udp(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) = (src.ip(), dst.ip()) else {
        panic!("仅支持 IPv4 测试报文");
    };
    let udp_len = (8 + payload.len()) as u16;
    let mut udp = vec![0_u8; udp_len as usize];
    udp[0..2].copy_from_slice(&src.port().to_be_bytes());
    udp[2..4].copy_from_slice(&dst.port().to_be_bytes());
    udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
    udp[8..].copy_from_slice(payload);
    let sum = ipv4_sum_slice(&src_ip.octets())
        + ipv4_sum_slice(&dst_ip.octets())
        + 17_u32
        + (udp_len as u32)
        + ipv4_sum_slice(&udp);
    let csum = match inet_checksum(sum) {
        0 => 0xFFFF,
        v => v,
    };
    udp[6..8].copy_from_slice(&csum.to_be_bytes());
    build_ipv4_packet(src_ip, dst_ip, 17, &udp)
}

pub fn build_ipv4_tcp(
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) = (src.ip(), dst.ip()) else {
        panic!("仅支持 IPv4 测试报文");
    };
    let tcp_len = (20 + payload.len()) as u16;
    let mut tcp = vec![0_u8; tcp_len as usize];
    tcp[0..2].copy_from_slice(&src.port().to_be_bytes());
    tcp[2..4].copy_from_slice(&dst.port().to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
    tcp[12] = 5 << 4;
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&65535_u16.to_be_bytes());
    tcp[20..].copy_from_slice(payload);
    let sum = ipv4_sum_slice(&src_ip.octets())
        + ipv4_sum_slice(&dst_ip.octets())
        + 6_u32
        + (tcp_len as u32)
        + ipv4_sum_slice(&tcp);
    let csum = inet_checksum(sum);
    tcp[16..18].copy_from_slice(&csum.to_be_bytes());
    build_ipv4_packet(src_ip, dst_ip, 6, &tcp)
}

#[derive(Clone, Debug)]
pub struct ParsedL4Packet {
    pub proto: u8,
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub tcp_seq: u32,
    pub tcp_flags: u8,
    pub payload: Vec<u8>,
}

pub fn parse_ipv4_l4(pkt: &[u8]) -> Option<ParsedL4Packet> {
    if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if pkt.len() < ihl {
        return None;
    }
    let proto = pkt[9];
    let src_ip = IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]));
    let dst_ip = IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]));
    let l4 = &pkt[ihl..];
    match proto {
        17 if l4.len() >= 8 => Some(ParsedL4Packet {
            proto,
            src: SocketAddr::new(src_ip, u16::from_be_bytes([l4[0], l4[1]])),
            dst: SocketAddr::new(dst_ip, u16::from_be_bytes([l4[2], l4[3]])),
            tcp_seq: 0,
            tcp_flags: 0,
            payload: l4[8..].to_vec(),
        }),
        6 if l4.len() >= 20 => {
            let doff = ((l4[12] >> 4) as usize) * 4;
            if l4.len() < doff {
                return None;
            }
            Some(ParsedL4Packet {
                proto,
                src: SocketAddr::new(src_ip, u16::from_be_bytes([l4[0], l4[1]])),
                dst: SocketAddr::new(dst_ip, u16::from_be_bytes([l4[2], l4[3]])),
                tcp_seq: u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]),
                tcp_flags: l4[13],
                payload: l4[doff..].to_vec(),
            })
        }
        _ => None,
    }
}

type FlowKey = (u8, SocketAddr, SocketAddr);

pub struct TunTestHarness {
    pub tx: mpsc::UnboundedSender<Vec<u8>>,
    routes: Arc<Mutex<HashMap<FlowKey, mpsc::UnboundedSender<ParsedL4Packet>>>>,
    driver: tokio::task::JoinHandle<()>,
}

impl Drop for TunTestHarness {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

impl TunTestHarness {
    pub fn spawn(stack: netstack_smoltcp::stack::Stack) -> Self {
        use futures_util::{SinkExt, StreamExt};
        let (mut sink, mut stream) = stack.split();
        let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let routes: Arc<Mutex<HashMap<FlowKey, mpsc::UnboundedSender<ParsedL4Packet>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let routes_bg = Arc::clone(&routes);
        let driver = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    outbound = rx.recv() => {
                        let Some(pkt) = outbound else { break; };
                        if sink.send(pkt).await.is_err() { break; }
                    }
                    inbound = stream.next() => {
                        let Some(Ok(pkt)) = inbound else { break; };
                        if let Some(parsed) = parse_ipv4_l4(&pkt)
                            && let Some(ch) = routes_bg.lock().unwrap().get(&(parsed.proto, parsed.dst, parsed.src)).cloned()
                        {
                            let _ = ch.send(parsed);
                        }
                    }
                }
            }
        });
        Self { tx, routes, driver }
    }

    pub fn subscribe(&self, proto: u8, client: SocketAddr, server: SocketAddr) -> mpsc::UnboundedReceiver<ParsedL4Packet> {
        let (tx, rx) = mpsc::unbounded_channel();
        self.routes.lock().unwrap().insert((proto, client, server), tx);
        rx
    }

    pub fn send_udp(&self, client: SocketAddr, server: SocketAddr, payload: &[u8]) {
        self.tx.send(build_ipv4_udp(client, server, payload)).unwrap();
    }

    async fn await_syn_ack(&self, rx: &mut mpsc::UnboundedReceiver<ParsedL4Packet>) -> io::Result<u32> {
        loop {
            let pkt = tokio::time::timeout(Duration::from_secs(3), rx.recv())
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TUN TCP SYN-ACK 超时"))?
                .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "TUN 驱动退出"))?;
            if (pkt.tcp_flags & 0x04) != 0 {
                return Err(io::Error::new(io::ErrorKind::ConnectionReset, "TUN TCP 收到 RST"));
            }
            if (pkt.tcp_flags & 0x12) == 0x12 {
                return Ok(pkt.tcp_seq.wrapping_add(1));
            }
        }
    }

    pub async fn tcp_connect_and_exchange(
        &self,
        client: SocketAddr,
        server: SocketAddr,
        first_payload: &[u8],
    ) -> io::Result<(Vec<u8>, mpsc::UnboundedReceiver<ParsedL4Packet>, u32, u32)> {
        let mut rx = self.subscribe(6, client, server);
        let mut cli_seq = 10_000_u32;
        self.tx.send(build_ipv4_tcp(client, server, cli_seq, 0, 0x02, &[])).unwrap();
        cli_seq += 1;
        let mut srv_nxt = self.await_syn_ack(&mut rx).await?;
        self.tx.send(build_ipv4_tcp(client, server, cli_seq, srv_nxt, 0x10, &[])).unwrap();
        if !first_payload.is_empty() {
            self.tx.send(build_ipv4_tcp(client, server, cli_seq, srv_nxt, 0x18, first_payload)).unwrap();
            cli_seq = cli_seq.wrapping_add(first_payload.len() as u32);
        }
        let data = self.collect_tcp_reply(&mut rx, client, server, cli_seq, &mut srv_nxt, first_payload).await?;
        Ok((data, rx, cli_seq, srv_nxt))
    }

    async fn collect_tcp_reply(
        &self,
        rx: &mut mpsc::UnboundedReceiver<ParsedL4Packet>,
        client: SocketAddr,
        server: SocketAddr,
        cli_seq: u32,
        srv_nxt: &mut u32,
        first_payload: &[u8],
    ) -> io::Result<Vec<u8>> {
        let mut data = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
            let pkt = match tokio::time::timeout(remain, rx.recv()).await {
                Ok(Some(p)) => p,
                Ok(None) => break,
                Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "读取 TUN TCP 响应超时")),
            };
            if !pkt.payload.is_empty() && pkt.tcp_seq == *srv_nxt {
                *srv_nxt = srv_nxt.wrapping_add(pkt.payload.len() as u32);
                data.extend_from_slice(&pkt.payload);
                self.tx.send(build_ipv4_tcp(client, server, cli_seq, *srv_nxt, 0x10, &[])).unwrap();
                if data.ends_with(b"\n") || data.starts_with(b"HTTP/1.1 200") || !first_payload.contains(&b'\n') {
                    break;
                }
            }
            if (pkt.tcp_flags & 0x05) != 0 {
                return Err(io::Error::new(io::ErrorKind::ConnectionReset, "TUN TCP 连接提前关闭"));
            }
        }
        Ok(data)
    }
}
