use std::{io, net::SocketAddr, sync::Arc};

use futures_util::{SinkExt, StreamExt};
use netstack_smoltcp::udp::{ReadHalf, UdpSocket, WriteHalf};
use tokio::sync::Mutex;

/// 官方 netstack 的 UDP 接收端和可共享发送端。
pub struct UdpStack {
    receiver: UdpReceiver,
    sender: UdpSender,
}

/// 直接从官方 netstack 读取 UDP 数据报。
pub struct UdpReceiver {
    socket: ReadHalf,
}

/// 共享官方 netstack UDP Sink 的发送端；不缓存待发送数据报。
#[derive(Clone)]
pub struct UdpSender {
    socket: Arc<Mutex<WriteHalf>>,
}

/// 携带原始源、目标端点和完整载荷的 UDP 数据报。
pub struct UdpDatagram {
    payload: Vec<u8>,
    source: SocketAddr,
    destination: SocketAddr,
}

impl UdpStack {
    pub(crate) fn new(socket: UdpSocket) -> Self {
        let (receiver, sender) = socket.split();
        Self {
            receiver: UdpReceiver { socket: receiver },
            sender: UdpSender {
                socket: Arc::new(Mutex::new(sender)),
            },
        }
    }

    /// 将单一接收端和可并发共享的发送端交给流量处理器。
    pub fn split(self) -> (UdpReceiver, UdpSender) {
        (self.receiver, self.sender)
    }
}

impl UdpReceiver {
    /// 接收一个完整 UDP 数据报，并保留 IP 源和目标端点。
    pub async fn recv_from(&mut self) -> io::Result<UdpDatagram> {
        let Some((payload, source, destination)) = self.socket.next().await else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "TUN UDP 接收端已关闭",
            ));
        };

        Ok(UdpDatagram {
            payload,
            source,
            destination,
        })
    }
}

impl UdpSender {
    /// 从指定源端点向目标端点发送一个完整 UDP 数据报。
    pub async fn send_to(
        &self,
        source: SocketAddr,
        destination: SocketAddr,
        payload: &[u8],
    ) -> io::Result<()> {
        self.socket
            .lock()
            .await
            .send((payload.to_vec(), source, destination))
            .await
    }
}

impl UdpDatagram {
    /// 返回 UDP 源端点。
    pub fn source(&self) -> SocketAddr {
        self.source
    }

    /// 返回 UDP 目标端点。
    pub fn destination(&self) -> SocketAddr {
        self.destination
    }

    /// 借用数据报载荷。
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// 消费数据报并取得载荷及原始端点。
    pub fn into_parts(self) -> (Vec<u8>, SocketAddr, SocketAddr) {
        (self.payload, self.source, self.destination)
    }
}
