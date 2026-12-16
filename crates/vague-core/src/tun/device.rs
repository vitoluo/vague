use std::io;

use tun_rs::AsyncDevice;

use super::DeviceParts;
use crate::platform::tun::Identity;

pub struct TunDevice {
    device: AsyncDevice,
    identity: Identity,
    mtu: u16,
    name: String,
    #[cfg(windows)]
    peer_route: super::PeerRoute,
    shutdown: tokio::sync::watch::Sender<bool>,
}

impl TunDevice {
    pub(super) fn from_parts(parts: DeviceParts) -> Self {
        Self {
            device: parts.device,
            identity: parts.identity,
            mtu: parts.mtu,
            name: parts.name,
            #[cfg(windows)]
            peer_route: parts.peer_route,
            shutdown: parts.shutdown,
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn routing_identity(&self) -> crate::platform::tun::Identity {
        self.identity.clone()
    }

    pub(crate) fn routing_shutdown_receiver(&self) -> tokio::sync::watch::Receiver<bool> {
        self.shutdown.subscribe()
    }

    pub fn mtu(&self) -> u16 {
        self.mtu
    }

    pub fn health_probe(
        &self,
    ) -> impl Fn() -> tokio::task::JoinHandle<io::Result<()>> + Send + Sync + 'static {
        let identity = self.identity.clone();
        move || {
            let identity = identity.clone();
            tokio::task::spawn_blocking(move || crate::platform::tun::verify_identity(&identity))
        }
    }

    /// 获取可独立调度的 I/O 停止信号发送端。
    pub fn io_stop_handle(&self) -> tokio::sync::watch::Sender<bool> {
        self.shutdown.clone()
    }

    pub async fn recv_packet(&self) -> io::Result<Vec<u8>> {
        let mut shutdown = self.shutdown.subscribe();
        let mut packet = vec![0; super::MAX_PACKET_LENGTH];
        let length = self
            .recv_packet_with_shutdown(&mut shutdown, &mut packet)
            .await?;
        packet.truncate(length);
        Ok(packet)
    }

    /// 复用调用方缓冲区并复用已有停机接收端读取单个原始 IP 报文。
    pub(crate) async fn recv_packet_with_shutdown(
        &self,
        shutdown: &mut tokio::sync::watch::Receiver<bool>,
        buffer: &mut [u8],
    ) -> io::Result<usize> {
        loop {
            if *shutdown.borrow() {
                return Err(super::cancelled_error());
            }

            let result = tokio::select! {
                biased;
                _ = shutdown.changed() => return Err(super::cancelled_error()),
                result = self.device.recv(buffer) => result,
            };

            match packet_read_progress(result, buffer.len())? {
                Some(length) => return Ok(length),
                None => tokio::task::yield_now().await,
            }
        }
    }

    pub async fn send_packet(&self, packet: &[u8]) -> io::Result<()> {
        let mut shutdown = self.shutdown.subscribe();
        self.send_packet_with_shutdown(packet, &mut shutdown).await
    }

    /// 复用已有停机接收端向设备写入单个原始 IP 报文。
    pub(crate) async fn send_packet_with_shutdown(
        &self,
        packet: &[u8],
        shutdown: &mut tokio::sync::watch::Receiver<bool>,
    ) -> io::Result<()> {
        let maximum = if cfg!(windows) {
            super::WINDOWS_MAX_PACKET_LENGTH
        } else {
            super::MAX_PACKET_LENGTH
        };
        if packet.is_empty() || packet.len() > maximum {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN 报文长度超出设备单包范围",
            ));
        }

        loop {
            if *shutdown.borrow() {
                return Err(super::cancelled_error());
            }

            #[cfg(windows)]
            let result = self.device.try_send(packet);

            #[cfg(not(windows))]
            let result = tokio::select! {
                biased;
                _ = shutdown.changed() => return Err(super::cancelled_error()),
                result = self.device.send(packet) => result,
            };

            match packet_write_progress(result, packet.len())? {
                WriteProgress::Complete => return Ok(()),
                WriteProgress::RetryAfterWait => {
                    tokio::select! {
                        biased;
                        _ = shutdown.changed() => return Err(super::cancelled_error()),
                        _ = tokio::time::sleep(super::SEND_RETRY_DELAY) => {}
                    }
                }
                WriteProgress::RetryImmediately => tokio::task::yield_now().await,
            }
        }
    }

    /// 立即广播 I/O 停止并在阻塞线程池释放 tun-rs 非持久设备句柄。
    pub async fn close(self) -> io::Result<()> {
        self.shutdown.send_replace(true);
        let device = self.device;
        #[cfg(windows)]
        let mut peer_route = self.peer_route;

        tokio::task::spawn_blocking(move || {
            #[cfg(windows)]
            let route_result = peer_route.remove();
            drop(device);
            #[cfg(windows)]
            {
                drop(peer_route);
                route_result
            }
            #[cfg(not(windows))]
            Ok(())
        })
        .await
        .map_err(|error| io::Error::other(format!("TUN 设备关闭任务失败：{error}")))?
    }
}

#[derive(Debug)]
enum WriteProgress {
    Complete,
    RetryImmediately,
    RetryAfterWait,
}

fn packet_read_progress(result: io::Result<usize>, capacity: usize) -> io::Result<Option<usize>> {
    match result {
        Ok(0) => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "TUN 设备已关闭",
        )),
        Ok(length) if length <= capacity => Ok(Some(length)),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TUN 设备返回超出缓冲区的报文",
        )),
        Err(error) if error.kind() == io::ErrorKind::Interrupted => Ok(None),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
        Err(error) => Err(error),
    }
}

fn packet_write_progress(
    result: io::Result<usize>,
    packet_length: usize,
) -> io::Result<WriteProgress> {
    match result {
        Ok(length) if length == packet_length => Ok(WriteProgress::Complete),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "TUN 设备未写入完整报文",
        )),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            Ok(WriteProgress::RetryAfterWait)
        }
        Err(error) if error.kind() == io::ErrorKind::Interrupted => {
            Ok(WriteProgress::RetryImmediately)
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
#[path = "device_test.rs"]
mod tests;
