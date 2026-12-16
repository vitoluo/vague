use std::io;

use bytes::Bytes;
use futures_util::{
    SinkExt, StreamExt,
    stream::{SplitSink, SplitStream},
};
use interprocess::local_socket::tokio::Stream as LocalSocketStream;
use tokio_util::codec::{Framed, LengthDelimitedCodec};

use super::codec::{decode_frame, encode_frame};
use super::types::{IpcError, IpcFrame, MAX_FRAME_LENGTH, map_transport_error};

pub(crate) type FramedReader = SplitStream<Framed<LocalSocketStream, LengthDelimitedCodec>>;
pub(crate) type FramedWriter = SplitSink<Framed<LocalSocketStream, LengthDelimitedCodec>, Bytes>;

pub struct FramedConnection {
    framed: Framed<LocalSocketStream, LengthDelimitedCodec>,
}

impl FramedConnection {
    /// 为本机字节流创建带固定帧上限的控制连接。
    pub fn new(stream: LocalSocketStream) -> Self {
        let codec = LengthDelimitedCodec::builder()
            .max_frame_length(MAX_FRAME_LENGTH)
            .new_codec();
        Self {
            framed: Framed::new(stream, codec),
        }
    }

    /// 拆分为全双工并发读写半部。
    pub(crate) fn split(self) -> (FramedReader, FramedWriter) {
        let (writer, reader) = self.framed.split();
        (reader, writer)
    }

    /// 将拆分后的读写半部重新合并为 `FramedConnection`（供优雅退出刷新使用）。
    pub(crate) fn reunite(reader: FramedReader, writer: FramedWriter) -> Result<Self, IpcError> {
        writer
            .reunite(reader)
            .map(|framed| Self { framed })
            .map_err(|_| IpcError::EndpointUnavailable)
    }

    /// 序列化并发送一条不超过 1 MiB 的多路复用帧。
    pub async fn send(&mut self, frame: &IpcFrame) -> Result<(), IpcError> {
        let encoded = encode_frame(frame)?;
        self.framed.send(encoded).await.map_err(map_transport_error)
    }

    /// 执行 Windows 命名管道底层刷新；其他平台没有额外刷新步骤。
    pub(crate) async fn flush_transport(&mut self) -> Result<(), IpcError> {
        #[cfg(windows)]
        {
            let LocalSocketStream::NamedPipe(stream) = self.framed.get_mut();
            stream
                .inner_mut()
                .flush()
                .await
                .map_err(map_transport_error)
        }
        #[cfg(unix)]
        {
            Ok(())
        }
    }

    /// 清除 Windows 管道的 dirty 状态；失败路径明确放弃未确认数据，避免 Drop 进入 linger。
    pub(crate) fn assume_flushed(&mut self) {
        #[cfg(windows)]
        {
            let LocalSocketStream::NamedPipe(stream) = self.framed.get_mut();
            stream.inner_mut().assume_flushed();
        }
    }

    /// 接收并反序列化一条多路复用帧；EOF 表示字节流正常结束。
    pub async fn receive(&mut self) -> Result<Option<IpcFrame>, IpcError> {
        let Some(frame) = self.framed.next().await else {
            return Ok(None);
        };
        let frame = frame.map_err(|error| match error.kind() {
            io::ErrorKind::InvalidData => IpcError::InvalidFrame,
            _ => map_transport_error(error),
        })?;
        decode_frame(&frame).map(Some)
    }
}

/// 通过拆分后的写半部发送一帧。
pub(crate) async fn send_split(
    writer: &mut FramedWriter,
    frame: &IpcFrame,
) -> Result<(), IpcError> {
    let encoded = encode_frame(frame)?;
    writer.send(encoded).await.map_err(map_transport_error)
}

/// 通过拆分后的读半部接收一帧。
pub(crate) async fn receive_split(reader: &mut FramedReader) -> Result<Option<IpcFrame>, IpcError> {
    let Some(frame) = reader.next().await else {
        return Ok(None);
    };
    let frame = frame.map_err(|error| match error.kind() {
        io::ErrorKind::InvalidData => IpcError::InvalidFrame,
        _ => map_transport_error(error),
    })?;
    decode_frame(&frame).map(Some)
}
