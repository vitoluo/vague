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

pub(crate) type FramedReader = SplitStream<Framed<TransportStream, LengthDelimitedCodec>>;
pub(crate) type FramedWriter = SplitSink<Framed<TransportStream, LengthDelimitedCodec>, Bytes>;

#[cfg(unix)]
type TransportStream = LocalSocketStream;

#[cfg(windows)]
const MAX_INITIAL_PIPE_LISTENING_RETRIES: u8 = 2;

#[cfg(windows)]
pub(crate) struct TransportStream {
    inner: LocalSocketStream,
    listening_retries: u8,
    seen_data: bool,
}

#[cfg(windows)]
impl TransportStream {
    fn new(inner: LocalSocketStream) -> Self {
        Self {
            inner,
            listening_retries: MAX_INITIAL_PIPE_LISTENING_RETRIES,
            seen_data: false,
        }
    }
}

#[cfg(windows)]
impl tokio::io::AsyncRead for TransportStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        use std::pin::Pin;
        use std::task::Poll;
        use windows_sys::Win32::Foundation::ERROR_PIPE_LISTENING;

        let this = self.get_mut();
        let filled_before = buf.filled().len();
        loop {
            match Pin::new(&mut this.inner).poll_read(cx, buf) {
                Poll::Ready(Err(error))
                    if !this.seen_data
                        && this.listening_retries > 0
                        && error.raw_os_error() == Some(ERROR_PIPE_LISTENING as i32) =>
                {
                    // mio 1.2.2/1.2.5 在 read_done 未过滤 ERROR_PIPE_LISTENING（tokio-rs/mio#2055），
                    // 返回该错误时内部已重新 schedule_read，重读即可获取首帧数据。
                    this.listening_retries -= 1;
                }
                other => {
                    if matches!(other, Poll::Ready(Ok(()))) && buf.filled().len() > filled_before {
                        this.seen_data = true;
                    }
                    return other;
                }
            }
        }
    }
}

#[cfg(windows)]
impl tokio::io::AsyncWrite for TransportStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }
}

pub struct FramedConnection {
    framed: Framed<TransportStream, LengthDelimitedCodec>,
}

impl FramedConnection {
    /// 为本机字节流创建带固定帧上限的控制连接。
    pub fn new(stream: LocalSocketStream) -> Self {
        let codec = LengthDelimitedCodec::builder()
            .max_frame_length(MAX_FRAME_LENGTH)
            .new_codec();
        #[cfg(windows)]
        let stream = TransportStream::new(stream);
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
        send_frame(&mut self.framed, frame).await
    }

    /// 执行 Windows 命名管道底层刷新；其他平台没有额外刷新步骤。
    #[cfg(feature = "server")]
    #[cfg_attr(
        unix,
        allow(
            clippy::unused_async,
            reason = "Windows 命名管道刷新路径需要异步 await，跨平台保持统一函数签名"
        )
    )]
    pub(crate) async fn flush_transport(&mut self) -> Result<(), IpcError> {
        #[cfg(windows)]
        {
            let LocalSocketStream::NamedPipe(stream) = &mut self.framed.get_mut().inner;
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
            let LocalSocketStream::NamedPipe(stream) = &mut self.framed.get_mut().inner;
            stream.inner_mut().assume_flushed();
        }
    }

    /// 接收并反序列化一条多路复用帧；EOF 表示字节流正常结束。
    pub async fn receive(&mut self) -> Result<Option<IpcFrame>, IpcError> {
        receive_frame(&mut self.framed).await
    }
}

async fn send_frame<S>(sink: &mut S, frame: &IpcFrame) -> Result<(), IpcError>
where
    S: futures_util::Sink<Bytes, Error = io::Error> + Unpin,
{
    let encoded = encode_frame(frame)?;
    sink.send(encoded).await.map_err(map_transport_error)
}

async fn receive_frame<S>(stream: &mut S) -> Result<Option<IpcFrame>, IpcError>
where
    S: futures_util::Stream<Item = Result<bytes::BytesMut, io::Error>> + Unpin,
{
    let Some(frame) = stream.next().await else {
        return Ok(None);
    };
    let frame = frame.map_err(|error| match error.kind() {
        io::ErrorKind::InvalidData => IpcError::InvalidFrame,
        _ => map_transport_error(error),
    })?;
    decode_frame(&frame).map(Some)
}

/// 通过拆分后的写半部发送一帧。
pub(crate) async fn send_split(
    writer: &mut FramedWriter,
    frame: &IpcFrame,
) -> Result<(), IpcError> {
    send_frame(writer, frame).await
}

/// 通过拆分后的读半部接收一帧。
pub(crate) async fn receive_split(reader: &mut FramedReader) -> Result<Option<IpcFrame>, IpcError> {
    receive_frame(reader).await
}
