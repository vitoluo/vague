#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "集成测试为独立编译单元，clippy 的 *-in-tests 配置仅豁免 #[cfg(test)] 单元测试"
)]

mod common;

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Empty};
use hyper::body::{Body as HyperBody, Incoming, SizeHint};
use hyper::upgrade;
use hyper_util::rt::TokioIo;
use shadowsocks::{
    config::{ServerConfig, ServerType, ServerUser, ServerUserManager},
    context::Context as SsContext,
    crypto::CipherKind,
    relay::{Address, tcprelay::ProxyServerStream},
};
use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;
use vague_core::{
    ProxyListenerConfig, SsProxyConfig,
    inbound::http_proxy::{HttpProxyServer, serve, serve_with_tls_config},
    pipeline::CorePipeline,
    routing::{RoutingMode, RoutingPaths},
};

const TEST_SS_PASSWORD: &str = "BwcHBwcHBwcHBwcHBwcHBw==";
const TEST_GLOBAL_USER_PSK: &str = "CwsLCwsLCwsLCwsLCwsLCw==";

fn test_global_user_manager() -> Arc<ServerUserManager> {
    let mut manager = ServerUserManager::new();
    manager.add_user(ServerUser::with_encoded_key("GLOBAL", TEST_GLOBAL_USER_PSK).unwrap());
    Arc::new(manager)
}

fn build_test_pipeline(ss_endpoint: SocketAddr, ss_password: &str) -> CorePipeline {
    static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let root = std::env::temp_dir().join(format!(
        "vague-http-proxy-test-{}-{}",
        std::process::id(),
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let pipeline = CorePipeline::new(RoutingPaths::from_data_dir(&root), RoutingMode::Global);
    let _ = pipeline
        .update_ss_proxy(SsProxyConfig::with_user_psks(
            ss_endpoint,
            ss_password,
            [("GLOBAL".to_owned(), TEST_GLOBAL_USER_PSK.to_owned())],
        ))
        .unwrap();
    pipeline
}

fn spawn_test_ss_server(
    ss_listener: TcpListener,
    ss_endpoint: SocketAddr,
    allowed_targets: Vec<SocketAddr>,
    accept_count: usize,
) -> tokio::task::JoinHandle<io::Result<()>> {
    let cipher = CipherKind::AEAD2022_BLAKE3_AES_128_GCM;
    let server_config = ServerConfig::new(ss_endpoint, TEST_SS_PASSWORD, cipher).unwrap();
    let server_context = SsContext::new_shared(ServerType::Server);
    tokio::spawn(async move {
        let mut transfers = JoinSet::new();
        for _ in 0..accept_count {
            let (socket, _) = tokio::time::timeout(Duration::from_secs(8), ss_listener.accept())
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SS客户端未连接"))??;
            let mut stream = ProxyServerStream::from_stream_with_user_manager(
                server_context.clone(),
                socket,
                cipher,
                server_config.key(),
                Some(test_global_user_manager()),
            );
            let target = stream
                .handshake()
                .await
                .map_err(|_| io::Error::other("读取SS目标失败"))?;
            let Address::SocketAddress(endpoint) = target else {
                return Err(io::Error::other("HTTP适配器路由了非SocketAddr目标"));
            };
            if !allowed_targets.contains(&endpoint) {
                return Err(io::Error::other("HTTP适配器路由了错误目标"));
            }
            transfers.spawn(async move {
                let mut destination = TcpStream::connect(endpoint).await?;
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut destination).await;
                Ok::<_, io::Error>(())
            });
        }
        while let Some(result) = transfers.join_next().await {
            result.map_err(|error| io::Error::other(error.to_string()))??;
        }
        Ok(())
    })
}

async fn start_proxy_harness(
    allowed_targets: Vec<SocketAddr>,
    accept_count: usize,
) -> (
    u16,
    HttpProxyServer,
    CorePipeline,
    tokio::task::JoinHandle<io::Result<()>>,
) {
    let (ss_listener, _) = common::bind_test_listener_pair().await;
    let ss_endpoint = ss_listener.local_addr().unwrap();
    let pipeline = build_test_pipeline(ss_endpoint, TEST_SS_PASSWORD);
    let ss_task = spawn_test_ss_server(ss_listener, ss_endpoint, allowed_targets, accept_count);
    let frontend_port = common::bindable_tcp_udp_port().await;
    let proxy_server = HttpProxyServer::start(
        ProxyListenerConfig {
            allow_lan: false,
            bind_address: "127.0.0.1".to_owned(),
            port: frontend_port,
        },
        pipeline.clone(),
    )
    .await
    .unwrap();
    (frontend_port, proxy_server, pipeline, ss_task)
}

async fn join_with_abort<T: Send + 'static>(
    task: &mut tokio::task::JoinHandle<T>,
    timeout_duration: Duration,
) -> Result<Result<T, tokio::task::JoinError>, tokio::time::error::Elapsed> {
    let result = tokio::time::timeout(timeout_duration, &mut *task).await;
    if result.is_err() {
        task.abort();
        let _ = task.await;
    }
    result
}

fn header_has_token(headers: &HeaderMap, name: HeaderName, token: &str) -> bool {
    headers
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|value| value.trim().eq_ignore_ascii_case(token))
}

fn server_name(host: &str) -> rustls::pki_types::ServerName<'static> {
    let unwrapped = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(address) = unwrapped.parse::<std::net::IpAddr>() {
        return rustls::pki_types::ServerName::IpAddress(address.into());
    }
    rustls::pki_types::ServerName::try_from(unwrapped.to_owned()).unwrap()
}

struct FixtureBody(VecDeque<hyper::body::Frame<Bytes>>);

impl FixtureBody {
    fn new(frames: impl IntoIterator<Item = hyper::body::Frame<Bytes>>) -> Self {
        Self(frames.into_iter().collect())
    }
}

impl HyperBody for FixtureBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        Poll::Ready(self.get_mut().0.pop_front().map(Ok))
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_empty()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::new()
    }
}

struct ObservedRequest {
    uri: String,
    body: Bytes,
    trailers: HeaderMap,
    accepts_trailers: bool,
    connection_nominates_te: bool,
    proxy_authorization: bool,
    authorization: Option<String>,
    nominated_header: bool,
}

#[derive(Debug)]
struct RawResponse {
    status: String,
    headers: HeaderMap,
    body: Vec<u8>,
    trailers: HeaderMap,
}

#[tokio::test]
async fn listener_stop_forcibly_closes_http_body_and_nested_shadowsocks_worker() {
    let _listener_lock = common::listener_test_lock().lock().await;
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_endpoint = target_listener.local_addr().unwrap();
    let mut target_task = tokio::spawn(async move {
        let (mut target, _) =
            tokio::time::timeout(Duration::from_secs(5), target_listener.accept())
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "目标服务未收到连接"))??;
        let request = read_test_request_head(&mut target).await?;
        target
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\npartial")
            .await?;
        let mut remaining = Vec::new();
        target.read_to_end(&mut remaining).await?;
        Ok::<_, io::Error>((request, remaining))
    });

    let (frontend_port, mut proxy_server, pipeline, mut ss_task) =
        start_proxy_harness(vec![target_endpoint], 1).await;

    let mut client = tokio::time::timeout(
        Duration::from_secs(3),
        TcpStream::connect(("127.0.0.1", frontend_port)),
    )
    .await
    .expect("连接本地HTTP代理超时")
    .expect("连接本地HTTP代理失败");
    let request = format!(
        "GET http://{target_endpoint}/hold?q=1 HTTP/1.1\r\nHost: {target_endpoint}\r\nProxy-Authorization: malformed\r\nAuthorization: Bearer origin\r\nConnection: keep-alive\r\n\r\n"
    );
    let flow_result = async {
        client
            .write_all(request.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        tokio::time::timeout(
            Duration::from_secs(3),
            read_until_test_marker(&mut client, b"\r\n\r\npartial"),
        )
        .await
        .map_err(|_| "读取代理响应头和首段响应体超时".to_owned())?
        .map_err(|e| e.to_string())
    }
    .await;

    proxy_server.stop();
    let mut frontend_tail = Vec::new();
    let frontend_eof = tokio::time::timeout(
        Duration::from_secs(3),
        client.read_to_end(&mut frontend_tail),
    )
    .await;
    let target_result = join_with_abort(&mut target_task, Duration::from_secs(3)).await;
    let ss_result = join_with_abort(&mut ss_task, Duration::from_secs(3)).await;
    proxy_server.stop_and_wait().await;
    pipeline.shutdown().await;
    let tracker_empty = pipeline.tracker().snapshot().connections.is_empty();

    let response = flow_result.expect("HTTP代理没有返回流式响应首段");
    assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 200"));
    assert!(frontend_eof.is_ok(), "listener.stop后前端响应流没有结束");
    let (request, unconsumed) = target_result
        .expect("listener.stop后目标端连接未关闭")
        .expect("目标服务任务未正常收束")
        .expect("目标服务读写失败");
    let request_lowercase = request.to_ascii_lowercase();
    assert!(request.starts_with("GET /hold?q=1 HTTP/1.1\r\n"));
    assert!(request_lowercase.contains("authorization: bearer origin\r\n"));
    assert!(!request_lowercase.contains("proxy-authorization:"));
    assert!(unconsumed.is_empty());
    assert!(ss_result.expect("listener.stop后SS转发未收束").unwrap().is_ok());
    assert!(tracker_empty, "监听器停止且管线关闭后不应残留活跃连接");
}

#[tokio::test]
async fn chunked_body_trailers_and_two_requests_use_separate_origin_connections() {
    let _listener_lock = common::listener_test_lock().lock().await;
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_endpoint = target_listener.local_addr().unwrap();
    let (observed_sender, mut observed_receiver) = mpsc::unbounded_channel();
    let accepted_count = Arc::new(AtomicUsize::new(0));
    let target_accepted_count = Arc::clone(&accepted_count);
    let response_index = Arc::new(AtomicUsize::new(0));
    let target_response_index = Arc::clone(&response_index);
    let mut target_task = tokio::spawn(async move {
        let mut conns = JoinSet::new();
        for _ in 0..2 {
            let (socket, _) = target_listener.accept().await?;
            target_accepted_count.fetch_add(1, Ordering::AcqRel);
            let observed_sender = observed_sender.clone();
            let target_response_index = Arc::clone(&target_response_index);
            let service = hyper::service::service_fn(move |request: Request<Incoming>| {
                let observed_sender = observed_sender.clone();
                let response_index = Arc::clone(&target_response_index);
                async move {
                    let (parts, body) = request.into_parts();
                    let collected = body.collect().await.expect("目标服务应读完请求体");
                    let trailers = collected.trailers().cloned().unwrap_or_default();
                    let _ = observed_sender.send(ObservedRequest {
                        uri: parts.uri.to_string(),
                        body: collected.to_bytes(),
                        trailers,
                        accepts_trailers: header_has_token(&parts.headers, header::TE, "trailers"),
                        connection_nominates_te: header_has_token(
                            &parts.headers,
                            header::CONNECTION,
                            "te",
                        ),
                        proxy_authorization: parts.headers.contains_key(header::PROXY_AUTHORIZATION),
                        authorization: parts
                            .headers
                            .get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned),
                        nominated_header: parts.headers.contains_key("x-remove"),
                    });
                    let mut response = if response_index.fetch_add(1, Ordering::AcqRel) == 0 {
                        let mut trailers = HeaderMap::new();
                        trailers.insert("x-trace", HeaderValue::from_static("response-trailer"));
                        trailers.insert(
                            header::PROXY_AUTHENTICATE,
                            HeaderValue::from_static("Basic realm=origin"),
                        );
                        trailers.insert("x-response-remove", HeaderValue::from_static("hidden"));
                        let mut response = Response::new(FixtureBody::new([
                            hyper::body::Frame::data(Bytes::from_static(b"first-response")),
                            hyper::body::Frame::trailers(trailers),
                        ]));
                        response.headers_mut().insert(
                            header::TRAILER,
                            HeaderValue::from_static("X-Trace, Proxy-Authenticate, X-Response-Remove"),
                        );
                        response.headers_mut().insert(
                            header::CONNECTION,
                            HeaderValue::from_static("X-Response-Remove, keep-alive"),
                        );
                        response
                            .headers_mut()
                            .insert("x-response-remove", HeaderValue::from_static("head-secret"));
                        response
                    } else {
                        Response::new(FixtureBody::new([hyper::body::Frame::data(
                            Bytes::from_static(b"second-response"),
                        )]))
                    };
                    *response.status_mut() = StatusCode::OK;
                    Ok::<_, std::convert::Infallible>(response)
                }
            });
            conns.spawn(async move {
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(socket), service)
                    .await
                    .map_err(|e| io::Error::other(e.to_string()))
            });
        }
        while let Some(result) = conns.join_next().await {
            result.map_err(|e| io::Error::other(e.to_string()))??;
        }
        Ok::<_, io::Error>(())
    });

    let (frontend_port, mut proxy_server, pipeline, mut ss_task) =
        start_proxy_harness(vec![target_endpoint], 2).await;

    let flow_result = async {
        let socket = tokio::time::timeout(
            Duration::from_secs(3),
            TcpStream::connect(("127.0.0.1", frontend_port)),
        )
        .await
        .map_err(|_| "连接本地HTTP代理超时".to_owned())?
        .map_err(|e| e.to_string())?;
        let mut client = tokio::io::BufReader::new(socket);
        let first_request = format!(
            "POST http://{target_endpoint}/upload HTTP/1.1\r\nHost: {target_endpoint}\r\nTransfer-Encoding: chunked\r\nTE: trailers\r\nTrailer: X-Trace, Proxy-Authorization, X-Remove\r\nConnection: X-Remove, keep-alive\r\nProxy-Authorization: malformed\r\nAuthorization: Bearer origin\r\n\r\n4\r\nbody\r\n0\r\nX-Trace: request-trailer\r\nProxy-Authorization: Basic bad\r\nX-Remove: hidden\r\n\r\n"
        );
        client
            .get_mut()
            .write_all(first_request.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let first_response =
            tokio::time::timeout(Duration::from_secs(3), read_test_response(&mut client))
                .await
                .map_err(|_| "读取首个HTTP响应超时".to_owned())?
                .map_err(|e| e.to_string())?;

        let second_request = format!(
            "GET http://{target_endpoint}/second HTTP/1.1\r\nHost: {target_endpoint}\r\nConnection: close\r\n\r\n"
        );
        client
            .get_mut()
            .write_all(second_request.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let second_response =
            tokio::time::timeout(Duration::from_secs(3), read_test_response(&mut client))
                .await
                .map_err(|_| "读取第二个HTTP响应超时".to_owned())?
                .map_err(|e| e.to_string())?;
        Ok::<_, String>((first_response, second_response))
    }
    .await;

    proxy_server.stop();
    let target_result = join_with_abort(&mut target_task, Duration::from_secs(3)).await;
    let ss_result = join_with_abort(&mut ss_task, Duration::from_secs(3)).await;
    proxy_server.stop_and_wait().await;
    pipeline.shutdown().await;
    let tracker_empty = pipeline.tracker().snapshot().connections.is_empty();

    let (first_response, second_response) = flow_result.expect("分块请求或新建上游连接失败");
    assert_eq!(first_response.status, "HTTP/1.1 200 OK");
    assert_eq!(first_response.body, b"first-response");
    assert_eq!(
        first_response
            .trailers
            .get("x-trace")
            .map(HeaderValue::as_bytes),
        Some(b"response-trailer".as_slice()),
        "first response: {first_response:?}"
    );
    assert_eq!(
        first_response.trailers[header::PROXY_AUTHENTICATE],
        "Basic realm=origin"
    );
    assert!(!first_response.trailers.contains_key("x-response-remove"));
    assert!(!first_response.headers.contains_key("x-response-remove"));
    assert_eq!(second_response.status, "HTTP/1.1 200 OK");
    assert_eq!(second_response.body, b"second-response");

    let first = observed_receiver.recv().await.expect("目标服务未收到首个请求");
    let second = observed_receiver
        .recv()
        .await
        .expect("目标服务未收到新建连接上的第二个请求");
    assert_eq!(first.uri, "/upload");
    assert_eq!(first.body, "body");
    assert_eq!(first.trailers["x-trace"], "request-trailer");
    assert!(first.accepts_trailers);
    assert!(first.connection_nominates_te);
    assert!(!first.proxy_authorization);
    assert!(!first.nominated_header);
    assert_eq!(first.authorization.as_deref(), Some("Bearer origin"));
    assert_eq!(second.uri, "/second");
    assert_eq!(accepted_count.load(Ordering::Acquire), 2);
    assert!(
        target_result
            .expect("listener.stop后目标服务未结束")
            .expect("目标服务任务未正常收束")
            .is_ok()
    );
    assert!(ss_result.expect("SS worker未正常收束").unwrap().is_ok());
    assert!(tracker_empty, "监听器停止且管线关闭后不应残留活跃连接");
}

#[tokio::test]
async fn expect_continue_gates_body_and_preserves_early_origin_challenge() {
    let _listener_lock = common::listener_test_lock().lock().await;
    let continue_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let continue_endpoint = continue_listener.local_addr().unwrap();
    let final_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let final_endpoint = final_listener.local_addr().unwrap();
    let (observed_sender, mut observed_receiver) = mpsc::unbounded_channel();
    let (early_hints_sender, early_hints_receiver) = tokio::sync::oneshot::channel();
    let (allow_continue_sender, allow_continue_receiver) = tokio::sync::oneshot::channel();
    let continue_origin = tokio::spawn(async move {
        let (socket, _) = tokio::time::timeout(Duration::from_secs(5), continue_listener.accept())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "100测试目标未收到连接"))??;
        let mut reader = tokio::io::BufReader::new(socket);
        let request = read_test_request_head_buffered(&mut reader).await?;
        if !request
            .to_ascii_lowercase()
            .contains("expect: 100-continue\r\n")
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "上游未收到Expect: 100-continue",
            ));
        }
        reader
            .get_mut()
            .write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </x>; rel=preload\r\n\r\n")
            .await?;
        let _ = early_hints_sender.send(());
        allow_continue_receiver
            .await
            .map_err(|_| io::Error::other("测试未允许上游发送100 Continue"))?;
        reader
            .get_mut()
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await?;
        let body = read_test_request_body(&mut reader, &request).await?;
        reader
            .get_mut()
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\ncontinued!")
            .await?;
        let _ = observed_sender.send((request, body));
        Ok::<_, io::Error>(())
    });

    let early_final_origin = tokio::spawn(async move {
        let (socket, _) = tokio::time::timeout(Duration::from_secs(5), final_listener.accept())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "提前最终响应目标未收到连接"))??;
        let mut reader = tokio::io::BufReader::new(socket);
        let request = read_test_request_head_buffered(&mut reader).await?;
        reader
            .get_mut()
            .write_all(
                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 11\r\nWWW-Authenticate: Basic realm=origin\r\nConnection: close\r\n\r\nearly-final",
            )
            .await?;
        let mut body_wire = Vec::new();
        reader.read_to_end(&mut body_wire).await?;
        Ok::<_, io::Error>((request, body_wire))
    });

    let (frontend_port, mut proxy_server, pipeline, mut ss_task) =
        start_proxy_harness(vec![continue_endpoint, final_endpoint], 2).await;

    let flow_result = async {
        let socket = tokio::time::timeout(
            Duration::from_secs(3),
            TcpStream::connect(("127.0.0.1", frontend_port)),
        )
        .await
        .map_err(|_| "连接本地HTTP代理超时".to_owned())?
        .map_err(|e| e.to_string())?;
        let mut client = tokio::io::BufReader::new(socket);
        let continue_request = format!(
            "POST http://{continue_endpoint}/upload HTTP/1.1\r\nHost: {continue_endpoint}\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\n"
        );
        client
            .get_mut()
            .write_all(continue_request.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        tokio::time::timeout(Duration::from_secs(3), early_hints_receiver)
            .await
            .map_err(|_| "上游未发送103 Early Hints".to_owned())?
            .map_err(|e| e.to_string())?;
        match tokio::time::timeout(Duration::from_millis(100), client.fill_buf()).await {
            Err(_) | Ok(Ok([])) => {}
            Ok(Ok(_)) => return Err("上游103 Early Hints错误开放了前端100门闩".into()),
            Ok(Err(e)) => return Err(e.to_string()),
        }
        allow_continue_sender
            .send(())
            .map_err(|_| "上游100 Continue测试任务已退出".to_owned())?;
        let (interim, _) =
            tokio::time::timeout(Duration::from_secs(3), read_test_response_head(&mut client))
                .await
                .map_err(|_| "等待上游100 Continue超时".to_owned())?
                .map_err(|e| e.to_string())?;
        client
            .get_mut()
            .write_all(b"data")
            .await
            .map_err(|e| e.to_string())?;
        let continued =
            tokio::time::timeout(Duration::from_secs(3), read_test_response(&mut client))
                .await
                .map_err(|_| "读取100后最终响应超时".to_owned())?
                .map_err(|e| e.to_string())?;

        let final_request = format!(
            "POST http://{final_endpoint}/denied HTTP/1.1\r\nHost: {final_endpoint}\r\nExpect: 100-continue\r\nContent-Length: 5\r\nConnection: close\r\n\r\n"
        );
        client
            .get_mut()
            .write_all(final_request.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let (final_status, final_headers) =
            tokio::time::timeout(Duration::from_secs(3), read_test_response_head(&mut client))
                .await
                .map_err(|_| "等待上游提前最终响应超时".to_owned())?
                .map_err(|e| e.to_string())?;
        let body_length = final_headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<usize>().ok())
            .ok_or_else(|| "401响应缺少有效Content-Length".to_owned())?;
        let mut final_body = vec![0; body_length];
        tokio::time::timeout(Duration::from_secs(3), client.read_exact(&mut final_body))
            .await
            .map_err(|_| "读取401响应正文超时".to_owned())?
            .map_err(|e| e.to_string())?;
        Ok::<_, String>((interim, continued, final_status, final_headers, final_body))
    }
    .await;

    proxy_server.stop();
    let continue_result = tokio::time::timeout(Duration::from_secs(5), continue_origin).await;
    let final_result = tokio::time::timeout(Duration::from_secs(5), early_final_origin).await;
    let ss_result = join_with_abort(&mut ss_task, Duration::from_secs(5)).await;
    proxy_server.stop_and_wait().await;
    pipeline.shutdown().await;
    let tracker_empty = pipeline.tracker().snapshot().connections.is_empty();

    let (interim, continued, final_status, final_headers, final_body) =
        flow_result.expect("Expect/提前最终响应流程失败");
    assert_eq!(interim, "HTTP/1.1 100 Continue");
    assert_eq!(continued.status, "HTTP/1.1 200 OK");
    assert_eq!(continued.body, b"continued!");
    let (continue_request, continue_body) = observed_receiver
        .recv()
        .await
        .expect("目标服务未观察到100 Continue请求体");
    assert!(
        continue_request
            .to_ascii_lowercase()
            .contains("expect: 100-continue\r\n")
    );
    assert_eq!(continue_body, b"data");
    assert_eq!(final_status, "HTTP/1.1 401 Unauthorized");
    assert_eq!(
        final_headers[header::WWW_AUTHENTICATE],
        "Basic realm=origin"
    );
    assert_eq!(final_body, b"early-final");
    let (request, body_wire) = final_result
        .expect("提前最终响应目标未退出")
        .expect("提前最终响应目标任务失败")
        .expect("提前最终响应目标I/O失败");
    assert!(
        request
            .to_ascii_lowercase()
            .contains("expect: 100-continue\r\n")
    );
    assert!(
        body_wire.is_empty() || body_wire == b"0\r\n\r\n" || body_wire == b"0\r\n",
        "上游提前401后不应收到请求正文，线上剩余字节：{body_wire:?}"
    );
    assert!(continue_result.expect("100 Continue目标未退出").is_ok());
    assert!(ss_result.expect("Expect测试SS worker未退出").unwrap().is_ok());
    assert!(tracker_empty, "Expect测试监听器停止后应清空活跃连接");
}

#[tokio::test]
async fn upgrade_preserves_both_read_aheads_and_listener_stop_forcibly_closes_tunnel() {
    let _listener_lock = common::listener_test_lock().lock().await;
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_endpoint = target_listener.local_addr().unwrap();
    let (upgrade_task_sender, upgrade_task_receiver) = tokio::sync::oneshot::channel();
    let (half_close_sender, half_close_receiver) = tokio::sync::oneshot::channel();
    let (probe_sender, probe_receiver) = tokio::sync::oneshot::channel();
    let mut target_task = tokio::spawn(async move {
        let (socket, _) = tokio::time::timeout(Duration::from_secs(5), target_listener.accept())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "101目标未收到连接"))??;
        let upgrade_task_sender = Arc::new(Mutex::new(Some(upgrade_task_sender)));
        let half_close_sender = Arc::new(Mutex::new(Some(half_close_sender)));
        let probe_receiver = Arc::new(Mutex::new(Some(probe_receiver)));
        let service = hyper::service::service_fn(move |mut request: Request<Incoming>| {
            let upgrade = upgrade::on(&mut request);
            let task_sender = upgrade_task_sender
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            let half_close_sender = half_close_sender
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            let probe_receiver = probe_receiver
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            async move {
                let task = tokio::spawn(async move {
                    let half_close_sender = half_close_sender
                        .ok_or_else(|| io::Error::other("101半关闭观测发送端已用完"))?;
                    let probe_receiver = probe_receiver
                        .ok_or_else(|| io::Error::other("101停止探针接收端已用完"))?;
                    let upgraded = upgrade.await.map_err(|e| io::Error::other(e.to_string()))?;
                    let mut upgraded = TokioIo::new(upgraded);
                    let mut prefix = [0_u8; 12];
                    upgraded.read_exact(&mut prefix).await?;
                    upgraded.write_all(b"origin-first").await?;
                    let mut after_prefix = Vec::new();
                    upgraded.read_to_end(&mut after_prefix).await?;
                    let _ = half_close_sender.send((prefix, after_prefix));
                    upgraded.write_all(b"after-client-fin").await?;
                    let _ = probe_receiver.await;
                    let block = vec![b'x'; 64 * 1024];
                    for _ in 0..128 {
                        match tokio::time::timeout(
                            Duration::from_secs(2),
                            upgraded.write_all(&block),
                        )
                        .await
                        {
                            Ok(Ok(())) => {}
                            Ok(Err(_)) | Err(_) => return Ok::<_, io::Error>(true),
                        }
                    }
                    Ok(false)
                });
                if let Some(sender) = task_sender {
                    let _ = sender.send(task);
                }
                let mut response = Response::new(Empty::<Bytes>::new());
                *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
                response
                    .headers_mut()
                    .insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
                response
                    .headers_mut()
                    .insert(header::UPGRADE, HeaderValue::from_static("echo-v1"));
                Ok::<_, std::convert::Infallible>(response)
            }
        });
        hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(socket), service)
            .with_upgrades()
            .await
            .map_err(|e| io::Error::other(e.to_string()))
    });

    let (frontend_port, mut proxy_server, pipeline, mut ss_task) =
        start_proxy_harness(vec![target_endpoint], 1).await;

    let socket = tokio::time::timeout(
        Duration::from_secs(3),
        TcpStream::connect(("127.0.0.1", frontend_port)),
    )
    .await
    .expect("连接本地HTTP代理超时")
    .expect("连接本地HTTP代理失败");
    let mut client = tokio::io::BufReader::new(socket);
    let request = format!(
        "GET http://{target_endpoint}/upgrade HTTP/1.1\r\nHost: {target_endpoint}\r\nConnection: keep-alive, Upgrade\r\nUpgrade: echo-v1\r\n\r\nclient-first"
    );
    client
        .get_mut()
        .write_all(request.as_bytes())
        .await
        .unwrap();
    let (status, headers) =
        tokio::time::timeout(Duration::from_secs(5), read_test_response_head(&mut client))
            .await
            .expect("读取101响应超时")
            .expect("读取101响应失败");
    let mut origin_prefix = [0_u8; 12];
    tokio::time::timeout(
        Duration::from_secs(5),
        client.read_exact(&mut origin_prefix),
    )
    .await
    .expect("读取101上游预读数据超时")
    .expect("读取101上游预读数据失败");
    client.get_mut().shutdown().await.unwrap();
    let mut reverse_after_fin = [0_u8; 16];
    tokio::time::timeout(
        Duration::from_secs(5),
        client.read_exact(&mut reverse_after_fin),
    )
    .await
    .expect("101半关闭后反向数据超时")
    .expect("101半关闭后读取反向数据失败");
    let (client_prefix, client_tail) =
        tokio::time::timeout(Duration::from_secs(5), half_close_receiver)
            .await
            .expect("101上游未观察到客户端半关闭")
            .expect("101半关闭观测任务已退出");
    let mut upgraded_task = tokio::time::timeout(Duration::from_secs(3), upgrade_task_receiver)
        .await
        .expect("101隧道任务未交接")
        .expect("101隧道任务句柄丢失");

    proxy_server.stop();
    let mut frontend_tail = Vec::new();
    let frontend_eof = tokio::time::timeout(
        Duration::from_secs(3),
        client.read_to_end(&mut frontend_tail),
    )
    .await;
    let _ = probe_sender.send(());
    let target_closed = tokio::time::timeout(Duration::from_secs(5), &mut upgraded_task)
        .await
        .expect("101隧道任务未join")
        .expect("101隧道任务join失败")
        .expect("101隧道清理失败");
    let target_server_result = join_with_abort(&mut target_task, Duration::from_secs(5)).await;
    let ss_result = join_with_abort(&mut ss_task, Duration::from_secs(5)).await;
    proxy_server.stop_and_wait().await;
    pipeline.shutdown().await;
    let tracker_empty = pipeline.tracker().snapshot().connections.is_empty();

    assert_eq!(status, "HTTP/1.1 101 Switching Protocols");
    assert_eq!(headers[header::UPGRADE], "echo-v1");
    assert_eq!(&origin_prefix, b"origin-first");
    assert_eq!(&client_prefix, b"client-first");
    assert!(client_tail.is_empty());
    assert_eq!(&reverse_after_fin, b"after-client-fin");
    assert!(frontend_eof.is_ok(), "listener.stop后101前端连接未关闭");
    assert!(target_closed, "listener.stop后101目标侧未观察到连接关闭");
    assert!(
        target_server_result
            .expect("101目标HTTP driver未退出")
            .is_ok()
    );
    assert!(ss_result.expect("101测试SS worker未退出").unwrap().is_ok());
    assert!(tracker_empty, "listener.stop后应清空活跃连接");
}

#[tokio::test]
async fn local_ss2022_forwards_absolute_http_and_connect_half_close() {
    let _listener_lock = common::listener_test_lock().lock().await;
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_endpoint = http_listener.local_addr().unwrap();
    let http_target = tokio::spawn(async move {
        let (mut target, _) = tokio::time::timeout(Duration::from_secs(8), http_listener.accept())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP目标未收到连接"))??;
        let request = read_test_request_head(&mut target).await?;
        target
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nlocal-http!",
            )
            .await?;
        Ok::<_, io::Error>(request)
    });

    let tunnel_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tunnel_endpoint = tunnel_listener.local_addr().unwrap();
    let tunnel_target = tokio::spawn(async move {
        let (mut target, _) =
            tokio::time::timeout(Duration::from_secs(8), tunnel_listener.accept())
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "CONNECT目标未收到连接"))??;
        let mut prefix = [0_u8; 8];
        target.read_exact(&mut prefix).await?;
        target.write_all(b"server-first").await?;
        let mut trailing = Vec::new();
        target.read_to_end(&mut trailing).await?;
        target.write_all(b"after-fin").await?;
        target.shutdown().await?;
        Ok::<_, io::Error>((prefix, trailing))
    });

    let (frontend_port, mut proxy_server, pipeline, mut ss_task) =
        start_proxy_harness(vec![http_endpoint, tunnel_endpoint], 2).await;

    let flow_result = async {
        let mut http_client = tokio::time::timeout(
            Duration::from_secs(5),
            TcpStream::connect(("127.0.0.1", frontend_port)),
        )
        .await
        .map_err(|_| "连接HTTP代理超时".to_owned())?
        .map_err(|e| e.to_string())?;
        let request = format!(
            "GET http://{http_endpoint}/local?q=1 HTTP/1.1\r\nHost: {http_endpoint}\r\nProxy-Authorization: malformed\r\nConnection: close\r\n\r\n"
        );
        http_client
            .write_all(request.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let mut http_reader = tokio::io::BufReader::new(http_client);
        let response =
            tokio::time::timeout(Duration::from_secs(5), read_test_response(&mut http_reader))
                .await
                .map_err(|_| "读取HTTP代理响应超时".to_owned())?
                .map_err(|e| e.to_string())?;

        let mut connect_client = tokio::time::timeout(
            Duration::from_secs(5),
            TcpStream::connect(("127.0.0.1", frontend_port)),
        )
        .await
        .map_err(|_| "连接CONNECT代理超时".to_owned())?
        .map_err(|e| e.to_string())?;
        let request = format!(
            "CONNECT {tunnel_endpoint} HTTP/1.1\r\nHost: {tunnel_endpoint}\r\nProxy-Authorization: malformed\r\n\r\npreface!"
        );
        connect_client
            .write_all(request.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let mut connect_reader = tokio::io::BufReader::new(connect_client);
        let (status, _) = tokio::time::timeout(
            Duration::from_secs(5),
            read_test_response_head(&mut connect_reader),
        )
        .await
        .map_err(|_| "读取CONNECT响应头超时".to_owned())?
        .map_err(|e| e.to_string())?;
        let mut greeting = [0_u8; 12];
        tokio::time::timeout(
            Duration::from_secs(5),
            connect_reader.read_exact(&mut greeting),
        )
        .await
        .map_err(|_| "读取CONNECT首段隧道数据超时".to_owned())?
        .map_err(|e| e.to_string())?;
        connect_reader
            .get_mut()
            .shutdown()
            .await
            .map_err(|e| e.to_string())?;
        let mut after_fin = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(5),
            connect_reader.read_to_end(&mut after_fin),
        )
        .await
        .map_err(|_| "CONNECT半关闭后读取响应超时".to_owned())?
        .map_err(|e| e.to_string())?;
        Ok::<_, String>((response, status, greeting, after_fin))
    }
    .await;

    proxy_server.stop();
    let http_target_result = tokio::time::timeout(Duration::from_secs(5), http_target).await;
    let tunnel_target_result = tokio::time::timeout(Duration::from_secs(5), tunnel_target).await;
    let ss_result = join_with_abort(&mut ss_task, Duration::from_secs(5)).await;
    proxy_server.stop_and_wait().await;
    pipeline.shutdown().await;
    let tracker_empty = pipeline.tracker().snapshot().connections.is_empty();

    let (response, connect_status, greeting, after_fin) =
        flow_result.expect("本机SS2022 HTTP/CONNECT请求失败");
    assert_eq!(response.status, "HTTP/1.1 200 OK");
    assert_eq!(response.body, b"local-http!");
    let request = http_target_result
        .expect("HTTP目标未退出")
        .expect("HTTP目标任务失败")
        .expect("HTTP目标I/O失败");
    assert!(request.starts_with("GET /local?q=1 HTTP/1.1\r\n"));
    assert!(!request.to_ascii_lowercase().contains("proxy-authorization:"));
    assert_eq!(connect_status, "HTTP/1.1 200 OK");
    assert_eq!(&greeting, b"server-first");
    assert_eq!(after_fin, b"after-fin");
    let (prefix, trailing) = tunnel_target_result
        .expect("CONNECT目标未退出")
        .expect("CONNECT目标任务失败")
        .expect("CONNECT目标I/O失败");
    assert_eq!(&prefix, b"preface!");
    assert!(trailing.is_empty(), "CONNECT半关闭前不应额外发送数据");
    assert!(ss_result.expect("SS2022本机测试桩未退出").unwrap().is_ok());
    assert!(tracker_empty, "停止HTTP监听器后应清空活跃连接");
}

#[tokio::test]
async fn platform_verifier_uses_extra_root_only_when_explicitly_configured() {
    let with_extra_root = test_tls_client_config_with_root();
    let empty_roots = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
    );
    let cases = [
        ("localhost", true, true, Some("localhost"), "内存附加根证书应通过platform verifier校验"),
        ("127.0.0.1", true, true, None, "IP SAN应通过相同platform verifier校验"),
        ("wrong.test", true, false, None, "主机名不匹配必须拒绝TLS连接"),
        ("localhost", false, false, None, "生产空附加根配置应拒绝测试自签链"),
    ];
    for (host, use_extra_root, expect_ok, expected_sni, msg) in cases {
        let client_config = if use_extra_root {
            Arc::clone(&with_extra_root)
        } else {
            Arc::clone(&empty_roots)
        };
        let (address, server, observed_sni) = start_tls_fixture_server().await;
        let socket = TcpStream::connect(address).await.unwrap();
        let accepted = TlsConnector::from(client_config)
            .connect(server_name(host), socket)
            .await
            .is_ok();
        assert_eq!(accepted, expect_ok, "{msg}");
        assert_eq!(server.await.unwrap(), expect_ok, "{msg}");
        if expect_ok {
            assert_eq!(observed_sni.lock().unwrap().as_deref(), expected_sni);
        }
    }
}

#[tokio::test]
async fn https_absolute_uri_uses_test_platform_roots_and_rejects_untrusted_origin() {
    let (ss_listener, _) = common::bind_test_listener_pair().await;
    let ss_endpoint = ss_listener.local_addr().unwrap();
    let pipeline = build_test_pipeline(ss_endpoint, TEST_SS_PASSWORD);

    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_endpoint = origin_listener.local_addr().unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(test_tls_server_config(Arc::new(
        Mutex::new(None),
    ))));
    let (observed_sender, mut observed_receiver) = mpsc::unbounded_channel();
    let mut origin_task = tokio::spawn(async move {
        let (socket, _) = tokio::time::timeout(Duration::from_secs(5), origin_listener.accept())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTPS目标未收到首个连接"))??;
        let tls = tokio::time::timeout(Duration::from_secs(5), acceptor.accept(socket))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "首个TLS握手超时"))?
            .map_err(|e| io::Error::other(e.to_string()))?;
        let service = hyper::service::service_fn(move |request: Request<Incoming>| {
            let observed_sender = observed_sender.clone();
            async move {
                let _ = observed_sender.send((
                    request.uri().to_string(),
                    request.headers().contains_key(header::PROXY_AUTHORIZATION),
                ));
                Ok::<_, std::convert::Infallible>(Response::new(http_body_util::Full::new(
                    Bytes::from_static(b"secure-origin"),
                )))
            }
        });
        hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(tls), service)
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;

        let (socket, _) = tokio::time::timeout(Duration::from_secs(5), origin_listener.accept())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTPS目标未收到负例连接"))??;
        let handshake = tokio::time::timeout(Duration::from_secs(5), acceptor.accept(socket))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "负例TLS握手未结束"))?;
        let (mut slow_socket, _) =
            tokio::time::timeout(Duration::from_secs(5), origin_listener.accept())
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "慢TLS目标未收到连接"))??;
        let mut client_hello = Vec::new();
        slow_socket.read_to_end(&mut client_hello).await?;
        Ok::<_, io::Error>((handshake.is_err(), !client_hello.is_empty()))
    });

    let mut ss_task = spawn_test_ss_server(ss_listener, ss_endpoint, vec![origin_endpoint], 3);

    let cases = [
        (
            Some(test_tls_client_config_with_root()),
            format!("GET https://{origin_endpoint}/secure?q=1 HTTP/1.1\r\nHost: {origin_endpoint}\r\nProxy-Authorization: malformed\r\nConnection: close\r\n\r\n"),
            Duration::from_secs(5),
            "HTTP/1.1 200 OK",
            Some(b"secure-origin".as_slice()),
        ),
        (
            None,
            format!("GET https://{origin_endpoint}/untrusted HTTP/1.1\r\nHost: {origin_endpoint}\r\nConnection: close\r\n\r\n"),
            Duration::from_secs(5),
            "HTTP/1.1 502 Bad Gateway",
            None,
        ),
        (
            None,
            format!("GET https://{origin_endpoint}/slow-handshake HTTP/1.1\r\nHost: {origin_endpoint}\r\nConnection: close\r\n\r\n"),
            Duration::from_secs(15),
            "HTTP/1.1 502 Bad Gateway",
            None,
        ),
    ];

    for (tls_cfg, req, wait_timeout, expected_status, expected_body) in cases {
        let (addr, shutdown, session) = spawn_http_session_for_test(pipeline.clone(), tls_cfg).await;
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(req.as_bytes()).await.unwrap();
        let mut reader = tokio::io::BufReader::new(client);
        let resp = tokio::time::timeout(wait_timeout, read_test_response(&mut reader))
            .await
            .expect("读取HTTPS响应超时")
            .expect("读取HTTPS响应失败");
        assert_eq!(resp.status, expected_status);
        if let Some(body) = expected_body {
            assert_eq!(resp.body, body);
            let trusted_request = observed_receiver.recv().await.expect("HTTPS目标未观察到请求");
            assert_eq!(trusted_request.0, "/secure?q=1");
            assert!(!trusted_request.1, "Proxy-Authorization不能泄漏到HTTPS目标");
        }
        let _ = shutdown.send(true);
        let session_result = tokio::time::timeout(Duration::from_secs(5), session)
            .await
            .expect("HTTPS session未退出");
        assert!(session_result.is_ok_and(|result| result.is_ok()));
    }

    let origin_result = join_with_abort(&mut origin_task, Duration::from_secs(5)).await;
    pipeline.shutdown().await;
    let ss_result = join_with_abort(&mut ss_task, Duration::from_secs(5)).await;
    let (untrusted_rejected, slow_client_hello_closed) = origin_result
        .expect("HTTPS目标TLS server未退出")
        .expect("HTTPS目标TLS server join失败")
        .expect("HTTPS目标TLS server任务失败");
    assert!(untrusted_rejected, "生产系统Verifier应拒绝自签测试链");
    assert!(slow_client_hello_closed, "慢TLS超时后目标连接没有观察到EOF");
    assert!(ss_result.expect("HTTPS SS worker未退出").unwrap().is_ok());
    assert!(
        pipeline.tracker().snapshot().connections.is_empty(),
        "HTTPS测试收束后应清空活跃连接"
    );
}

struct TestTlsCertificateMaterial {
    root_der: Vec<u8>,
    leaf_der: Vec<u8>,
    leaf_private_key: Vec<u8>,
}

fn test_tls_certificate_material() -> &'static TestTlsCertificateMaterial {
    static MATERIAL: std::sync::OnceLock<TestTlsCertificateMaterial> = std::sync::OnceLock::new();
    MATERIAL.get_or_init(|| {
        use chrono::Datelike;

        let today = chrono::Utc::now().date_naive();
        let to_rcgen_date = |date: chrono::NaiveDate| {
            rcgen::date_time_ymd(
                date.year(),
                u8::try_from(date.month()).expect("月份应可转换为u8"),
                u8::try_from(date.day()).expect("日期应可转换为u8"),
            )
        };

        let mut root_params = rcgen::CertificateParams::default();
        root_params.not_before = to_rcgen_date(today);
        root_params.not_after = to_rcgen_date(
            today
                .checked_add_days(chrono::Days::new(3650))
                .expect("计算测试根证书有效期失败"),
        );
        root_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        root_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        root_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "HTTP代理 TLS测试根证书");

        let root_key = rcgen::KeyPair::generate().expect("生成TLS测试根密钥失败");
        let root_certificate = root_params
            .self_signed(&root_key)
            .expect("生成TLS测试根证书失败");
        let root_issuer = rcgen::Issuer::new(root_params, root_key);

        let mut leaf_params =
            rcgen::CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
                .expect("构建TLS测试服务端证书参数失败");
        leaf_params.not_before = to_rcgen_date(today);
        leaf_params.not_after = to_rcgen_date(
            today
                .checked_add_days(chrono::Days::new(365))
                .expect("计算TLS测试服务端证书有效期失败"),
        );
        leaf_params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        leaf_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        leaf_params.use_authority_key_identifier_extension = true;
        leaf_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "localhost");

        let leaf_key = rcgen::KeyPair::generate().expect("生成TLS测试服务端密钥失败");
        let leaf_certificate = leaf_params
            .signed_by(&leaf_key, &root_issuer)
            .expect("生成TLS测试服务端证书失败");

        TestTlsCertificateMaterial {
            root_der: root_certificate.der().to_vec(),
            leaf_der: leaf_certificate.der().to_vec(),
            leaf_private_key: leaf_key.serialize_der(),
        }
    })
}

fn test_tls_server_config(observed_sni: Arc<Mutex<Option<String>>>) -> rustls::ServerConfig {
    let tls_material = test_tls_certificate_material();
    let certificate = rustls::pki_types::CertificateDer::from(tls_material.leaf_der.clone());
    let private_key = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(tls_material.leaf_private_key.clone()),
    );
    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&private_key)
        .expect("内存测试私钥应可解析");
    let certified_key = Arc::new(rustls::sign::CertifiedKey::new(
        vec![certificate],
        signing_key,
    ));
    rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(TestSniResolver {
            certified_key,
            observed_sni,
        }))
}

fn test_tls_client_config_with_root() -> Arc<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let root =
        rustls::pki_types::CertificateDer::from(test_tls_certificate_material().root_der.clone());
    let verifier =
        rustls_platform_verifier::Verifier::new_with_extra_roots([root], Arc::clone(&provider))
            .unwrap();
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    Arc::new(config)
}

async fn spawn_http_session_for_test(
    pipeline: CorePipeline,
    tls_config: Option<Arc<rustls::ClientConfig>>,
) -> (
    SocketAddr,
    watch::Sender<bool>,
    tokio::task::JoinHandle<io::Result<()>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (shutdown, receiver) = watch::channel(false);
    let task = tokio::spawn(async move {
        let (socket, _) = listener.accept().await?;
        match tls_config {
            Some(config) => serve_with_tls_config(socket, receiver, pipeline, config).await,
            None => serve(socket, receiver, pipeline).await,
        }
    });
    (address, shutdown, task)
}

async fn start_tls_fixture_server() -> (
    SocketAddr,
    tokio::task::JoinHandle<bool>,
    Arc<Mutex<Option<String>>>,
) {
    let observed_sni = Arc::new(Mutex::new(None));
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(test_tls_server_config(Arc::clone(
        &observed_sni,
    ))));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let Ok(Ok((socket, _))) =
            tokio::time::timeout(Duration::from_secs(3), listener.accept()).await
        else {
            return false;
        };
        matches!(
            tokio::time::timeout(Duration::from_secs(3), acceptor.accept(socket)).await,
            Ok(Ok(_))
        )
    });
    (address, server, observed_sni)
}

#[derive(Clone)]
struct TestSniResolver {
    certified_key: Arc<rustls::sign::CertifiedKey>,
    observed_sni: Arc<Mutex<Option<String>>>,
}

impl std::fmt::Debug for TestSniResolver {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("TestSniResolver")
    }
}

impl rustls::server::ResolvesServerCert for TestSniResolver {
    fn resolve(
        &self,
        client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        *self.observed_sni.lock().ok()? = client_hello.server_name().map(str::to_owned);
        Some(Arc::clone(&self.certified_key))
    }
}

async fn read_test_request_head(stream: &mut TcpStream) -> io::Result<String> {
    read_until_test_marker(stream, b"\r\n\r\n")
        .await
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
}

async fn read_test_request_head_buffered(
    reader: &mut tokio::io::BufReader<TcpStream>,
) -> io::Result<String> {
    let mut request = String::new();
    loop {
        let line = read_test_line(reader).await?;
        let done = line == "\r\n";
        request.push_str(&line);
        if done {
            return Ok(request);
        }
    }
}

async fn read_test_request_body(
    reader: &mut tokio::io::BufReader<TcpStream>,
    head: &str,
) -> io::Result<Vec<u8>> {
    let mut chunked = false;
    let mut content_length = None;
    for line in head.split("\r\n").skip(1).filter(|line| !line.is_empty()) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("transfer-encoding") {
            chunked = value
                .split(',')
                .any(|v| v.trim().eq_ignore_ascii_case("chunked"));
        } else if name.eq_ignore_ascii_case("content-length") {
            content_length = value.trim().parse::<usize>().ok();
        }
    }

    let mut body = Vec::new();
    if chunked {
        loop {
            let line = read_test_line(reader).await?;
            let size = line
                .trim_end_matches("\r\n")
                .split(';')
                .next()
                .unwrap_or_default();
            let size = usize::from_str_radix(size.trim(), 16)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "请求chunk长度无效"))?;
            if size == 0 {
                while read_test_line(reader).await? != "\r\n" {}
                return Ok(body);
            }
            let old_len = body.len();
            body.resize(old_len + size, 0);
            reader.read_exact(&mut body[old_len..]).await?;
            let mut terminator = [0_u8; 2];
            reader.read_exact(&mut terminator).await?;
            if terminator != *b"\r\n" {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "请求chunk结束符无效",
                ));
            }
        }
    }
    if let Some(length) = content_length.filter(|length| *length != 0) {
        body.resize(length, 0);
        reader.read_exact(&mut body).await?;
    }
    Ok(body)
}

async fn read_until_test_marker(stream: &mut TcpStream, marker: &[u8]) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut chunk = [0_u8; 1024];
    while !bytes.windows(marker.len()).any(|window| window == marker) {
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "HTTP代理提前关闭",
            ));
        }
        bytes.extend_from_slice(&chunk[..read]);
        if bytes.len() > 16 * 1024 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "HTTP响应头过长"));
        }
    }
    Ok(bytes)
}

async fn read_test_response(
    reader: &mut tokio::io::BufReader<TcpStream>,
) -> io::Result<RawResponse> {
    let (status, headers) = read_test_response_head(reader).await?;
    let mut body = Vec::new();
    let mut trailers = HeaderMap::new();
    if header_has_token(&headers, header::TRANSFER_ENCODING, "chunked") {
        loop {
            let line = read_test_line(reader).await?;
            let chunk_size = line
                .trim_end_matches("\r\n")
                .split(';')
                .next()
                .unwrap_or_default();
            let chunk_size = usize::from_str_radix(chunk_size.trim(), 16)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "chunk长度无效"))?;
            if chunk_size == 0 {
                loop {
                    let line = read_test_line(reader).await?;
                    if line == "\r\n" {
                        break;
                    }
                    let (name, value) = line
                        .trim_end_matches("\r\n")
                        .split_once(':')
                        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Trailer格式无效"))?;
                    let name = HeaderName::from_bytes(name.trim().as_bytes())
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Trailer名称无效"))?;
                    let value = HeaderValue::from_str(value.trim())
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Trailer值无效"))?;
                    trailers.append(name, value);
                }
                break;
            }
            let old_len = body.len();
            body.resize(old_len + chunk_size, 0);
            reader.read_exact(&mut body[old_len..]).await?;
            let mut terminator = [0_u8; 2];
            reader.read_exact(&mut terminator).await?;
            if terminator != *b"\r\n" {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "chunk结束符无效",
                ));
            }
        }
    } else if let Some(length) = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
    {
        body.resize(length, 0);
        reader.read_exact(&mut body).await?;
    }
    Ok(RawResponse {
        status,
        headers,
        body,
        trailers,
    })
}

async fn read_test_response_head(
    reader: &mut tokio::io::BufReader<TcpStream>,
) -> io::Result<(String, HeaderMap)> {
    let status = read_test_line(reader).await?;
    let mut headers = HeaderMap::new();
    loop {
        let line = read_test_line(reader).await?;
        if line == "\r\n" {
            break;
        }
        let (name, value) = line
            .trim_end_matches("\r\n")
            .split_once(':')
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "响应头格式无效"))?;
        let name = HeaderName::from_bytes(name.trim().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "响应头名称无效"))?;
        let value = HeaderValue::from_str(value.trim())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "响应头值无效"))?;
        headers.append(name, value);
    }
    Ok((status.trim_end_matches("\r\n").to_owned(), headers))
}

async fn read_test_line(reader: &mut tokio::io::BufReader<TcpStream>) -> io::Result<String> {
    let mut bytes = Vec::new();
    reader.read_until(b'\n', &mut bytes).await?;
    if bytes.is_empty() || bytes.len() > 8192 || !bytes.ends_with(b"\r\n") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTP行缺失、过长或未终止",
        ));
    }
    String::from_utf8(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "HTTP行不是UTF-8"))
}
