use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

static ACTIVE_HTTP_PROXY_ADDR: RwLock<Option<SocketAddr>> = RwLock::new(None);

/// 返回当前已启用且生效的本地 HTTP 代理监听地址；未启用或核心不可用时返回 `None`。
pub(crate) fn active_http_proxy_addr() -> Option<SocketAddr> {
    *ACTIVE_HTTP_PROXY_ADDR
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// 更新当前生效的本地 HTTP 代理监听地址供内部出站请求复用。
pub(crate) fn set_active_http_proxy_addr(addr: Option<SocketAddr>) {
    *ACTIVE_HTTP_PROXY_ADDR
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = addr;
}

use bytes::Bytes;
use http::header::{self, HeaderValue};
use http::uri::{Authority, PathAndQuery, Scheme};
use http::{Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls_platform_verifier::BuilderVerifierExt;
use serde::de::DeserializeOwned;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_REDIRECTS: usize = 10;
const USER_AGENT_VALUE: &str = "clash.meta";

#[derive(Debug)]
pub enum Error {
    Client(String),
    Request(String),
    Status(u16, String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Client(error) => write!(formatter, "创建 HTTP 客户端失败：{error}"),
            Self::Request(error) => write!(formatter, "HTTP 请求失败：{error}"),
            Self::Status(code, message) => write!(formatter, "HTTP 状态码 {code}：{message}"),
        }
    }
}

impl std::error::Error for Error {}

trait AsyncStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncStream for T {}

fn platform_tls_config() -> Result<Arc<rustls::ClientConfig>, Error> {
    static CONFIG: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();
    match CONFIG.get_or_init(|| {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .and_then(|builder| builder.with_platform_verifier())
            .map(|builder| Arc::new(builder.with_no_client_auth()))
            .map_err(|error| error.to_string())
    }) {
        Ok(config) => Ok(Arc::clone(config)),
        Err(error) => Err(Error::Client(error.clone())),
    }
}

fn server_name(host: &str) -> Result<rustls::pki_types::ServerName<'static>, Error> {
    let unwrapped = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(address) = unwrapped.parse::<IpAddr>() {
        return Ok(rustls::pki_types::ServerName::IpAddress(address.into()));
    }
    if unwrapped != host {
        return Err(Error::Request("HTTPS 目标 IP 地址无效".to_owned()));
    }
    rustls::pki_types::ServerName::try_from(host.to_owned())
        .map_err(|_| Error::Request("HTTPS 目标域名无效".to_owned()))
}

/// 剥离 query 与 userinfo 仅用于错误日志，防止泄露 URL 凭据。
fn sanitize_uri(uri: &Uri) -> String {
    let scheme = uri.scheme_str().unwrap_or("http");
    let host = uri.host().unwrap_or("");
    let path = uri.path();
    match uri.port_u16() {
        Some(port) => format!("{scheme}://{host}:{port}{path}"),
        None => format!("{scheme}://{host}{path}"),
    }
}

/// 剥离 URL 中的 userinfo、query 与 fragment，防止日志或错误消息泄露凭据。
pub(crate) fn sanitize_url(url: &str) -> String {
    if let Ok(uri) = url.parse::<Uri>()
        && uri.scheme_str().is_some()
        && uri.host().is_some()
    {
        return sanitize_uri(&uri);
    }
    let stripped = url.split(['?', '#']).next().unwrap_or(url);
    if let Some((scheme, rest)) = stripped.split_once("://") {
        let authority_end = rest.find('/').unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        let path = &rest[authority_end..];
        if let Some((_, host_port)) = authority.rsplit_once('@') {
            return format!("{scheme}://{host_port}{path}");
        }
    }
    stripped.to_owned()
}

fn origin_key(uri: &Uri) -> (&str, &str, u16) {
    let scheme = uri.scheme_str().unwrap_or("");
    let host = uri.host().unwrap_or("");
    let default_port = if scheme.eq_ignore_ascii_case("https") {
        443
    } else {
        80
    };
    let port = uri.port_u16().unwrap_or(default_port);
    (scheme, host, port)
}

fn encode_query_component(input: &str, out: &mut String) {
    for &byte in input.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => {
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
}

fn build_uri(url: &str, query: Option<&[(&str, &str)]>) -> Result<Uri, Error> {
    let uri: Uri = url
        .parse()
        .map_err(|_| Error::Request("无效的请求 URL".to_owned()))?;
    let Some(params) = query.filter(|items| !items.is_empty()) else {
        return Ok(uri);
    };

    let mut parts = uri.into_parts();
    let existing = parts
        .path_and_query
        .as_ref()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let mut combined = existing.to_owned();
    let mut separator = if existing.contains('?') { '&' } else { '?' };
    for &(key, value) in params {
        combined.push(separator);
        separator = '&';
        encode_query_component(key, &mut combined);
        combined.push('=');
        encode_query_component(value, &mut combined);
    }
    let path_and_query = PathAndQuery::try_from(combined)
        .map_err(|_| Error::Request("拼接查询参数后的 URL 无效".to_owned()))?;
    parts.path_and_query = Some(path_and_query);
    Uri::from_parts(parts).map_err(|_| Error::Request("重建请求 URL 失败".to_owned()))
}

fn host_header_value(uri: &Uri) -> Result<String, Error> {
    let host = uri
        .host()
        .ok_or_else(|| Error::Request("请求 URL 缺少主机名".to_owned()))?;
    Ok(match uri.port_u16() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    })
}

fn connect_target(uri: &Uri) -> Result<(bool, String, u16), Error> {
    let scheme = uri
        .scheme()
        .map(Scheme::as_str)
        .ok_or_else(|| Error::Request("请求 URL 缺少协议头".to_owned()))?;
    let is_https = if scheme.eq_ignore_ascii_case("https") {
        true
    } else if scheme.eq_ignore_ascii_case("http") {
        false
    } else {
        return Err(Error::Request(format!("不支持的 URL 协议：{scheme}")));
    };
    let host = uri
        .host()
        .ok_or_else(|| Error::Request("请求 URL 缺少主机名".to_owned()))?;
    let unwrapped = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host)
        .to_owned();
    let port = uri.port_u16().unwrap_or(if is_https { 443 } else { 80 });
    Ok((is_https, unwrapped, port))
}

/// 判断目标是否为本机回环地址（如 `localhost` / `127.0.0.1` / `::1`），回环目标直连不走代理。
fn is_loopback_target(uri: &Uri) -> bool {
    let Some(host) = uri.host() else {
        return false;
    };
    let unwrapped = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host);
    if unwrapped.eq_ignore_ascii_case("localhost") {
        return true;
    }
    unwrapped
        .parse::<IpAddr>()
        .is_ok_and(|address| address.is_loopback())
}

fn select_proxy_for_uri(
    uri: &Uri,
    proxy_override: Option<Option<SocketAddr>>,
) -> Option<SocketAddr> {
    if is_loopback_target(uri) {
        return None;
    }
    proxy_override.unwrap_or_else(active_http_proxy_addr)
}

fn connect_authority(uri: &Uri, port: u16) -> Result<String, Error> {
    let host = uri
        .host()
        .ok_or_else(|| Error::Request("请求 URL 缺少主机名".to_owned()))?;
    Ok(format!("{host}:{port}"))
}

async fn establish_http_connect_tunnel(
    tcp: &mut TcpStream,
    authority: &str,
    safe_url: &str,
) -> Result<(), Error> {
    let req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    tokio::time::timeout(CONNECT_TIMEOUT, async {
        tcp.write_all(req.as_bytes()).await?;
        tcp.flush().await
    })
    .await
    .map_err(|_| Error::Request(format!("向本地代理发起 CONNECT {safe_url} 超时")))?
    .map_err(|error| Error::Request(format!("向本地代理写入 CONNECT {safe_url} 失败：{error}")))?;

    // 逐字节读取响应头直至 \r\n\r\n，确保后续 TLS 握手字节不被预读吞掉。
    let mut response = Vec::with_capacity(256);
    let mut byte = [0_u8; 1];
    tokio::time::timeout(CONNECT_TIMEOUT, async {
        loop {
            let n = tcp.read(&mut byte).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "代理在 CONNECT 握手结束前关闭连接",
                ));
            }
            response.push(byte[0]);
            if response.ends_with(b"\r\n\r\n") {
                return Ok(());
            }
            if response.len() >= 8192 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "代理 CONNECT 响应头过长",
                ));
            }
        }
    })
    .await
    .map_err(|_| Error::Request(format!("等待本地代理 CONNECT {safe_url} 响应超时")))?
    .map_err(|error| {
        Error::Request(format!("读取本地代理 CONNECT {safe_url} 响应失败：{error}"))
    })?;

    let header_text = String::from_utf8_lossy(&response);
    let status_line = header_text.lines().next().unwrap_or("");
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|token| token.parse::<u16>().ok());
    match code {
        Some(200..=299) => Ok(()),
        Some(code) => Err(Error::Status(code, format!("本地代理拒绝 CONNECT：{code}"))),
        None => Err(Error::Request("本地代理返回无效 CONNECT 状态行".to_owned())),
    }
}

async fn connect_stream(
    uri: &Uri,
    proxy_override: Option<Option<SocketAddr>>,
) -> Result<(Box<dyn AsyncStream>, bool), Error> {
    let (is_https, connect_host, port) = connect_target(uri)?;
    let safe_url = sanitize_uri(uri);
    if let Some(proxy_addr) = select_proxy_for_uri(uri, proxy_override) {
        let mut tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(proxy_addr))
            .await
            .map_err(|_| Error::Request(format!("连接本地代理 {proxy_addr} 超时")))?
            .map_err(|error| Error::Request(format!("连接本地代理 {proxy_addr} 失败：{error}")))?;
        if !is_https {
            return Ok((Box::new(tcp), true));
        }
        let authority = connect_authority(uri, port)?;
        establish_http_connect_tunnel(&mut tcp, &authority, &safe_url).await?;
        let tls_host = uri
            .host()
            .ok_or_else(|| Error::Request("请求 URL 缺少主机名".to_owned()))?;
        let connector = TlsConnector::from(platform_tls_config()?);
        let tls = connector
            .connect(server_name(tls_host)?, tcp)
            .await
            .map_err(|error| Error::Request(format!("TLS 握手 {safe_url} 失败：{error}")))?;
        return Ok((Box::new(tls), false));
    }

    let tcp = tokio::time::timeout(
        CONNECT_TIMEOUT,
        TcpStream::connect((connect_host.as_str(), port)),
    )
    .await
    .map_err(|_| Error::Request(format!("连接 {safe_url} 超时")))?
    .map_err(|error| Error::Request(format!("连接 {safe_url} 失败：{error}")))?;
    if !is_https {
        return Ok((Box::new(tcp), false));
    }
    let tls_host = uri
        .host()
        .ok_or_else(|| Error::Request("请求 URL 缺少主机名".to_owned()))?;
    let connector = TlsConnector::from(platform_tls_config()?);
    let tls = connector
        .connect(server_name(tls_host)?, tcp)
        .await
        .map_err(|error| Error::Request(format!("TLS 握手 {safe_url} 失败：{error}")))?;
    Ok((Box::new(tls), false))
}

fn resolve_redirect(base: &Uri, location: &str) -> Result<Uri, Error> {
    let location = location.split('#').next().unwrap_or(location);
    let has_http_scheme = location
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
        || location
            .get(..8)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"));
    if has_http_scheme {
        return location
            .parse::<Uri>()
            .map_err(|_| Error::Request("重定向目标 URL 无效".to_owned()));
    }
    let scheme = base
        .scheme()
        .cloned()
        .ok_or_else(|| Error::Request("原请求缺少协议头".to_owned()))?;
    let authority: Authority = base
        .authority()
        .and_then(|value| value.as_str().rsplit('@').next())
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| Error::Request("原请求缺少有效主机信息".to_owned()))?;
    if let Some(rest) = location.strip_prefix("//") {
        return format!("{scheme}://{rest}")
            .parse::<Uri>()
            .map_err(|_| Error::Request("重定向协议相对 URL 无效".to_owned()));
    }
    let path_str = if location.is_empty() {
        base.path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or("/")
            .to_owned()
    } else if location.starts_with('/') {
        location.to_owned()
    } else if location.starts_with('?') {
        let base_path = base.path();
        let base_path = if base_path.is_empty() { "/" } else { base_path };
        format!("{base_path}{location}")
    } else {
        let base_path = base.path();
        let dir = match base_path.rfind('/') {
            Some(index) => &base_path[..=index],
            None => "/",
        };
        format!("{dir}{location}")
    };
    let path_and_query = PathAndQuery::try_from(path_str)
        .map_err(|_| Error::Request("重定向路径无效".to_owned()))?;
    Uri::builder()
        .scheme(scheme)
        .authority(authority)
        .path_and_query(path_and_query)
        .build()
        .map_err(|_| Error::Request("构造重定向 URL 失败".to_owned()))
}

fn is_redirect_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

async fn send_once(
    method: Method,
    uri: &Uri,
    authorization: Option<&str>,
    body: Option<&[u8]>,
    proxy_override: Option<Option<SocketAddr>>,
) -> Result<(StatusCode, http::HeaderMap, Bytes), Error> {
    let safe_url = sanitize_uri(uri);
    let (stream, via_http_proxy_plain) = connect_stream(uri, proxy_override).await?;
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|error| Error::Request(format!("HTTP 握手 {safe_url} 失败：{error}")))?;
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });

    let host_header = host_header_value(uri)?;
    let path_and_query = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
    let target_owned;
    let target = if via_http_proxy_plain {
        target_owned = format!("http://{host_header}{path_and_query}");
        target_owned.as_str()
    } else {
        path_and_query
    };
    let mut builder = Request::builder()
        .method(method)
        .uri(target)
        .header(header::HOST, host_header)
        .header(header::USER_AGENT, USER_AGENT_VALUE)
        .header(header::CONNECTION, "close");

    if let Some(auth) = authorization {
        let value = HeaderValue::from_str(auth)
            .map_err(|_| Error::Request("Authorization 请求头包含无效字符".to_owned()))?;
        builder = builder.header(header::AUTHORIZATION, value);
    }

    let payload = match body {
        Some(bytes) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Bytes::copy_from_slice(bytes)
        }
        None => Bytes::new(),
    };

    let request = builder
        .body(Full::new(payload))
        .map_err(|error| Error::Request(format!("构造 HTTP 请求失败：{error}")))?;

    let response = sender
        .send_request(request)
        .await
        .map_err(|error| Error::Request(format!("发送请求 {safe_url} 失败：{error}")))?;
    let status = response.status();
    let headers = response.headers().clone();
    let collected = response
        .into_body()
        .collect()
        .await
        .map_err(|error| Error::Request(format!("读取响应 {safe_url} 失败：{error}")))?;
    driver.abort();
    Ok((status, headers, collected.to_bytes()))
}

async fn send_following_redirects(
    url: &str,
    authorization: Option<&str>,
    query: Option<&[(&str, &str)]>,
    total_timeout: Duration,
    proxy_override: Option<Option<SocketAddr>>,
) -> Result<Bytes, Error> {
    tokio::time::timeout(total_timeout, async move {
        let mut current = build_uri(url, query)?;
        let mut auth = authorization;
        for hop in 0..=MAX_REDIRECTS {
            let (status, headers, body) =
                send_once(Method::GET, &current, auth, None, proxy_override).await?;
            if is_redirect_status(status) {
                if hop == MAX_REDIRECTS {
                    return Err(Error::Request("HTTP 重定向次数过多".to_owned()));
                }
                let Some(location) = headers
                    .get(header::LOCATION)
                    .and_then(|value| value.to_str().ok())
                else {
                    return Err(Error::Status(status.as_u16(), status.to_string()));
                };
                let next = resolve_redirect(&current, location)?;
                // 跨源重定向剥离敏感认证头。
                if origin_key(&next) != origin_key(&current) {
                    auth = None;
                }
                current = next;
                continue;
            }
            if !status.is_success() {
                return Err(Error::Status(status.as_u16(), status.to_string()));
            }
            return Ok(body);
        }
        Err(Error::Request("HTTP 重定向次数过多".to_owned()))
    })
    .await
    .map_err(|_| Error::Request("HTTP 请求超时".to_owned()))?
}

pub async fn get_json<T: DeserializeOwned>(
    url: &str,
    authorization: Option<&str>,
    query: Option<&[(&str, &str)]>,
    timeout: Duration,
) -> Result<T, Error> {
    let body = send_following_redirects(url, authorization, query, timeout, None).await?;
    serde_json::from_slice(&body)
        .map_err(|error| Error::Request(format!("解析 JSON 响应失败：{error}")))
}

pub async fn request_status(
    method: Method,
    url: &str,
    authorization: Option<&str>,
    query: Option<&[(&str, &str)]>,
    body: Option<&serde_json::Value>,
    timeout: Duration,
) -> Result<(), Error> {
    let encoded_body = body
        .map(serde_json::to_vec)
        .transpose()
        .map_err(|error| Error::Request(format!("序列化请求 JSON 失败：{error}")))?;
    let uri = build_uri(url, query)?;
    let (status, _, _) = tokio::time::timeout(
        timeout,
        send_once(method, &uri, authorization, encoded_body.as_deref(), None),
    )
    .await
    .map_err(|_| Error::Request("HTTP 请求超时".to_owned()))??;
    if !status.is_success() {
        return Err(Error::Status(status.as_u16(), status.to_string()));
    }
    Ok(())
}

/// 下载原始字节流，并由调用方指定总超时（支持最多 10 跳重定向与自动走本地 HTTP 代理）。
pub async fn download_bytes(url: &str, timeout: Duration) -> Result<Vec<u8>, Error> {
    download_bytes_with_proxy(url, timeout, None).await
}

pub(crate) async fn download_bytes_with_proxy(
    url: &str,
    timeout: Duration,
    proxy_override: Option<Option<SocketAddr>>,
) -> Result<Vec<u8>, Error> {
    let body = send_following_redirects(url, None, None, timeout, proxy_override).await?;
    Ok(body.to_vec())
}

/// 下载文本，并由调用方指定总超时（支持最多 10 跳重定向）。
pub async fn download_text(url: &str, timeout: Duration) -> Result<String, Error> {
    let bytes = download_bytes(url, timeout).await?;
    String::from_utf8(bytes)
        .map_err(|error| Error::Request(format!("解码 UTF-8 响应文本失败：{error}")))
}

#[cfg(test)]
#[path = "http_test.rs"]
mod tests;
