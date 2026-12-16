use std::net::{IpAddr, SocketAddr};

use http::{
    Method, Request, Response, StatusCode, Uri,
    header::{self, HeaderName, HeaderValue},
    uri::{Authority, PathAndQuery},
};
use tokio::sync::OwnedSemaphorePermit;

use super::body::{CancellationSignal, SessionBody};
use crate::outbound::OutboundTarget;

const KEEP_ALIVE_HEADER: HeaderName = HeaderName::from_static("keep-alive");
const PROXY_CONNECTION_HEADER: HeaderName = HeaderName::from_static("proxy-connection");
const REQUEST_REMOVE_HEADERS: [HeaderName; 6] = [
    KEEP_ALIVE_HEADER,
    header::PROXY_AUTHENTICATE,
    header::PROXY_AUTHORIZATION,
    PROXY_CONNECTION_HEADER,
    header::TE,
    header::TRANSFER_ENCODING,
];
const RESPONSE_REMOVE_HEADERS: [HeaderName; 4] = [
    header::CONNECTION,
    KEEP_ALIVE_HEADER,
    PROXY_CONNECTION_HEADER,
    header::TRANSFER_ENCODING,
];

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub(super) enum Scheme {
    Http,
    Https,
}

impl Scheme {
    pub(super) fn port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }
}

pub(super) struct ParsedRequest {
    pub(super) scheme: Scheme,
    pub(super) authority: Authority,
    pub(super) target: OutboundTarget,
    pub(super) is_upgrade: bool,
    pub(super) request_trailer_blocklist: Vec<HeaderName>,
}

pub(super) enum RequestKind {
    Connect { target: OutboundTarget },
    Forward(ParsedRequest),
}

pub(super) fn parse_request<B>(request: &mut Request<B>) -> Result<RequestKind, StatusCode> {
    if request.method() == Method::CONNECT {
        return parse_connect_request(request);
    }
    parse_forward_request(request)
}

fn parse_connect_request<B>(request: &Request<B>) -> Result<RequestKind, StatusCode> {
    let authority = request.uri().authority().ok_or(StatusCode::BAD_REQUEST)?;
    if request.uri().scheme().is_some() || request.uri().path_and_query().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let port = match authority.port() {
        Some(_) => authority.port_u16().ok_or(StatusCode::BAD_REQUEST)?,
        None => return Err(StatusCode::BAD_REQUEST),
    };
    let target = make_target(authority.host(), port)?;
    // CONNECT 隧道的目标主机与端口完全取自请求行 authority，不会将 Host 头转发给上游；
    // 部分客户端（如 macOS CFNetwork/Safari）对 443 等默认端口会在 Host 头省略端口，
    // 故此处不对 CONNECT 校验 Host 头。
    Ok(RequestKind::Connect { target })
}

fn parse_forward_request<B>(request: &mut Request<B>) -> Result<RequestKind, StatusCode> {
    let scheme = match request.uri().scheme_str() {
        Some(value) if value.eq_ignore_ascii_case("http") => Scheme::Http,
        Some(value) if value.eq_ignore_ascii_case("https") => Scheme::Https,
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    let authority = request
        .uri()
        .authority()
        .ok_or(StatusCode::BAD_REQUEST)?
        .clone();
    if authority.as_str().contains('@') {
        return Err(StatusCode::BAD_REQUEST);
    }
    let port = match authority.port() {
        Some(_) => authority.port_u16().ok_or(StatusCode::BAD_REQUEST)?,
        None => scheme.port(),
    };
    let target = make_target(authority.host(), port)?;
    validate_host_header(request.headers(), &authority, port, scheme.port())?;

    let (is_upgrade, request_trailer_blocklist) = rewrite_forward_uri_and_headers(request)?;
    Ok(RequestKind::Forward(ParsedRequest {
        scheme,
        authority,
        target,
        is_upgrade,
        request_trailer_blocklist,
    }))
}

fn rewrite_forward_uri_and_headers<B>(
    request: &mut Request<B>,
) -> Result<(bool, Vec<HeaderName>), StatusCode> {
    let mut parts = request.uri().clone().into_parts();
    parts.scheme = None;
    parts.authority = None;
    let path_and_query = parts
        .path_and_query
        .as_ref()
        .map(PathAndQuery::as_str)
        .unwrap_or_default();
    if path_and_query.is_empty() {
        parts.path_and_query = Some(PathAndQuery::from_static("/"));
    } else if path_and_query.starts_with('?') {
        parts.path_and_query = Some(
            PathAndQuery::try_from(format!("/{path_and_query}"))
                .map_err(|_| StatusCode::BAD_REQUEST)?,
        );
    }
    *request.uri_mut() = Uri::from_parts(parts).map_err(|_| StatusCode::BAD_REQUEST)?;

    let is_upgrade = is_upgrade_request(request.headers());
    let client_wants_trailers = header_has_token(request.headers(), header::TE, "trailers");
    let request_trailer_blocklist = strip_proxy_request_headers(request.headers_mut(), is_upgrade);
    if client_wants_trailers {
        request
            .headers_mut()
            .insert(header::TE, HeaderValue::from_static("trailers"));
        request.headers_mut().insert(
            header::CONNECTION,
            HeaderValue::from_static(if is_upgrade { "Upgrade, TE" } else { "TE" }),
        );
    }
    Ok((is_upgrade, request_trailer_blocklist))
}

fn make_target(host: &str, port: u16) -> Result<OutboundTarget, StatusCode> {
    if host.is_empty() || host.contains('@') || port == 0 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let unwrapped = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(address) = unwrapped.parse::<IpAddr>() {
        return Ok(OutboundTarget::Ip(SocketAddr::new(address, port)));
    }
    if unwrapped != host {
        return Err(StatusCode::BAD_REQUEST);
    }
    OutboundTarget::domain(host.to_owned(), port).map_err(|_| StatusCode::BAD_REQUEST)
}

fn validate_host_header(
    headers: &http::HeaderMap,
    authority: &Authority,
    expected_port: u16,
    default_port: u16,
) -> Result<(), StatusCode> {
    let mut values = headers.get_all(header::HOST).iter();
    let value = values.next().ok_or(StatusCode::BAD_REQUEST)?;
    if values.next().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let host = value
        .to_str()
        .map_err(|_| StatusCode::BAD_REQUEST)?
        .parse::<Authority>()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    if host.as_str().contains('@') {
        return Err(StatusCode::BAD_REQUEST);
    }
    let host_port = match host.port() {
        Some(_) => host.port_u16().ok_or(StatusCode::BAD_REQUEST)?,
        None => default_port,
    };
    if canonical_host(host.host()) != canonical_host(authority.host()) || host_port != expected_port
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(())
}

pub(super) fn canonical_host(host: &str) -> String {
    let unwrapped = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(address) = unwrapped.parse::<IpAddr>() {
        return address.to_string();
    }
    unwrapped.to_ascii_lowercase()
}

pub(super) fn is_upgrade_request(headers: &http::HeaderMap) -> bool {
    headers.contains_key(header::UPGRADE)
        && header_has_token(headers, header::CONNECTION, "upgrade")
}

pub(super) fn header_has_token(
    headers: &http::HeaderMap,
    name: HeaderName,
    token: &str,
) -> bool {
    headers
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|value| value.trim().eq_ignore_ascii_case(token))
}

pub(super) fn strip_proxy_request_headers(
    headers: &mut http::HeaderMap,
    preserve_upgrade: bool,
) -> Vec<HeaderName> {
    let mut trailer_blocklist = strip_connection_tokens(headers, preserve_upgrade);
    trailer_blocklist.extend_from_slice(&REQUEST_REMOVE_HEADERS);
    trailer_blocklist.extend([
        header::CONNECTION,
        header::UPGRADE,
        header::CONTENT_LENGTH,
        header::TRAILER,
    ]);
    deduplicate_header_names(&mut trailer_blocklist);
    filter_trailer_declaration(headers, &trailer_blocklist);
    for name in &REQUEST_REMOVE_HEADERS {
        headers.remove(name);
    }
    if preserve_upgrade {
        headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    } else {
        headers.remove(header::CONNECTION);
        headers.remove(header::UPGRADE);
    }
    trailer_blocklist
}

pub(super) fn sanitize_response_headers(
    headers: &mut http::HeaderMap,
    preserve_upgrade: bool,
) -> Vec<HeaderName> {
    let mut trailer_blocklist = strip_connection_tokens(headers, preserve_upgrade);
    trailer_blocklist.extend_from_slice(&RESPONSE_REMOVE_HEADERS);
    trailer_blocklist.extend([header::CONTENT_LENGTH, header::TRAILER]);
    if !preserve_upgrade {
        trailer_blocklist.push(header::UPGRADE);
    }
    deduplicate_header_names(&mut trailer_blocklist);
    filter_trailer_declaration(headers, &trailer_blocklist);
    if preserve_upgrade {
        headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    } else {
        for name in &RESPONSE_REMOVE_HEADERS {
            headers.remove(name);
        }
        headers.remove(header::UPGRADE);
    }
    trailer_blocklist
}

fn strip_connection_tokens(headers: &mut http::HeaderMap, preserve_upgrade: bool) -> Vec<HeaderName> {
    let nominated = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|token| HeaderName::from_bytes(token.trim().as_bytes()).ok())
        .collect::<Vec<_>>();
    for name in &nominated {
        if preserve_upgrade && *name == header::UPGRADE {
            continue;
        }
        headers.remove(name);
    }
    nominated
}

fn deduplicate_header_names(names: &mut Vec<HeaderName>) {
    let mut unique = Vec::with_capacity(names.len());
    for name in names.drain(..) {
        if !unique.contains(&name) {
            unique.push(name);
        }
    }
    *names = unique;
}

fn filter_trailer_declaration(headers: &mut http::HeaderMap, blocked: &[HeaderName]) {
    let declared = headers
        .get_all(header::TRAILER)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|token| {
            let token = token.trim();
            let name = HeaderName::from_bytes(token.as_bytes()).ok()?;
            (!blocked.contains(&name)).then(|| token.to_owned())
        })
        .collect::<Vec<_>>();
    if declared.is_empty() {
        headers.remove(header::TRAILER);
    } else if let Ok(value) = HeaderValue::from_str(&declared.join(", ")) {
        headers.insert(header::TRAILER, value);
    } else {
        headers.remove(header::TRAILER);
    }
}

pub(super) fn remove_trailer_fields(trailers: &mut http::HeaderMap, blocked: &[HeaderName]) {
    for name in blocked {
        trailers.remove(name);
    }
}

pub(super) fn local_response(
    status: StatusCode,
    permit: Option<OwnedSemaphorePermit>,
    close: bool,
) -> Response<SessionBody> {
    let mut response = Response::new(SessionBody::empty(
        permit,
        None,
        None::<std::sync::Arc<CancellationSignal>>,
    ));
    *response.status_mut() = status;
    if close {
        response
            .headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    response
}

#[cfg(test)]
#[path = "parse_test.rs"]
mod tests;
