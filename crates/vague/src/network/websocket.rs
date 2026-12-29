use futures_util::StreamExt;
use serde::de::DeserializeOwned;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

type InnerStream =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

pub enum Error {
    Request(String),
    Connect(String),
    Read(String),
    Json(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Request(detail) => write!(formatter, "构造请求失败：{detail}"),
            Self::Connect(detail) => write!(formatter, "连接失败：{detail}"),
            Self::Read(detail) => write!(formatter, "读取失败：{detail}"),
            Self::Json(detail) => write!(formatter, "JSON 解析失败：{detail}"),
        }
    }
}

impl std::fmt::Debug for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_tuple("WebSocketError")
            .field(&self.to_string())
            .finish()
    }
}

impl std::error::Error for Error {}

fn sanitize_error_text(text: &str) -> String {
    text.split_whitespace()
        .map(|token| {
            if token.contains("://") {
                super::http::sanitize_url(token)
            } else {
                token.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn build_request(url: &str, authorization: Option<&str>) -> Result<http::Request<()>, Error> {
    let mut request = url.into_client_request().map_err(|error| {
        let safe_url = super::http::sanitize_url(url);
        let detail = sanitize_error_text(&error.to_string());
        Error::Request(format!("{safe_url}：{detail}"))
    })?;
    if let Some(value) = authorization {
        let value = value.parse().map_err(|error: http::header::InvalidHeaderValue| {
            Error::Request(format!("Authorization 请求头无效：{error}"))
        })?;
        request
            .headers_mut()
            .insert(http::header::AUTHORIZATION, value);
    }
    Ok(request)
}

pub struct JsonStream {
    inner: InnerStream,
}

impl JsonStream {
    pub async fn next<T: DeserializeOwned>(&mut self) -> Result<Option<T>, Error> {
        while let Some(message) = self.inner.next().await {
            match message {
                Ok(Message::Text(text)) => {
                    return serde_json::from_str(&text)
                        .map(Some)
                        .map_err(|error| Error::Json(error.to_string()));
                }
                Ok(Message::Close(_)) => return Ok(None),
                Ok(_) => {}
                Err(error) => return Err(Error::Read(sanitize_error_text(&error.to_string()))),
            }
        }
        Ok(None)
    }
}

pub async fn connect_json(url: &str, authorization: Option<&str>) -> Result<JsonStream, Error> {
    let request = build_request(url, authorization)?;
    let safe_url = super::http::sanitize_url(url);
    let (inner, _) = tokio_tungstenite::connect_async(request)
        .await
        .map_err(|error| Error::Connect(format!("{safe_url}：{}", sanitize_error_text(&error.to_string()))))?;
    Ok(JsonStream { inner })
}

#[cfg(test)]
#[path = "websocket_test.rs"]
mod tests;
