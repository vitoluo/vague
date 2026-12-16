use futures_util::StreamExt;
use serde::de::DeserializeOwned;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

type InnerStream =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

pub enum Error {
    Request,
    Connect,
    Read,
    Json,
}

impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Request => write!(formatter, "构造请求失败"),
            Self::Connect => write!(formatter, "连接失败"),
            Self::Read => write!(formatter, "读取失败"),
            Self::Json => write!(formatter, "JSON 解析失败"),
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

fn build_request(url: &str, authorization: Option<&str>) -> Result<http::Request<()>, Error> {
    let mut request = url.into_client_request().map_err(|_| Error::Request)?;
    if let Some(value) = authorization {
        let value = value
            .parse()
            .map_err(|_: http::header::InvalidHeaderValue| Error::Request)?;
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
                        .map_err(|_| Error::Json);
                }
                Ok(Message::Close(_)) => return Ok(None),
                Ok(_) => {}
                Err(_) => return Err(Error::Read),
            }
        }
        Ok(None)
    }
}

pub async fn connect_json(url: &str, authorization: Option<&str>) -> Result<JsonStream, Error> {
    let request = build_request(url, authorization)?;
    let (inner, _) = tokio_tungstenite::connect_async(request)
        .await
        .map_err(|_| Error::Connect)?;
    Ok(JsonStream { inner })
}

#[cfg(test)]
#[path = "websocket_test.rs"]
mod tests;
