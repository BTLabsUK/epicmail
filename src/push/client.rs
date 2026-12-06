//! The call to the gateway: `POST <gateway>/v1/notify` with `{"push_id","trace","stored_at"}`. One short
//! connection per call (notifies are rare), no redirects, every step under a timeout. hyper
//! speaks HTTP/1.1 over tokio-rustls (webpki roots, aws-lc-rs); `http://` is for a loopback gateway.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use bytes::Bytes;
use http_body_util::Full;
use hyper::header::{CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST};
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::ServerName;
use url::Url;

/// How long one notify may take, connect to status line.
const CALL_TIMEOUT: Duration = Duration::from_secs(10);

pub struct Client {
    host: String,
    port: u16,
    tls: Option<tokio_rustls::TlsConnector>,
    /// `Host` header value: the host, and `:port` when it is not the scheme's.
    authority: String,
    /// The gateway's base path without a trailing slash.
    path: String,
}

impl Client {
    pub fn new(url: &Url) -> Result<Self> {
        let host = url.host_str().ok_or_else(|| anyhow!("gateway URL has no host"))?.to_string();
        let https = url.scheme() == "https";
        let port = url.port_or_known_default().ok_or_else(|| anyhow!("gateway URL has no port"))?;
        let tls = https.then(|| {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let cfg = rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
            tokio_rustls::TlsConnector::from(Arc::new(cfg))
        });
        let authority = match url.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.clone(),
        };
        Ok(Self { host, port, tls, authority, path: url.path().trim_end_matches('/').to_string() })
    }

    /// Post a notify and return the HTTP status. An error means the gateway was not reached or
    /// did not answer in time.
    pub async fn notify(&self, push_id: &str, trace: &str, stored_at: i64) -> Result<u16> {
        tokio::time::timeout(CALL_TIMEOUT, self.call(push_id, trace, stored_at))
            .await
            .map_err(|_| anyhow!("gateway did not answer in {}s", CALL_TIMEOUT.as_secs()))?
    }

    async fn call(&self, push_id: &str, trace: &str, stored_at: i64) -> Result<u16> {
        let tcp = TcpStream::connect((self.host.as_str(), self.port)).await.context("connecting to the gateway")?;
        let _ = tcp.set_nodelay(true);
        match &self.tls {
            Some(tls) => {
                let name = ServerName::try_from(self.host.clone())
                    .map_err(|_| anyhow!("gateway host is not a valid TLS name"))?;
                let stream = tls.connect(name, tcp).await.context("TLS handshake with the gateway")?;
                self.send(stream, push_id, trace, stored_at).await
            }
            None => self.send(tcp, push_id, trace, stored_at).await,
        }
    }

    async fn send<T>(&self, io: T, push_id: &str, trace: &str, stored_at: i64) -> Result<u16>
    where
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (mut sender, conn) = hyper::client::conn::http1::handshake::<_, Full<Bytes>>(TokioIo::new(io)).await?;
        let driver = tokio::spawn(async move {
            let _ = conn.await;
        });
        let body =
            serde_json::to_vec(&serde_json::json!({ "push_id": push_id, "trace": trace, "stored_at": stored_at }))?;
        let req = hyper::Request::post(format!("{}/v1/notify", self.path))
            .header(HOST, &self.authority)
            .header(CONTENT_TYPE, "application/json")
            .header(CONTENT_LENGTH, body.len())
            .header(CONNECTION, "close")
            .body(Full::new(Bytes::from(body)))?;
        let res = sender.send_request(req).await;
        driver.abort();
        let res = res?;
        Ok(res.status().as_u16())
    }
}
