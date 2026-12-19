//! v2ray-style stream transports (ws, httpupgrade, grpc, http) and the
//! shared outbound dial tail: TCP → optional TLS → transport → protocol.

pub(crate) mod browser;
pub(crate) mod grpc;
pub(crate) mod h1io;
pub(crate) mod h2io;
mod http;
pub(crate) mod xhttp;
mod xhttp_gzip;
#[cfg(not(feature = "forkop-client-lite"))]
mod xhttp_h3;
pub(crate) mod xmux;

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker, ready};
use std::time::Duration;

use serde_json::Value;
use sha1::Digest as _;
use sha1::Sha1;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

use crate::inbound::AnyStream;
use crate::outbound::proxy::base64_std;
use crate::tls_client::TlsOptions;
use crate::util::random_bytes;

const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
/// What a reference client hands its TLS writer in one go on a raw, ws or
/// httpupgrade stream: Go's `buf.Size`, the size of every relay buffer there.
const REFERENCE_WRITE: usize = 8192;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xA;

/// How many tunnels one pooled HTTP/2 connection carries before the pool
/// opens another. Go's `x/net/http2` client assumes
/// `initialMaxConcurrentStreams` (100) until the server's SETTINGS say
/// otherwise and then opens a second connection rather than queueing, which
/// is what Xray's HTTP/2 and gRPC transports inherit.
const H2_POOL_CONCURRENCY: usize = 100;
/// How many pooled connections one outbound keeps. A connection is only added
/// once every existing one is at the concurrency above, so this is a ceiling
/// on a router's descriptors rather than a working limit.
const H2_POOL_CONNECTIONS: usize = 8;

#[derive(Clone)]
pub(crate) struct Transport {
    kind: Kind,
    /// The HTTP/2 connections the tunnels of this outbound share. Xray's gRPC
    /// dialer keeps one `ClientConn` per destination in its `globalDialerMap`
    /// and its HTTP/2 transport multiplexes over an `http2.Transport` pool, so
    /// a node sees one TLS handshake where a connection per tunnel showed one
    /// each. XHTTP has had a pool of its own since it was written; this one
    /// serves the gRPC and HTTP/2 transports.
    h2_pool: Option<std::sync::Arc<h2io::H2Pool>>,
    /// Pool limits, [`H2_POOL_CONCURRENCY`] and [`H2_POOL_CONNECTIONS`] unless
    /// a test narrows them.
    h2_limits: (usize, usize),
    /// How long a pooled connection with no tunnel on it is kept, Go's
    /// `net.ConnIdleTimeout` by way of `XRUST_H2_IDLE_SECS`; `None` keeps it
    /// for as long as the process runs.
    h2_idle: Option<std::time::Duration>,
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod pool_tests;

#[cfg(test)]
mod upgrade_tests;

#[derive(Clone, Default)]
enum Kind {
    #[default]
    None,
    Ws {
        path: String,
        host: Option<String>,
        headers: Vec<(String, String)>,
        /// `max_early_data`: bytes of the first write that ride in the upgrade
        /// request instead of a websocket frame
        max_early_data: usize,
        /// None appends early data to the path. An empty header name uses
        /// Sec-WebSocket-Protocol, as in Xray.
        early_data_header_name: Option<String>,
    },
    HttpUpgrade {
        path: String,
        host: Option<String>,
        headers: Vec<(String, String)>,
    },
    Grpc {
        service_name: String,
        multi_mode: bool,
        keep_alive: Option<h2io::H2KeepAlive>,
    },
    Http {
        host: Vec<String>,
        path: String,
        method: String,
        headers: Vec<(String, String)>,
    },
    Xhttp(Box<xhttp::XhttpConfig>),
}

fn parse_headers(value: Option<&Value>, at: &str) -> anyhow::Result<Vec<(String, String)>> {
    let Some(headers) = value else {
        return Ok(Vec::new());
    };
    match headers {
        Value::Object(map) => map
            .iter()
            .map(|(k, v)| {
                let v = v.as_str().ok_or_else(|| {
                    anyhow::anyhow!("{at}: transport header {k:?} must be a string")
                })?;
                Ok((k.clone(), v.to_string()))
            })
            .collect(),
        Value::Array(items) => {
            items
                .iter()
                .enumerate()
                .map(|(i, item)| {
                    let item = item.as_object().ok_or_else(|| {
                        anyhow::anyhow!("{at}: transport headers[{i}] must be an object")
                    })?;
                    let name = item.get("name").and_then(Value::as_str).ok_or_else(|| {
                        anyhow::anyhow!("{at}: transport headers[{i}].name missing")
                    })?;
                    let value = item.get("value").and_then(Value::as_str).ok_or_else(|| {
                        anyhow::anyhow!("{at}: transport headers[{i}].value missing")
                    })?;
                    Ok((name.to_string(), value.to_string()))
                })
                .collect()
        }
        _ => Err(anyhow::anyhow!(
            "{at}: transport headers must be an object or an array"
        )),
    }
}

fn parse_host_list(value: Option<&Value>, at: &str) -> anyhow::Result<Vec<String>> {
    match value {
        None => Ok(Vec::new()),
        Some(Value::String(host)) => Ok(vec![host.clone()]),
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| anyhow::anyhow!("{at}: transport host entries must be strings"))
            })
            .collect(),
        Some(_) => Err(anyhow::anyhow!(
            "{at}: transport host must be a string or an array of strings"
        )),
    }
}

/// `host:port` authority, bracketing IPv6 literals.
fn authority(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// A `Host` entry inside the transport headers. The reference hands these to
/// Go's http stack, which writes exactly one Host line (Header["Host"] is a
/// write-excluded special case); writing both would make picky servers
/// answer 400 on the handshake.
fn headers_host(headers: &[(String, String)]) -> Option<&str> {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("host"))
        .map(|(_, value)| value.as_str())
}

impl Default for Transport {
    fn default() -> Self {
        Self::with_kind(Kind::None)
    }
}

impl Transport {
    fn with_kind(kind: Kind) -> Self {
        Self {
            h2_pool: matches!(kind, Kind::Grpc { .. } | Kind::Http { .. })
                .then(|| std::sync::Arc::new(h2io::H2Pool::new())),
            kind,
            h2_limits: (H2_POOL_CONNECTIONS, H2_POOL_CONCURRENCY),
            h2_idle: h2io::h2_conn_idle(),
        }
    }

    /// Narrow the pool limits, so a test can reach them without opening a
    /// hundred tunnels.
    #[cfg(test)]
    pub(crate) fn with_h2_limits(mut self, max_conns: usize, max_concurrency: usize) -> Self {
        self.h2_limits = (max_conns, max_concurrency);
        self
    }

    /// Shorten the idle close, so a test does not wait five minutes for it.
    #[cfg(test)]
    pub(crate) fn with_h2_idle(mut self, idle: Option<std::time::Duration>) -> Self {
        self.h2_idle = idle;
        self
    }

    /// How many connections this outbound's pool holds.
    #[cfg(test)]
    pub(crate) fn pooled_connections(&self) -> usize {
        self.h2_pool.as_ref().map_or(0, |pool| pool.pooled())
    }

    /// Parse the outbound `transport` object (absent/null → no transport).
    pub(crate) fn parse(obj: &serde_json::Map<String, Value>, at: &str) -> anyhow::Result<Self> {
        let Some(transport) = obj.get("transport") else {
            return Ok(Self::with_kind(Kind::None));
        };
        let Some(transport) = transport.as_object() else {
            anyhow::bail!("{at}: transport must be an object");
        };
        let ty = transport
            .get("type")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("{at}: transport missing type"))?;
        let kind = match ty {
            "ws" => {
                let header_name = transport
                    .get("early_data_header_name")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let in_path = match transport.get("early_data_in_path") {
                    None | Some(Value::Null) => false,
                    Some(Value::Bool(enabled)) => *enabled,
                    Some(_) => {
                        anyhow::bail!("{at}.transport.early_data_in_path: expected a boolean")
                    }
                };
                if in_path && !header_name.is_empty() {
                    anyhow::bail!(
                        "{at}.transport: early_data_in_path conflicts with early_data_header_name"
                    );
                }
                Kind::Ws {
                    path: transport
                        .get("path")
                        .and_then(Value::as_str)
                        .unwrap_or("/")
                        .to_string(),
                    host: transport
                        .get("host")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    headers: parse_headers(transport.get("headers"), at)?,
                    max_early_data: transport
                        .get("max_early_data")
                        .and_then(Value::as_u64)
                        .unwrap_or(0) as usize,
                    early_data_header_name: (!in_path).then(|| header_name.to_string()),
                }
            }
            "httpupgrade" => Kind::HttpUpgrade {
                path: transport
                    .get("path")
                    .and_then(Value::as_str)
                    .unwrap_or("/")
                    .to_string(),
                host: transport
                    .get("host")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                headers: parse_headers(transport.get("headers"), at)?,
            },
            "grpc" => Kind::Grpc {
                service_name: transport
                    .get("service_name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                multi_mode: match transport.get("multi_mode") {
                    None | Some(Value::Null) => false,
                    Some(Value::Bool(enabled)) => *enabled,
                    Some(_) => anyhow::bail!("{at}.transport.multi_mode: expected a boolean"),
                },
                keep_alive: grpc_keep_alive(transport, at)?,
            },
            "http" => {
                warn_unimplemented_http_fields(transport, at);
                let mut method = transport
                    .get("method")
                    .and_then(Value::as_str)
                    .unwrap_or("PUT")
                    .to_string();
                if method.is_empty() {
                    method = "PUT".to_string();
                }
                let mut path = transport
                    .get("path")
                    .and_then(Value::as_str)
                    .unwrap_or("/")
                    .to_string();
                if !path.starts_with('/') {
                    path.insert(0, '/');
                }
                Kind::Http {
                    host: parse_host_list(transport.get("host"), at)?,
                    path,
                    method,
                    headers: parse_headers(transport.get("headers"), at)?,
                }
            }
            "xhttp" => {
                core_config::validate::validate_xhttp_client_tls(obj.get("tls"), at)
                    .map_err(anyhow::Error::msg)?;
                Kind::Xhttp(Box::new(xhttp::XhttpConfig::parse(transport)?))
            }
            other => anyhow::bail!("{at}: transport type {other:?} not implemented yet"),
        };
        Ok(Self::with_kind(kind))
    }

    /// The ALPN this transport asks for when the config sets none.
    ///
    /// XHTTP is HTTP/1.1 and nothing else: the reference refuses h2 there even
    /// when the server offers it, on purpose (`transport/v2rayxhttp/http1.go`,
    /// lx SPEC 104) — a non-nil empty `TLSNextProto` map turns HTTP/2 off for
    /// the whole transport. Offering `h2` instead is what made Xray 26.9 hand
    /// the far end our request head plus the payload twice.
    /// The record size this transport settles on, `None` for the fragment
    /// limit.
    ///
    /// A record is as big as the write that seals it. Xray relays a raw, ws
    /// or httpupgrade stream through `buf.Size` buffers, so its records stop
    /// at [`REFERENCE_WRITE`] bytes of plaintext; its h2 transports write
    /// whole frames and reach the limit. A relay here reads up to 128 KiB at
    /// a time, so without this the first group would run at full-size records
    /// and stand out by length alone.
    fn record_cap(&self) -> Option<usize> {
        match &self.kind {
            Kind::None | Kind::Ws { .. } | Kind::HttpUpgrade { .. } => Some(REFERENCE_WRITE),
            Kind::Grpc { .. } | Kind::Http { .. } | Kind::Xhttp(_) => None,
        }
    }

    fn default_alpn(&self, secure: bool) -> &'static [&'static [u8]] {
        match &self.kind {
            Kind::Grpc { .. } => &[b"h2"],
            Kind::Xhttp(_) => &[b"h2", b"http/1.1"],
            // the upgrade is an HTTP/1.1 request: a server offered h2 takes it
            // and then hangs up on the GET. Both references ask for http/1.1
            // alone when the config names nothing (sing-box
            // `transport/v2raywebsocket/client.go` and `v2rayhttpupgrade/
            // client.go`, Xray `websocket/dialer.go` and `httpupgrade/
            // dialer.go`, `tls.WithNextProto("http/1.1")`).
            Kind::Ws { .. } | Kind::HttpUpgrade { .. } => &[b"http/1.1"],
            Kind::Http { .. } if secure => &[b"h2"],
            _ => &[],
        }
    }

    /// XHTTP's packet-up / stream-up paths write HTTP/1.1 by hand, so whatever
    /// `tls.alpn` asked for is narrowed to `http/1.1` here: a server that picks
    /// `h2` from `[h2, http/1.1]` hangs up on the HTTP/1.1 bytes instead of
    /// answering them (`xhttp: download: the server sent alert 0`). Returns the
    /// narrowed copy, or `None` when the config can be used as-is.
    fn h1_forced_tls(&self, tls: Option<&TlsOptions>) -> Option<TlsOptions> {
        match &self.kind {
            Kind::Xhttp(cfg) if cfg.h1_only(tls) => {
                let mut t = tls?.clone();
                if t.reality().is_none() {
                    t.set_alpn(&[b"http/1.1"]);
                }
                Some(t)
            }
            _ => None,
        }
    }

    /// Dial the full outbound stream: TCP → optional TLS → transport. A ws
    /// transport with early data stops before the upgrade request, which goes
    /// out with the first write (see `LazyWs`).
    ///
    /// `dial` is here for the transports that need more than the one connection
    /// they were handed. HTTP/1.1 does not multiplex, so XHTTP opens a second
    /// connection per concurrent request — and ALPN, which decides what a
    /// connection speaks, is chosen per connection, so it cannot be settled once
    /// for the whole transport.
    /// Connect the outbound stream: if the transport supports connection pooling
    /// (e.g. HTTP/2 XHTTP stream-one), reuses a pooled connection without dialing TCP
    /// or negotiating TLS; otherwise dials TCP and connects.
    pub(crate) async fn connect_or_dial(
        &self,
        tls: Option<&TlsOptions>,
        server: &str,
        port: u16,
        dial: &crate::outbound::dial::DialOptions,
    ) -> io::Result<AnyStream> {
        if let Kind::Xhttp(cfg) = &self.kind {
            if cfg.has_download_settings() {
                let dialer = self.dialer(tls, server, port, dial);
                return cfg.connect_split(tls, server, port, dial, dialer).await;
            }
            #[cfg(not(feature = "forkop-client-lite"))]
            if let Some(tls) = tls.filter(|tls| xhttp_h3::selected(Some(tls))) {
                return cfg.connect_h3(tls, server, port, dial).await;
            }
            if let Some(tls) = tls.filter(|tls| !cfg.h1_only(Some(tls))) {
                return cfg.connect_h2_stream(tls, server, port, dial).await;
            }
        }

        if let Some(pool) = self.h2_pool(tls.is_some()) {
            return self.connect_pooled_h2(pool, tls, server, port, dial).await;
        }

        let tcp = crate::outbound::dial::connect_tcp(server, port, dial).await?;
        self.connect(tcp, tls, server, port, dial).await
    }

    /// Whether the tunnels of this transport share pooled HTTP/2 connections.
    /// gRPC always speaks HTTP/2 -- prior knowledge without TLS, ALPN `h2`
    /// with it -- and the HTTP/2 transport does so over TLS, plaintext there
    /// being HTTP/1.1. XHTTP has its own pool and is handled above.
    fn h2_pool(&self, secure: bool) -> Option<&std::sync::Arc<h2io::H2Pool>> {
        self.h2_pool
            .as_ref()
            .filter(|_| secure || matches!(self.kind, Kind::Grpc { .. }))
    }

    /// What this transport calls itself in the pool's log lines and errors.
    fn h2_label(&self) -> &'static str {
        match &self.kind {
            Kind::Grpc { .. } => "grpc",
            _ => "http",
        }
    }

    /// A tunnel over a pooled HTTP/2 connection: one of this outbound's
    /// existing connections when it has room, a fresh one otherwise. The
    /// reference clients work this way -- Xray's gRPC dialer shares one
    /// `ClientConn` per destination and its HTTP/2 transport multiplexes over
    /// an `http2.Transport` pool -- so three tunnels to a node mean one TLS
    /// handshake rather than three.
    async fn connect_pooled_h2(
        &self,
        pool: &std::sync::Arc<h2io::H2Pool>,
        tls: Option<&TlsOptions>,
        server: &str,
        port: u16,
        dial: &crate::outbound::dial::DialOptions,
    ) -> io::Result<AnyStream> {
        let (max_conns, max_concurrency) = self.h2_limits;
        let label = self.h2_label();
        match pool.acquire(max_conns, max_concurrency).await {
            h2io::H2Acquire::Ready(send_req, counter) => {
                let guard = h2io::CounterGuard::new(counter.clone());
                match self.open_pooled_tunnel(send_req, tls, server) {
                    Ok(stream) => Ok(Box::new(h2io::TrackedStream::new(
                        stream,
                        guard.into_inner(),
                    ))),
                    Err(e) => {
                        drop(guard);
                        // A connection that will not open a stream is spent,
                        // whatever is wrong with it; the next dial starts a
                        // fresh one.
                        pool.evict(&counter).await;
                        Err(e)
                    }
                }
            }
            h2io::H2Acquire::NeedDial(reservation) => {
                let dialed = self.dial_pooled_h2(tls, server, port, dial, label).await;
                let (send_request, connection, clock) = match dialed {
                    Ok(fresh) => fresh,
                    Err(e) => {
                        drop(reservation);
                        return Err(e);
                    }
                };
                let counter = pool
                    .finish_dial(Some(send_request.clone()), max_conns)
                    .await
                    .expect("counter present");
                let keep_alive = match &self.kind {
                    Kind::Grpc { keep_alive, .. } => *keep_alive,
                    _ => None,
                };
                tokio::spawn(h2io::drive_h2_connection(
                    connection,
                    clock,
                    keep_alive,
                    std::sync::Arc::downgrade(pool),
                    counter.clone(),
                    self.h2_idle,
                    label,
                ));
                drop(reservation);
                let guard = h2io::CounterGuard::new(counter.clone());
                let send_req = match send_request.ready().await {
                    Ok(req) => req,
                    Err(e) => {
                        drop(guard);
                        pool.evict(&counter).await;
                        return Err(io::Error::other(format!("{label}: h2 ready: {e}")));
                    }
                };
                match self.open_pooled_tunnel(send_req, tls, server) {
                    Ok(stream) => Ok(Box::new(h2io::TrackedStream::new(
                        stream,
                        guard.into_inner(),
                    ))),
                    Err(e) => {
                        drop(guard);
                        pool.evict(&counter).await;
                        Err(e)
                    }
                }
            }
        }
    }

    /// One fresh connection for the pool: the dial, the TLS this transport
    /// asks for and the HTTP/2 handshake of the client it imitates.
    async fn dial_pooled_h2(
        &self,
        tls: Option<&TlsOptions>,
        server: &str,
        port: u16,
        dial: &crate::outbound::dial::DialOptions,
        label: &'static str,
    ) -> io::Result<h2io::H2Fresh> {
        let tcp = crate::outbound::dial::connect_tcp(server, port, dial).await?;
        let record_cap = self.record_cap().unwrap_or(core_tls::record::MAX_FRAGMENT);
        let stream: AnyStream = match tls {
            Some(tls) => {
                tls.wrap_with_record_cap(tcp, self.default_alpn(true), record_cap)
                    .await?
            }
            None => Box::new(tcp),
        };
        let builder = match &self.kind {
            Kind::Grpc { .. } => h2io::grpc_client_builder(),
            _ => h2io::client_builder(),
        };
        h2io::h2_handshake(stream, &builder, label).await
    }

    /// The request that opens one tunnel on a pooled connection.
    fn open_pooled_tunnel(
        &self,
        mut send_req: h2::client::SendRequest<bytes::Bytes>,
        tls: Option<&TlsOptions>,
        server: &str,
    ) -> io::Result<AnyStream> {
        match &self.kind {
            Kind::Grpc {
                service_name,
                multi_mode,
                ..
            } => {
                // Xray's dialer hands grpc-go the TLS server name as the
                // authority, or the destination's domain without TLS, and
                // never a port (`grpc/dial.go`).
                let sni = tls
                    .map(TlsOptions::server_name)
                    .filter(|name| !name.is_empty())
                    .unwrap_or(server);
                grpc::open_pooled(&mut send_req, service_name, sni, *multi_mode)
            }
            Kind::Http {
                host,
                path,
                method,
                headers,
            } => http::open_pooled_h2(&mut send_req, host, path, method, headers),
            _ => Err(io::Error::other(
                "transport does not pool HTTP/2 connections",
            )),
        }
    }

    pub(crate) async fn connect(
        &self,
        tcp: TcpStream,
        tls: Option<&TlsOptions>,
        server: &str,
        port: u16,
        dial: &crate::outbound::dial::DialOptions,
    ) -> io::Result<AnyStream> {
        #[cfg(not(feature = "forkop-client-lite"))]
        if matches!(&self.kind, Kind::Xhttp(_)) && xhttp_h3::selected(tls) {
            return Err(io::Error::other(
                "xhttp: HTTP/3 requires a UDP dial, not a connected TCP stream",
            ));
        }
        let tls_forced = self.h1_forced_tls(tls);
        let tls = tls_forced.as_ref().or(tls);
        let default_alpn = self.default_alpn(tls.is_some());
        // The transport knows how big its reference client's writes are, and
        // the records follow the writes.
        let record_cap = self.record_cap().unwrap_or(core_tls::record::MAX_FRAGMENT);
        let stream: AnyStream = match tls {
            Some(tls) => {
                tls.wrap_with_record_cap(tcp, default_alpn, record_cap)
                    .await?
            }
            None => Box::new(tcp),
        };
        let stream = match &self.kind {
            Kind::None => stream,
            Kind::Ws {
                path,
                host,
                headers,
                max_early_data,
                early_data_header_name,
            } => {
                let host = host
                    .as_deref()
                    .or_else(|| headers_host(headers))
                    .unwrap_or(server);
                if *max_early_data > 0 {
                    // the upgrade waits for the first write, which rides in it
                    Box::new(LazyWs::new(
                        stream,
                        WsRequest {
                            path: path.clone(),
                            host: host.to_string(),
                            headers: headers.clone(),
                            max_early_data: *max_early_data,
                            early_data_header_name: early_data_header_name.clone(),
                        },
                    ))
                } else {
                    let no_early = EarlyData {
                        max: 0,
                        header_name: early_data_header_name.as_deref(),
                    };
                    ws_handshake(stream, path, host, headers, &[], no_early)
                        .await?
                        .0
                }
            }
            Kind::HttpUpgrade {
                path,
                host,
                headers,
            } => {
                let host = host
                    .as_deref()
                    .or_else(|| headers_host(headers))
                    .unwrap_or(server);
                httpupgrade_handshake(stream, path, host, headers).await?
            }
            Kind::Grpc {
                service_name,
                multi_mode,
                ..
            } => {
                // Xray's dialer hands grpc-go the TLS server name as the
                // authority, or the destination's domain without TLS, and
                // never a port (`grpc/dial.go`); ours used to send
                // `host:port`, as sing-box does.
                let sni = tls
                    .map(TlsOptions::server_name)
                    .filter(|name| !name.is_empty())
                    .unwrap_or(server);
                grpc::connect(stream, service_name, sni, *multi_mode).await?
            }
            Kind::Http {
                host,
                path,
                method,
                headers,
            } => {
                http::connect(
                    stream,
                    tls.is_some(),
                    server,
                    port,
                    host,
                    path,
                    method,
                    headers,
                )
                .await?
            }
            Kind::Xhttp(cfg) => {
                let reality = tls.and_then(TlsOptions::reality).is_some();
                let dialer = match tls.filter(|_| xhttp::uses_h2(&stream, reality)) {
                    Some(tls) => xhttp::h2_dialer(tls, server, port, dial),
                    None => self.dialer(tls, server, port, dial),
                };
                xhttp::connect(
                    stream,
                    tls.is_some(),
                    reality,
                    tls.map(TlsOptions::server_name)
                        .filter(|name| !name.is_empty())
                        .unwrap_or(server),
                    port,
                    cfg,
                    dialer,
                )
                .await?
            }
        };
        Ok(stream)
    }

    /// A closure that opens one more connection to the same server with the same
    /// TCP options, the same TLS and HTTP/1.1 ALPN (since `dialer` is only used
    /// by XHTTP's HTTP/1.1 `packet-up` and `stream-up` paths).
    fn dialer(
        &self,
        tls: Option<&TlsOptions>,
        server: &str,
        port: u16,
        dial: &crate::outbound::dial::DialOptions,
    ) -> Arc<xhttp::Dialer> {
        let server = server.to_string();
        let dial = dial.clone();
        let tls = tls.map(|t| {
            let mut t = t.clone();
            if t.reality().is_none() {
                t.set_alpn(&[b"http/1.1"]);
            }
            t
        });
        let alpn = self.default_alpn(tls.is_some());
        Arc::new(move || {
            let server = server.clone();
            let dial = dial.clone();
            let tls = tls.clone();
            Box::pin(async move {
                let tcp = crate::outbound::dial::connect_tcp(&server, port, &dial).await?;
                let stream: AnyStream = match tls {
                    Some(tls) => tls.wrap_with_defaults(tcp, alpn).await?,
                    None => Box::new(tcp),
                };
                Ok(stream)
            }) as Pin<Box<dyn Future<Output = io::Result<AnyStream>> + Send>>
        })
    }
}

fn grpc_keep_alive(
    transport: &serde_json::Map<String, Value>,
    at: &str,
) -> anyhow::Result<Option<h2io::H2KeepAlive>> {
    let duration = |key| {
        let value = transport.get(key);
        let at = format!("{at}.transport.{key}");
        if let Some(magnitude) = value
            .and_then(Value::as_str)
            .and_then(|s| s.strip_prefix('-'))
        {
            // Nonpositive durations are treated as unset, as in Xray.
            let magnitude = Value::String(magnitude.to_owned());
            crate::outbound::urltest::parse_duration(Some(&magnitude), Duration::ZERO, &at)?;
            Ok(Duration::ZERO)
        } else {
            crate::outbound::urltest::parse_duration(value, Duration::ZERO, &at)
        }
    };
    let period = duration("idle_timeout")?;
    let timeout = duration("ping_timeout")?;
    let permit_without_stream = transport
        .get("permit_without_stream")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if period.is_zero() && timeout.is_zero() && !permit_without_stream {
        return Ok(None);
    }
    // Xray enables grpc-go keepalive only on request, with a 10 s minimum
    // period and a 20 s wait for an ACK when no timeout is set.
    Ok(Some(h2io::H2KeepAlive {
        period: period.max(Duration::from_secs(10)),
        timeout: if timeout.is_zero() {
            Duration::from_secs(20)
        } else {
            timeout
        },
        permit_without_stream,
    }))
}

#[cfg(test)]
#[test]
fn grpc_keep_alive_uses_xray_defaults_only_on_request() {
    use serde_json::json;
    for (options, expected) in [
        (json!({}), None),
        (json!({"idle_timeout": "0s", "ping_timeout": "-1s"}), None),
        (json!({"idle_timeout": "30s"}), Some((30, 20, false))),
        (
            json!({"idle_timeout": "1s", "ping_timeout": "2s"}),
            Some((10, 2, false)),
        ),
        (json!({"permit_without_stream": true}), Some((10, 20, true))),
    ] {
        let actual = grpc_keep_alive(options.as_object().unwrap(), "test").unwrap();
        assert_eq!(
            actual.map(|k| (
                k.period.as_secs(),
                k.timeout.as_secs(),
                k.permit_without_stream
            )),
            expected
        );
    }
}

/// `transport.http` idle/ping timeouts: same story as the grpc knobs.
fn warn_unimplemented_http_fields(transport: &serde_json::Map<String, Value>, at: &str) {
    for key in ["idle_timeout", "ping_timeout"] {
        if transport.contains_key(key) {
            crate::logging::warn(format_args!(
                "{at}: transport http {key} is not implemented yet; ignoring"
            ));
        }
    }
}

async fn read_response_head(stream: &mut AnyStream) -> io::Result<String> {
    let mut head = Vec::with_capacity(128);
    let mut byte = [0u8; 1];
    loop {
        stream.read_exact(&mut byte).await?;
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
        if head.len() > 16 * 1024 {
            return Err(io::Error::other("transport response head too large"));
        }
    }
    Ok(String::from_utf8_lossy(&head).into_owned())
}

fn push_header(request: &mut String, name: &str, value: &str) {
    request.push_str(name);
    request.push_str(": ");
    request.push_str(value);
    request.push_str("\r\n");
}

/// The configured `User-Agent`, which decides whether the browser headers go
/// on the request at all and which profile they come from.
fn configured_ua(headers: &[(String, String)]) -> Option<&str> {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
        .map(|(_, value)| value.as_str())
}

fn has_header(headers: &[(String, String)], name: &str) -> bool {
    headers
        .iter()
        .any(|(set, _)| set.eq_ignore_ascii_case(name))
}

/// The ws early data settings of one outbound.
struct EarlyData<'a> {
    max: usize,
    header_name: Option<&'a str>,
}

/// Websocket upgrade. When `max_early_data` is set the first bytes of the
/// tunnel ride along in the upgrade request, which saves a round trip; the
/// server still answers 101 and everything after it is normal framing.
/// Returns how many bytes of `early` were consumed.
///
/// Early data is base64url without padding. Path mode appends it before the
/// query string. Header mode defaults to Sec-WebSocket-Protocol for Xray links.
async fn ws_handshake(
    mut stream: AnyStream,
    path: &str,
    host: &str,
    headers: &[(String, String)],
    early: &[u8],
    early_data: EarlyData<'_>,
) -> io::Result<(AnyStream, usize)> {
    use base64::Engine as _;
    let mut key_bytes = [0u8; 16];
    random_bytes(&mut key_bytes)?;
    let key = base64_std(&key_bytes);
    // one reserved String, pushed into: format! starts empty and doubles its
    // way to a ~150 byte head, which is seven allocations for one handshake
    let carried = early.len().min(early_data.max);
    let encoded = if carried > 0 {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&early[..carried])
    } else {
        String::new()
    };
    let header_name = early_data.header_name.map(|name| {
        if name.is_empty() {
            "Sec-WebSocket-Protocol"
        } else {
            name
        }
    });
    // With no `User-Agent` configured the upgrade request is dressed as a
    // browser making a websocket request, as Xray's dialer does
    // (`websocket/config.go` GetRequestHeader -> `TryDefaultHeadersWith(.., "ws")`).
    let browser = browser::defaults(configured_ua(headers), browser::Variant::Ws);
    let mut request = String::with_capacity(
        560 + path.len() + host.len() + key.len() + headers.len() * 48 + encoded.len(),
    );
    request.push_str("GET ");
    if header_name.is_none() {
        let path_end = path.find('?').unwrap_or(path.len());
        if !path.starts_with('/') {
            request.push('/');
        }
        request.push_str(&path[..path_end]);
        request.push_str(&encoded);
        request.push_str(&path[path_end..]);
    } else {
        request.push_str(path);
    }
    request.push_str(" HTTP/1.1\r\nHost: ");
    request.push_str(host);
    request.push_str("\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ");
    request.push_str(&key);
    request.push_str("\r\nSec-WebSocket-Version: 13\r\n");
    // the early data replaces a configured header of the same name
    let early_header = header_name.filter(|_| carried > 0);
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("host") {
            continue;
        }
        if early_header.is_some_and(|header| name.eq_ignore_ascii_case(header)) {
            continue;
        }
        if browser.replaces(name)
            || (browser.drop_configured_ua && name.eq_ignore_ascii_case("user-agent"))
        {
            continue;
        }
        push_header(&mut request, name, value);
    }
    // The reference walks its header map here, so its order varies from
    // request to request; a fixed order is what a browser has, so the set goes
    // out in the order the profile builds it.
    for (name, value) in &browser.force {
        push_header(&mut request, browser::h1_name(name), value);
    }
    for (name, value) in &browser.fill {
        if !has_header(headers, name) {
            push_header(&mut request, browser::h1_name(name), value);
        }
    }
    if let Some(header_name) = early_header {
        push_header(&mut request, header_name, &encoded);
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;

    let response = read_response_head(&mut stream).await?;
    let status = response.lines().next().unwrap_or_default();
    if !status.contains(" 101 ") {
        return Err(io::Error::other(format!("ws handshake failed: {status}")));
    }
    let mut hash = Sha1::new();
    hash.update(key.as_bytes());
    hash.update(WS_GUID);
    let expected = base64_std(&hash.finalize());
    if !response
        .to_ascii_lowercase()
        .contains(&expected.to_ascii_lowercase())
    {
        return Err(io::Error::other("ws handshake: bad Sec-WebSocket-Accept"));
    }
    Ok((Box::new(WsStream::new(stream)), carried))
}

/// What a deferred ws upgrade request needs, owned.
struct WsRequest {
    path: String,
    host: String,
    headers: Vec<(String, String)>,
    max_early_data: usize,
    early_data_header_name: Option<String>,
}

type Upgrade = Pin<Box<dyn Future<Output = io::Result<(AnyStream, usize)>> + Send>>;

enum Lazy {
    /// TCP and TLS are up; the upgrade request waits for the first write
    Waiting(AnyStream, WsRequest),
    /// the upgrade is on its way, carrying this many bytes of the first write
    Upgrading(Upgrade, Arc<WsOutputWake>),
    Open(AnyStream),
    Failed,
}

/// A ws connection with early data, opened the way both references open it:
/// the upgrade request goes out with the first write and carries it when it
/// fits in the early data budget.
/// The protocol head waits for the first payload above this, and for a
/// destination that talks first it carries the head alone once the wait is
/// over. TCP and TLS are connected up front, as sing-box does, so a dead
/// server still fails the dial rather than the first write.
struct LazyWs {
    state: Lazy,
    /// a read that arrived before the upgrade
    reader: Option<std::task::Waker>,
}

impl LazyWs {
    fn new(stream: AnyStream, request: WsRequest) -> Self {
        Self {
            state: Lazy::Waiting(stream, request),
            reader: None,
        }
    }

    /// Drive the upgrade in flight; ready once the connection is open.
    fn poll_upgrade(&mut self, cx: &mut Context<'_>, reading: bool) -> Poll<io::Result<()>> {
        let Lazy::Upgrading(upgrade, wake) = &mut self.state else {
            return Poll::Ready(Ok(()));
        };
        if reading {
            wake.set_reader(cx.waker());
        } else {
            wake.set_writer(Some(cx.waker()));
        }
        let waker = Waker::from(Arc::clone(wake));
        let result = ready!(upgrade.as_mut().poll(&mut Context::from_waker(&waker)));
        wake.wake_by_ref();
        match result {
            Ok((stream, _)) => {
                self.state = Lazy::Open(stream);
                Poll::Ready(Ok(()))
            }
            Err(error) => {
                self.state = Lazy::Failed;
                Poll::Ready(Err(error))
            }
        }
    }

    fn failed() -> io::Error {
        io::Error::new(io::ErrorKind::BrokenPipe, "ws upgrade failed")
    }
}

impl AsyncRead for LazyWs {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_upgrade(cx, true))?;
        match &mut this.state {
            Lazy::Open(stream) => Pin::new(stream).poll_read(cx, buf),
            Lazy::Failed => Poll::Ready(Err(Self::failed())),
            // nothing comes back before the request went out
            _ => {
                this.reader = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

impl AsyncWrite for LazyWs {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Lazy::Waiting(..) = this.state {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let Lazy::Waiting(stream, request) = std::mem::replace(&mut this.state, Lazy::Failed)
            else {
                unreachable!()
            };
            // Trojan servers can reject a split initial request. If the
            // write exceeds the budget, send it in a normal frame instead.
            let early = if buf.len() <= request.max_early_data {
                buf.to_vec()
            } else {
                Vec::new()
            };
            let carried = early.len();
            let upgrade: Upgrade = Box::pin(async move {
                let early_data = EarlyData {
                    max: request.max_early_data,
                    header_name: request.early_data_header_name.as_deref(),
                };
                ws_handshake(
                    stream,
                    &request.path,
                    &request.host,
                    &request.headers,
                    &early,
                    early_data,
                )
                .await
            });
            this.state = Lazy::Upgrading(upgrade, Arc::default());
            // A reader parked before the first write can now drive the upgrade.
            if let Some(reader) = this.reader.take() {
                reader.wake();
            }
            if carried != 0 {
                // The upgrade owns the complete first payload. Start it now,
                // then surface a delayed refusal on the next I/O operation.
                match this.poll_upgrade(cx, false) {
                    Poll::Ready(result) => result?,
                    Poll::Pending => {
                        if let Lazy::Upgrading(_, wake) = &this.state {
                            wake.set_writer(None);
                        }
                    }
                }
                return Poll::Ready(Ok(carried));
            }
        }
        ready!(this.poll_upgrade(cx, false))?;
        match &mut this.state {
            Lazy::Open(stream) => Pin::new(stream).poll_write(cx, buf),
            _ => Poll::Ready(Err(Self::failed())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_upgrade(cx, false))?;
        match &mut this.state {
            Lazy::Open(stream) => Pin::new(stream).poll_flush(cx),
            Lazy::Waiting(..) => Poll::Ready(Ok(())),
            _ => Poll::Ready(Err(Self::failed())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_upgrade(cx, false))?;
        match &mut this.state {
            Lazy::Open(stream) => Pin::new(stream).poll_shutdown(cx),
            // closed before any write: no upgrade request at all, as with
            // both references
            Lazy::Waiting(stream, _) => Pin::new(stream).poll_shutdown(cx),
            _ => Poll::Ready(Ok(())),
        }
    }
}

async fn httpupgrade_handshake(
    mut stream: AnyStream,
    path: &str,
    host: &str,
    headers: &[(String, String)],
) -> io::Result<AnyStream> {
    // Xray's dialer writes this request through Go's `net/http`, which puts
    // `Host` and `User-Agent` first and the rest in name order. Keep a
    // configured websocket key, but do not generate one: sing-box rejects
    // HTTPUpgrade requests carrying a nonempty key as real WebSocket
    // requests, while Xray accepts HTTPUpgrade without a key too.
    let browser = browser::defaults(configured_ua(headers), browser::Variant::Ws);
    let mut set: Vec<(&str, &str)> = Vec::with_capacity(headers.len() + 16);
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("host") {
            continue;
        }
        if browser.replaces(name)
            || (browser.drop_configured_ua && name.eq_ignore_ascii_case("user-agent"))
        {
            continue;
        }
        set.push((name, value));
    }
    for (name, value) in &browser.force {
        set.push((browser::h1_name(name), value));
    }
    for (name, value) in &browser.fill {
        if !has_header(headers, name) {
            set.push((browser::h1_name(name), value));
        }
    }
    set.retain(|(name, _)| {
        !name.eq_ignore_ascii_case("connection") && !name.eq_ignore_ascii_case("upgrade")
    });
    set.push(("Connection", "Upgrade"));
    set.push(("Upgrade", "websocket"));
    if !has_header(headers, "sec-websocket-version") {
        set.push(("Sec-WebSocket-Version", "13"));
    }
    set.sort_by(|(left, _), (right, _)| left.as_bytes().cmp(right.as_bytes()));
    let mut request = String::with_capacity(620 + path.len() + host.len() + headers.len() * 48);
    request.push_str("GET ");
    request.push_str(path);
    request.push_str(" HTTP/1.1\r\nHost: ");
    request.push_str(host);
    request.push_str("\r\n");
    // `User-Agent` leaves the name order and goes right behind `Host`, as
    // `Request.write` sends it.
    if let Some((name, value)) = set
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
    {
        push_header(&mut request, name, value);
    }
    for (name, value) in &set {
        if name.eq_ignore_ascii_case("user-agent") {
            continue;
        }
        push_header(&mut request, name, value);
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    let response = read_response_head(&mut stream).await?;
    let status = response.lines().next().unwrap_or_default();
    if !status.contains(" 101 ") {
        return Err(io::Error::other(format!(
            "httpupgrade handshake failed: {status}"
        )));
    }
    // The reference's net/http hijack race needs a brief pause on loopback
    // so the server finishes hijacking before the first VLESS byte lands.
    // 1 ms clears the hijack window while staying well under the connect_ms
    // threshold (1.5x + 2 ms).
    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    Ok(stream)
}

/// RFC 6455 websocket carrying the protocol bytes as binary messages; frames
/// are concatenated into a byte stream in each direction.
///
/// Reading stages frame headers and control payloads. Data frames stream into
/// the caller's buffer, where masked bytes are unmasked in place. Writing builds
/// a frame in one reusable buffer and masks it word by word.
pub(crate) struct WsStream {
    inner: AnyStream,
    /// bytes off the wire not consumed yet: `rbuf[rpos..]`, its length being the
    /// filled part. Grows beyond a header only for control frames. While the
    /// socket has nothing to read, an empty buffer goes back to [`WS_READ_POOL`].
    rbuf: Vec<u8>,
    rpos: usize,
    /// payload of the data frame being handed out that is still to come, its
    /// masking key and how far into the payload the key has rotated
    left: usize,
    mask: Option<[u8; 4]>,
    mask_at: usize,
    eof: bool,
    /// Payload of a ping awaiting a pong reply.
    pong: Option<Vec<u8>>,
    /// A staged or written pong needs to be flushed through the transport.
    pong_flush: bool,
    /// The app writer may have registered before a read starts pong I/O.
    waiting_writer: Option<Waker>,
    pong_wake: Option<Arc<WsOutputWake>>,
    /// Whole frames waiting to go out (data, pongs, close), and how much of
    /// them is written. Frames are only ever appended whole. Parked in
    /// [`WS_WRITE_POOL`] with the read buffer when it is empty.
    wbuf: Vec<u8>,
    wpos: usize,
    /// A close frame is queued, or a failed write made the stream unusable.
    write_closed: bool,
    /// A client masks what it sends and a server does not (RFC 6455 5.3), so one
    /// codec serves both ends with this single bit between them. Reading needs no
    /// such flag: a frame says for itself whether it is masked.
    mask_out: bool,
}

/// A split reader and writer can drive the same output while sending a pong.
/// The transport may remember only its last write waker, so that waker must
/// wake both halves while their output work overlaps.
#[derive(Default)]
struct WsOutputWake(Mutex<[Option<Waker>; 2]>);

impl WsOutputWake {
    fn set_reader(&self, reader: &Waker) {
        self.0.lock().unwrap_or_else(|e| e.into_inner())[0] = Some(reader.clone());
    }

    fn register_reader(&self, reader: &Waker, writer: Option<&Waker>) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = [Some(reader.clone()), writer.cloned()];
    }

    fn set_writer(&self, writer: Option<&Waker>) {
        self.0.lock().unwrap_or_else(|e| e.into_inner())[1] = writer.cloned();
    }

    fn finish_reader(&self, notify_writer: bool) {
        let writer = {
            let mut waiters = self.0.lock().unwrap_or_else(|e| e.into_inner());
            waiters[0] = None;
            if notify_writer {
                waiters[1].take()
            } else {
                None
            }
        };
        if let Some(writer) = writer {
            writer.wake();
        }
    }
}

impl Wake for WsOutputWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let waiters = std::mem::take(&mut *self.0.lock().unwrap_or_else(|e| e.into_inner()));
        for waker in waiters.into_iter().flatten() {
            waker.wake();
        }
    }
}

/// The buffers of a stream that ends go back the way the parking path hands
/// them back: a connection that stops reading still holds what it read into,
/// and that is the last chance to keep the allocation.
impl Drop for WsStream {
    fn drop(&mut self) {
        WS_READ_POOL.give(std::mem::take(&mut self.rbuf));
        WS_WRITE_POOL.give(std::mem::take(&mut self.wbuf));
    }
}

/// Buffers of websocket streams that wait for their socket, as in the TLS stack.
static WS_READ_POOL: crate::bufpool::Pool = crate::bufpool::Pool::new();
static WS_WRITE_POOL: crate::bufpool::Pool = crate::bufpool::Pool::new();

/// Enough for any frame header, and no more: the biggest one is a 14-byte extended
/// length. A read at a frame boundary asks for just this, so the payload is never
/// staged on its way to a caller that would only copy it straight out again.
const HEAD_PROBE: usize = 16;

/// A frame header parsed out of the buffer.
struct FrameHead {
    opcode: u8,
    len: usize,
    mask: Option<[u8; 4]>,
    /// header bytes in the buffer
    size: usize,
}

fn parse_head(bytes: &[u8]) -> io::Result<Option<FrameHead>> {
    if bytes.len() < 2 {
        return Ok(None);
    }
    let opcode = bytes[0] & 0x0F;
    let masked = bytes[1] & 0x80 != 0;
    let small = usize::from(bytes[1] & 0x7F);
    let ext = match small {
        126 => 2,
        127 => 8,
        _ => 0,
    };
    let size = 2 + ext + if masked { 4 } else { 0 };
    if bytes.len() < size {
        return Ok(None);
    }
    let len = match ext {
        2 => usize::from(u16::from_be_bytes([bytes[2], bytes[3]])),
        8 => usize::try_from(u64::from_be_bytes(
            bytes[2..10].try_into().expect("8 bytes"),
        ))
        .map_err(|_| io::Error::other("ws: frame too large"))?,
        _ => small,
    };
    let mask = masked.then(|| bytes[2 + ext..2 + ext + 4].try_into().expect("4 bytes"));
    Ok(Some(FrameHead {
        opcode,
        len,
        mask,
        size,
    }))
}

/// XOR `buf` with the masking key, `at` bytes into the payload. Eight bytes at
/// a time: a byte loop with a modulo is what made masking the hot spot.
fn xor_mask(buf: &mut [u8], mut mask: [u8; 4], at: usize) {
    mask.rotate_left(at % 4);
    let word = u32::from_ne_bytes(mask);
    let wide = u64::from(word) | (u64::from(word) << 32);
    let (words, rest) = buf.as_chunks_mut::<8>();
    for word in words {
        *word = (u64::from_ne_bytes(*word) ^ wide).to_ne_bytes();
    }
    for (i, byte) in rest.iter_mut().enumerate() {
        *byte ^= mask[i % 4];
    }
}

impl WsStream {
    /// The client end: what it sends is masked, as RFC 6455 §5.3 requires.
    pub(crate) fn new(inner: AnyStream) -> Self {
        Self::with_masking(inner, true)
    }

    /// The server end: same codec, no mask on the way out. Frames coming *in* are
    /// masked either way, and the reader has always known how to unmask them, so
    /// one codec serves both directions and the handshake is the only difference.
    #[cfg(any(feature = "server-inbounds", test))]
    pub(crate) fn server(inner: AnyStream) -> Self {
        Self::with_masking(inner, false)
    }

    fn with_masking(inner: AnyStream, mask_out: bool) -> Self {
        Self {
            mask_out,
            inner,
            rbuf: Vec::new(),
            rpos: 0,
            left: 0,
            mask: None,
            mask_at: 0,
            eof: false,
            pong: None,
            pong_flush: false,
            waiting_writer: None,
            pong_wake: None,
            wbuf: Vec::new(),
            wpos: 0,
            write_closed: false,
        }
    }

    /// Read more of the wire into the buffer; `false` on a clean end.
    fn poll_more(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        if self.rbuf.capacity() == 0 {
            self.rbuf = WS_READ_POOL.take();
        }
        if self.rbuf.len() == self.rbuf.capacity() {
            if self.rpos > 0 {
                let end = self.rbuf.len();
                self.rbuf.copy_within(self.rpos..end, 0);
                self.rbuf.truncate(end - self.rpos);
                self.rpos = 0;
            }
            if self.rbuf.len() == self.rbuf.capacity() {
                self.rbuf.reserve(HEAD_PROBE);
            }
        }
        let have = self.rbuf.len();
        // At a frame boundary probe just the head even if an earlier control
        // frame grew this buffer.
        let room = if have == 0 {
            HEAD_PROBE.min(self.rbuf.capacity())
        } else {
            self.rbuf.capacity() - have
        };
        let mut read = ReadBuf::uninit(&mut self.rbuf.spare_capacity_mut()[..room]);
        ready!(Pin::new(&mut self.inner).poll_read(cx, &mut read))?;
        let got = read.filled().len();
        if got == 0 {
            return Poll::Ready(Ok(false));
        }
        // SAFETY: the reader initialised exactly `got` bytes of the spare
        // capacity, starting at `have`.
        unsafe { self.rbuf.set_len(have + got) };
        Poll::Ready(Ok(true))
    }

    /// While the socket has nothing to read, hand back the buffers that hold
    /// nothing: no frame head or masked payload staged, no frame queued.
    fn park_buffers(&mut self) {
        if self.rpos == self.rbuf.len() {
            WS_READ_POOL.give(std::mem::take(&mut self.rbuf));
            self.rpos = 0;
        }
        if self.wbuf.is_empty() {
            WS_WRITE_POOL.give(std::mem::take(&mut self.wbuf));
        }
    }

    /// Drain the queued frames into the socket.
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.wpos < self.wbuf.len() {
            let written = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.wbuf[self.wpos..]));
            let result = match written {
                Ok(0) => Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "ws: frame write stalled",
                )),
                result => result,
            };
            match result {
                Ok(n) => self.wpos += n,
                Err(error) => return self.fail_write(error),
            }
        }
        self.wbuf.clear();
        self.wpos = 0;
        Poll::Ready(Ok(()))
    }

    fn fail_write(&mut self, error: io::Error) -> Poll<io::Result<()>> {
        self.write_closed = true;
        self.pong = None;
        self.pong_flush = false;
        self.wbuf.clear();
        self.wpos = 0;
        Poll::Ready(Err(error))
    }

    fn has_pending_pong(&self) -> bool {
        self.pong.is_some() || self.pong_flush
    }

    fn poll_pong(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        if let Some(payload) = self.pong.take() {
            self.push_frame(OP_PONG, &payload);
            self.pong_flush = true;
            ready!(self.poll_drain(cx))?;
        }
        if let Err(error) = ready!(Pin::new(&mut self.inner).poll_flush(cx)) {
            return self.fail_write(error);
        }
        self.pong_flush = false;
        Poll::Ready(Ok(()))
    }

    fn poll_read_pong(&mut self, cx: &mut Context<'_>) {
        let wake = Arc::clone(self.pong_wake.get_or_insert_with(Default::default));
        wake.register_reader(cx.waker(), self.waiting_writer.as_ref());
        let waker = Waker::from(Arc::clone(&wake));
        // A blocked reply must not stall application reads. An output error
        // closes the write side, while already received data remains readable.
        if self.poll_pong(&mut Context::from_waker(&waker)).is_ready() {
            self.waiting_writer = None;
            wake.finish_reader(true);
        }
    }

    fn poll_write_output<T>(
        &mut self,
        cx: &mut Context<'_>,
        operation: impl FnOnce(&mut Self, &mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let shared = if self.has_pending_pong() {
            self.pong_wake.clone()
        } else {
            None
        };
        let result = if let Some(wake) = &shared {
            wake.set_writer(Some(cx.waker()));
            let waker = Waker::from(Arc::clone(wake));
            let result = operation(self, &mut Context::from_waker(&waker));
            if !self.has_pending_pong() {
                wake.finish_reader(false);
            }
            result
        } else {
            operation(self, cx)
        };
        if result.is_pending() {
            self.waiting_writer = Some(cx.waker().clone());
        } else if (self.waiting_writer.take().is_some() || shared.is_some())
            && let Some(wake) = &self.pong_wake
        {
            wake.set_writer(None);
        }
        result
    }

    /// Append one whole frame to the write queue, masked unless this is the
    /// server end.
    fn push_frame(&mut self, opcode: u8, payload: &[u8]) {
        let mut mask = [0u8; 4];
        if self.mask_out {
            let _ = random_bytes(&mut mask);
        }
        let len = payload.len();
        if self.wbuf.capacity() == 0 {
            self.wbuf = WS_WRITE_POOL.take();
        }
        self.wbuf.reserve(14 + len);
        self.wbuf.push(0x80 | opcode);
        let masked_bit = if self.mask_out { 0x80 } else { 0 };
        if len < 126 {
            self.wbuf.push(masked_bit | len as u8);
        } else if len <= usize::from(u16::MAX) {
            self.wbuf.push(masked_bit | 126);
            self.wbuf.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            self.wbuf.push(masked_bit | 127);
            self.wbuf.extend_from_slice(&(len as u64).to_be_bytes());
        }
        if self.mask_out {
            self.wbuf.extend_from_slice(&mask);
            let from = self.wbuf.len();
            self.wbuf.extend_from_slice(payload);
            xor_mask(&mut self.wbuf[from..], mask, 0);
        } else {
            self.wbuf.extend_from_slice(payload);
        }
    }
}

impl AsyncRead for WsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = &mut *self;
        let polled = me.poll_read_frames(cx, out);
        if !me.write_closed && me.has_pending_pong() && !matches!(polled, Poll::Ready(Err(_))) {
            me.poll_read_pong(cx);
        }
        if polled.is_pending() {
            me.park_buffers();
        }
        polled
    }
}

impl WsStream {
    fn poll_read_frames(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self;
        loop {
            if me.eof || out.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            let avail = me.rbuf.len() - me.rpos;
            if me.left > 0 {
                if avail > 0 {
                    let n = avail.min(me.left).min(out.remaining());
                    let chunk = &mut me.rbuf[me.rpos..me.rpos + n];
                    if let Some(mask) = me.mask {
                        xor_mask(chunk, mask, me.mask_at);
                        me.mask_at += n;
                    }
                    out.put_slice(chunk);
                    me.rpos += n;
                    me.left -= n;
                    return Poll::Ready(Ok(()));
                }
                // The rest of this frame can be read directly, including
                // masked payloads whose key continues across socket reads.
                let n = me.left.min(out.remaining());
                let mut direct = ReadBuf::new(out.initialize_unfilled_to(n));
                ready!(Pin::new(&mut me.inner).poll_read(cx, &mut direct))?;
                let got = direct.filled().len();
                if got == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "ws: payload ended mid-frame",
                    )));
                }
                if let Some(mask) = me.mask {
                    xor_mask(direct.filled_mut(), mask, me.mask_at);
                    me.mask_at += got;
                }
                me.left -= got;
                out.advance(got);
                return Poll::Ready(Ok(()));
            } else if let Some(head) = parse_head(&me.rbuf[me.rpos..])? {
                let is_control = head.opcode >= 0x8;
                if is_control {
                    // a control payload is at most 125 bytes: take it whole
                    if head.len > 125 {
                        return Poll::Ready(Err(io::Error::other("ws: oversized control frame")));
                    }
                    if avail >= head.size + head.len {
                        let start = me.rpos + head.size;
                        let mut payload = me.rbuf[start..start + head.len].to_vec();
                        if let Some(mask) = head.mask {
                            xor_mask(&mut payload, mask, 0);
                        }
                        me.rpos = start + head.len;
                        match head.opcode {
                            OP_CLOSE => me.eof = true,
                            OP_PING if !me.write_closed => me.pong = Some(payload),
                            _ => {}
                        }
                        continue;
                    }
                } else {
                    me.rpos += head.size;
                    me.left = head.len;
                    me.mask = head.mask;
                    me.mask_at = 0;
                    continue;
                }
            }
            match ready!(me.poll_more(cx))? {
                true => {}
                false if me.rbuf.len() == me.rpos && me.left == 0 => {
                    me.eof = true;
                    return Poll::Ready(Ok(()));
                }
                false => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "ws: connection closed mid-frame",
                    )));
                }
            }
        }
    }
}

impl AsyncWrite for WsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().poll_write_output(cx, |me, cx| {
            if me.has_pending_pong() {
                ready!(me.poll_pong(cx))?;
            } else {
                ready!(me.poll_drain(cx))?;
            }
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            if me.write_closed {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }

            // Accept at most one frame. Once it is owned by the queue, report
            // this call's bytes even if the transport has to finish it later.
            let take = buf.len().min(65535);
            me.push_frame(OP_BINARY, &buf[..take]);
            if let Poll::Ready(Err(error)) = me.poll_drain(cx) {
                return Poll::Ready(Err(error));
            }
            Poll::Ready(Ok(take))
        })
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_write_output(cx, |me, cx| {
            if me.has_pending_pong() {
                return me.poll_pong(cx);
            }
            ready!(me.poll_drain(cx))?;
            Pin::new(&mut me.inner).poll_flush(cx)
        })
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_write_output(cx, |me, cx| {
            if !me.write_closed {
                me.write_closed = true;
                me.pong = None;
                me.pong_flush = false;
                me.push_frame(OP_CLOSE, &[]);
            }
            ready!(me.poll_drain(cx))?;
            Pin::new(&mut me.inner).poll_shutdown(cx)
        })
    }
}
