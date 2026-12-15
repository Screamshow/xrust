//! Minimal HTTP/1.1 client for the runtime's own fetches: remote rule-sets,
//! provider updates and the clash-api UI download. It dials through the router
//! so a `detour` (or the deprecated `download_detour`) reaches the same
//! outbounds as user traffic.
//!
//! Scope: HTTP/1.1 with `content-length`/chunked bodies and redirect
//! following. HTTP/2 is not negotiated — the reference also falls back to
//! HTTP/1.1 for these fetches unless an `h2` ALPN is forced.

use std::io;
use std::time::Duration;

use base64::Engine as _;
use core_config::probe_url::ProbeUrl;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

use crate::inbound::AnyStream;
use crate::outbound::transport::browser;
use crate::route::Target;
use crate::tls_client::TlsOptions;

/// Reference `defaultHTTPTimeout` + `rule-set` fetch budget.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const IO_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_REDIRECTS: usize = 10;
const MAX_BODY: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        let name = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    pub secure: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl Url {
    pub fn parse(raw: &str) -> io::Result<Self> {
        let (scheme, rest) = raw
            .split_once("://")
            .ok_or_else(|| io::Error::other("invalid URL"))?;
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let stripped;
        let raw = if let Some((_, authority)) = rest[..end].rsplit_once('@') {
            stripped = format!("{scheme}://{authority}{}", &rest[end..]);
            &stripped
        } else {
            raw
        };
        ProbeUrl::parse(raw)
            .map(Self::from_probe_url)
            .ok_or_else(|| io::Error::other("invalid HTTP URL"))
    }

    fn from_probe_url(parsed: ProbeUrl) -> Self {
        Self {
            secure: parsed.tls,
            host: parsed.host,
            port: parsed.port,
            path: parsed.path,
        }
    }

    pub fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == if self.secure { 443 } else { 80 } {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    fn same_origin(&self, other: &Self) -> bool {
        self.secure == other.secure
            && self.port == other.port
            && self.host.eq_ignore_ascii_case(&other.host)
    }

    /// Resolve a `Location` header against this URL.
    pub fn join(&self, location: &str) -> io::Result<Url> {
        if location.contains("://") {
            return Url::parse(location);
        }
        let base = self.scheme();
        if let Some(rest) = location.strip_prefix("//") {
            return Url::parse(&format!("{base}://{rest}"));
        }
        Url::parse(&self.resolve_relative(location))
    }

    fn scheme(&self) -> &str {
        if self.secure { "https" } else { "http" }
    }

    fn resolve_relative(&self, location: &str) -> String {
        let origin = format!("{}://{}", self.scheme(), self.authority());
        if location.starts_with('/') {
            return format!("{origin}{location}");
        }
        if location.starts_with(['?', '#']) || location.is_empty() {
            let path = if location.starts_with('?') {
                self.path.split('?').next().unwrap_or("/")
            } else {
                &self.path
            };
            return format!("{origin}{path}{location}");
        }
        let base_path = self.path.split('?').next().unwrap_or("/");
        let directory = match base_path.rfind('/') {
            Some(at) => &base_path[..=at],
            None => "/",
        };
        format!("{origin}{directory}{location}")
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct XrayProbeUrl {
    pub(crate) destination: Url,
    authorization: Option<String>,
}

impl XrayProbeUrl {
    pub(crate) fn parse(raw: &str) -> io::Result<Self> {
        let (destination, credentials) = ProbeUrl::parse_with_userinfo(raw)
            .ok_or_else(|| io::Error::other("invalid HTTP probe URL"))?;
        Ok(Self {
            destination: Url::from_probe_url(destination),
            authorization: credentials
                .map(|value| base64::engine::general_purpose::STANDARD.encode(value)),
        })
    }

    pub(crate) fn join(&self, location: &str) -> io::Result<Self> {
        if let Some(rest) = location.strip_prefix("//") {
            return Self::parse(&format!("{}://{rest}", self.destination.scheme()));
        }
        if location.split_once(':').is_some_and(|(scheme, _)| {
            let mut bytes = scheme.bytes();
            bytes.next().is_some_and(|byte| byte.is_ascii_alphabetic())
                && bytes.all(|byte| byte.is_ascii_alphanumeric() || b"+-.".contains(&byte))
        }) {
            return Self::parse(location);
        }
        // A relative reference inherits the URL's userinfo in Go. A redirect
        // with its own authority carries only credentials explicitly supplied
        // in that new URL.
        let mut next = Self::parse(&self.destination.resolve_relative(location))?;
        if next.destination.same_origin(&self.destination) {
            next.authorization.clone_from(&self.authorization);
        }
        Ok(next)
    }
}

/// `option.HTTPClientOptions`, reduced to the fields the fetches honour.
#[derive(Debug, Clone, Default)]
pub struct HttpClient {
    /// Outbound tag the request is dialed through (`None` = router default).
    pub detour: Option<String>,
    pub tls: Option<std::sync::Arc<TlsOptions>>,
    pub headers: Vec<(String, String)>,
}

impl HttpClient {
    pub fn from_config(obj: Option<&Value>, at: &str) -> anyhow::Result<Self> {
        let Some(obj) = obj.and_then(Value::as_object) else {
            return Ok(Self::default());
        };
        let detour = obj
            .get("detour")
            .and_then(Value::as_str)
            .filter(|tag| !tag.is_empty())
            .map(str::to_string);
        let tls = match obj.get("tls").and_then(Value::as_object) {
            Some(tls) => {
                // reuse the outbound TLS parser: only `tls` matters here
                let mut wrapper = serde_json::Map::new();
                wrapper.insert("tls".into(), Value::Object(tls.clone()));
                let server = obj
                    .get("server_name")
                    .and_then(Value::as_str)
                    .unwrap_or("localhost");
                TlsOptions::from_outbound(&wrapper, server, at)?.map(std::sync::Arc::new)
            }
            None => None,
        };
        let headers = obj
            .get("headers")
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .filter_map(|entry| {
                        let pair = entry.as_object()?;
                        let key = pair.get("key")?.as_str()?.to_string();
                        let value = pair.get("value")?.as_str()?.to_string();
                        Some((key, value))
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(Self {
            detour,
            tls,
            headers,
        })
    }

    /// `GET url` with redirects followed; the response body is bounded.
    pub async fn get(
        &self,
        router: &crate::route::Router,
        url: &str,
        extra_headers: &[(String, String)],
    ) -> io::Result<Response> {
        self.get_with_budget(router, url, extra_headers, CONNECT_TIMEOUT + IO_TIMEOUT)
            .await
    }

    async fn get_with_budget(
        &self,
        router: &crate::route::Router,
        url: &str,
        extra_headers: &[(String, String)],
        budget: Duration,
    ) -> io::Result<Response> {
        let deadline = tokio::time::Instant::now() + budget;
        let mut current = Url::parse(url)?;
        let mut forward_headers = true;
        let generation = router.generation();
        for _ in 0..=MAX_REDIRECTS {
            let response = tokio::time::timeout_at(
                deadline,
                generation.scope(self.request(
                    router,
                    &current,
                    extra_headers,
                    forward_headers,
                    MAX_BODY,
                )),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP request timed out"))??;
            match response.status {
                301 | 302 | 303 | 307 | 308 => {
                    let Some(location) = response.header("location") else {
                        return Ok(response);
                    };
                    let next = current.join(location)?;
                    forward_headers &= current.same_origin(&next);
                    current = next;
                }
                _ => return Ok(response),
            }
        }
        Err(io::Error::other(format!(
            "too many redirects fetching {url:?}"
        )))
    }

    async fn request(
        &self,
        router: &crate::route::Router,
        url: &Url,
        extra_headers: &[(String, String)],
        forward_headers: bool,
        body_limit: usize,
    ) -> io::Result<Response> {
        let host = url.host.clone();
        let target = Target::Domain(host, url.port);
        let conn = tokio::time::timeout(CONNECT_TIMEOUT, self.dial(router, &target))
            .await
            .map_err(|_| io::Error::other(format!("connect to {} timed out", url.authority())))??;

        self.request_on(
            router,
            url,
            conn,
            extra_headers,
            forward_headers,
            body_limit,
        )
        .await
    }

    pub(crate) async fn request_on(
        &self,
        router: &crate::route::Router,
        url: &Url,
        conn: AnyStream,
        extra_headers: &[(String, String)],
        forward_headers: bool,
        body_limit: usize,
    ) -> io::Result<Response> {
        let stream: AnyStream = if url.secure {
            match &self.tls {
                // an explicit `tls` block on the client is used as written
                Some(tls) => Box::new(tls.connect_stream(conn, &[b"http/1.1"]).await?),
                // Otherwise the server is verified (chain, name, validity)
                // against the embedded Mozilla roots plus the top-level
                // `certificate` option, like the URLTest probes. The detour
                // outbound only carries the bytes: its own TLS settings,
                // `insecure` included, do not apply to this server.
                None => {
                    let trust = router.inner().probe_tls.clone();
                    crate::tls_client::wrap_probe(conn, &url.host, &trust).await?
                }
            }
        } else {
            conn
        };

        let mut head = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: sing-box {}\r\nAccept: */*\r\n",
            url.path,
            url.authority(),
            env!("CARGO_PKG_VERSION")
        );
        if forward_headers {
            for (key, value) in self.headers.iter().chain(extra_headers) {
                head.push_str(&format!("{key}: {value}\r\n"));
            }
        }
        head.push_str("Connection: close\r\n\r\n");

        let mut stream = stream;
        tokio::time::timeout(IO_TIMEOUT, async {
            stream.write_all(head.as_bytes()).await?;
            stream.flush().await?;
            read_response_limited(&mut stream, body_limit).await
        })
        .await
        .map_err(|_| io::Error::other(format!("fetching {} timed out", url.path)))?
    }

    async fn dial(&self, router: &crate::route::Router, target: &Target) -> io::Result<AnyStream> {
        let conn = match &self.detour {
            Some(tag) => match router.index_of(tag) {
                Some(index) => router.connect_index(index, target).await,
                None => {
                    return Err(io::Error::other(format!(
                        "http client detour {tag:?} not found"
                    )));
                }
            },
            None => router.connect(target).await,
        }?;
        conn.into_plain()
    }
}

async fn read_response_head_bytes(
    stream: &mut AnyStream,
    mut buffer: Vec<u8>,
    find_boundary: impl Fn(&[u8]) -> Option<(usize, usize)>,
) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let mut chunk = [0u8; 8 * 1024];
    loop {
        if let Some((head_end, body_start)) = find_boundary(&buffer) {
            let body = buffer.split_off(body_start);
            buffer.truncate(head_end);
            return Ok((buffer, body));
        }
        if buffer.len() > 64 * 1024 {
            return Err(io::Error::other("response head too large"));
        }
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Err(io::Error::other("connection closed before response head"));
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

async fn read_response_head(
    stream: &mut AnyStream,
    buffer: Vec<u8>,
) -> io::Result<(Response, Vec<u8>)> {
    let (head, rest) = read_response_head_bytes(stream, buffer, |bytes| {
        find_head_end(bytes).map(|end| (end, end + 4))
    })
    .await?;
    let head = String::from_utf8_lossy(&head);
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| io::Error::other(format!("bad status line {status_line:?}")))?;
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((key, value)) = line.split_once(':') {
            headers.push((key.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    Ok((
        Response {
            status,
            headers,
            body: Vec::new(),
        },
        rest,
    ))
}

/// Read one response; the body, however it is framed, is bounded by `limit`.
async fn read_response_limited(stream: &mut AnyStream, limit: usize) -> io::Result<Response> {
    let (mut response, rest) = read_response_head(stream, Vec::with_capacity(8 * 1024)).await?;
    let status = response.status;
    let headers = &response.headers;
    let find = |name: &str| {
        headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    };
    let chunked = find("transfer-encoding")
        .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"));

    // 204 and 304 never carry a body (RFC 9110 §15.3.5, §15.4.5); a 304 may
    // still state the length of the representation it refers to.
    let body = if status == 204 || status == 304 {
        Vec::new()
    } else if chunked {
        decode_chunked_limited(rest, stream, limit).await?
    } else if let Some(length) = content_length(headers)? {
        // The declared size is checked before any more of the body is read,
        // so a peer cannot make us buffer past the limit, or wait for a body
        // that would be refused anyway.
        if length > limit {
            return Err(io::Error::other("response body too large"));
        }
        let mut body = rest;
        let mut chunk = [0u8; 8 * 1024];
        while body.len() < length {
            let read = stream.read(&mut chunk).await?;
            if read == 0 {
                return Err(io::Error::other(format!(
                    "truncated body: {} of {length} bytes",
                    body.len()
                )));
            }
            body.extend_from_slice(&chunk[..read]);
        }
        body.truncate(length);
        body
    } else {
        let mut body = rest;
        let mut chunk = [0u8; 8 * 1024];
        loop {
            if body.len() > limit {
                return Err(io::Error::other("response body too large"));
            }
            let read = stream.read(&mut chunk).await?;
            if read == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..read]);
        }
        body
    };
    if body.len() > limit {
        return Err(io::Error::other("response body too large"));
    }
    response.body = body;
    Ok(response)
}

#[derive(Clone, Copy)]
enum ProbeBody {
    Empty,
    Fixed(u64),
    Chunked,
    UntilClose,
}

fn xray_head_boundary(buffer: &[u8]) -> Option<(usize, usize)> {
    // Go's textproto reader accepts both CRLF and LF as line endings.
    for (end, pair) in buffer.windows(2).enumerate() {
        let body_start = match pair {
            b"\n\n" => end + 2,
            b"\n\r" if buffer.get(end + 2) == Some(&b'\n') => end + 3,
            _ => continue,
        };
        let head_end = if end > 0 && buffer[end - 1] == b'\r' {
            end - 1
        } else {
            end
        };
        return Some((head_end, body_start));
    }
    None
}

fn xray_response_head(head: &[u8], method: &str) -> io::Result<(Response, ProbeBody)> {
    let head = String::from_utf8_lossy(head);
    let mut lines = head
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line));
    let invalid_status = || io::Error::other("invalid HTTP probe status line");
    let (version, status) = lines
        .next()
        .and_then(|line| line.split_once(' '))
        .ok_or_else(invalid_status)?;
    let [
        b'H',
        b'T',
        b'T',
        b'P',
        b'/',
        major @ b'0'..=b'9',
        b'.',
        minor @ b'0'..=b'9',
    ] = version.as_bytes()
    else {
        return Err(invalid_status());
    };
    let status = status
        .trim_start_matches(' ')
        .split(' ')
        .next()
        .unwrap_or_default();
    let status: u16 = (status.len() == 3)
        .then(|| status.parse().ok())
        .flatten()
        .ok_or_else(invalid_status)?;

    let mut headers: Vec<(String, String)> = Vec::new();
    let invalid_header = || io::Error::other("invalid HTTP probe response header");
    for line in lines {
        if line.starts_with([' ', '\t']) {
            let (_, value) = headers.last_mut().ok_or_else(invalid_header)?;
            value.push(' ');
            value.push_str(xray_header_value(line)?);
            continue;
        }
        let (key, value) = line.split_once(':').ok_or_else(invalid_header)?;
        if key.is_empty()
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b" !#$%&'*+-.^`_|~".contains(&byte))
        {
            return Err(invalid_header());
        }
        headers.push((
            key.to_ascii_lowercase(),
            xray_header_value(value)?.to_owned(),
        ));
    }
    let version = (*major - b'0', *minor - b'0');
    let body = xray_body_kind(&headers, version, status, method)?;
    Ok((
        Response {
            status,
            headers,
            body: Vec::new(),
        },
        body,
    ))
}

fn xray_header_value(value: &str) -> io::Result<&str> {
    if value
        .bytes()
        .any(|byte| byte.is_ascii_control() && byte != b'\t')
    {
        return Err(io::Error::other("invalid HTTP probe response header"));
    }
    Ok(value.trim_matches([' ', '\t']))
}

fn xray_body_kind(
    headers: &[(String, String)],
    version: (u8, u8),
    status: u16,
    method: &str,
) -> io::Result<ProbeBody> {
    let values = |name| {
        headers
            .iter()
            .filter(move |(key, _)| key == name)
            .map(|(_, value)| value.trim_matches([' ', '\t']))
    };
    let mut transfer_encoding = values("transfer-encoding");
    let chunked = if (version >= (1, 1) || version == (0, 0))
        && let Some(encoding) = transfer_encoding.next()
    {
        if !encoding.eq_ignore_ascii_case("chunked") || transfer_encoding.next().is_some() {
            return Err(io::Error::other("invalid HTTP probe transfer encoding"));
        }
        true
    } else {
        false
    };
    let mut lengths = values("content-length");
    let length = lengths
        .next()
        .map(|value| {
            if lengths.any(|other| other != value) {
                return Err(io::Error::other("conflicting HTTP probe content lengths"));
            }
            if value.bytes().all(|byte| byte.is_ascii_digit())
                && let Ok(length) = value.parse::<i64>()
            {
                return Ok(length as u64);
            }
            Err(io::Error::other("invalid HTTP probe content length"))
        })
        .transpose()?;
    if chunked
        && values("trailer")
            .flat_map(|value| value.split(','))
            .any(|name| {
                let name = name.trim_matches([' ', '\t']);
                ["transfer-encoding", "trailer", "content-length"]
                    .iter()
                    .any(|key| name.eq_ignore_ascii_case(key))
            })
    {
        return Err(io::Error::other("invalid HTTP probe trailer declaration"));
    }
    // Validate framing even when net/http will not expose a body to callers.
    Ok(
        if method == "HEAD" || (100..200).contains(&status) || matches!(status, 204 | 304) {
            ProbeBody::Empty
        } else if chunked {
            ProbeBody::Chunked
        } else if let Some(length) = length {
            ProbeBody::Fixed(length)
        } else {
            ProbeBody::UntilClose
        },
    )
}

/// One Xray observatory request. Callers choose a tagged socket or a direct one
/// and, for the direct connectivity check, decide whether to follow a redirect.
pub(crate) async fn xray_probe(
    mut stream: AnyStream,
    url: &XrayProbeUrl,
    method: &str,
    read_body: bool,
    follow_redirect: bool,
) -> io::Result<Response> {
    use std::fmt::Write as _;

    let mut request = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\n",
        url.destination.path,
        url.destination.authority()
    );
    if let Some(authorization) = &url.authorization {
        let _ = write!(request, "Authorization: Basic {authorization}\r\n");
    }
    let headers = browser::defaults(None, browser::Variant::Navigation);
    for (name, value) in headers.force.into_iter().chain(headers.fill) {
        let _ = write!(request, "{}: {value}\r\n", browser::h1_name(name));
    }
    request.push_str("Connection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    let mut initial = Vec::with_capacity(1024);
    let response = loop {
        let (head, rest) =
            read_response_head_bytes(&mut stream, initial, xray_head_boundary).await?;
        let (response, body) = xray_response_head(&head, method)?;
        if (100..200).contains(&response.status) && response.status != 101 {
            initial = rest;
            continue;
        }
        if read_body
            && !matches!(body, ProbeBody::Empty | ProbeBody::Fixed(0))
            && !(follow_redirect && redirect_location(&response).is_some())
        {
            discard_body(rest, &mut stream, body).await?;
        }
        break response;
    };
    Ok(response)
}

/// Direct Xray connectivity checks may negotiate HTTP/2 through TLS ALPN.
pub(crate) async fn xray_connectivity_h2(
    stream: AnyStream,
    url: &XrayProbeUrl,
    method: &str,
    read_body: bool,
) -> io::Result<Response> {
    let destination = &url.destination;
    let invalid_request = || io::Error::other("invalid HTTP/2 connectivity probe request");
    let uri = http::Uri::builder()
        .scheme("https")
        .authority(destination.authority())
        .path_and_query(destination.path.as_str())
        .build()
        .map_err(|_| invalid_request())?;
    let mut request = http::Request::builder()
        .method(method)
        .uri(uri)
        .version(http::Version::HTTP_2);
    if let Some(authorization) = &url.authorization {
        let mut value = http::HeaderValue::from_str(&format!("Basic {authorization}"))
            .map_err(|_| invalid_request())?;
        value.set_sensitive(true);
        request = request.header(http::header::AUTHORIZATION, value);
    }
    let headers = browser::defaults(None, browser::Variant::Navigation);
    for (name, value) in headers.force.into_iter().chain(headers.fill) {
        request = request.header(name, value);
    }
    let request = request.body(()).map_err(|_| invalid_request())?;
    let (sender, connection) = h2::client::handshake(stream)
        .await
        .map_err(io::Error::other)?;
    let exchange = async {
        let mut sender = sender.ready().await.map_err(io::Error::other)?;
        let (reply, _) = sender
            .send_request(request, true)
            .map_err(io::Error::other)?;
        let (head, mut body) = reply.await.map_err(io::Error::other)?.into_parts();
        let response = Response {
            status: head.status.as_u16(),
            headers: head
                .headers
                .iter()
                .map(|(key, value)| {
                    (
                        key.as_str().to_owned(),
                        String::from_utf8_lossy(value.as_bytes()).into_owned(),
                    )
                })
                .collect(),
            body: Vec::new(),
        };
        if read_body
            && method != "HEAD"
            && !matches!(response.status, 204 | 304)
            && redirect_location(&response).is_none()
        {
            while let Some(data) = body.data().await {
                let data = data.map_err(io::Error::other)?;
                body.flow_control()
                    .release_capacity(data.len())
                    .map_err(io::Error::other)?;
            }
            body.trailers().await.map_err(io::Error::other)?;
        }
        Ok(response)
    };
    tokio::pin!(exchange);
    // Both futures belong to the probe's deadline. No background connection
    // task survives a timed-out probe or a completed response.
    tokio::select! {
        biased;
        result = &mut exchange => result,
        result = connection => {
            result.map_err(io::Error::other)?;
            exchange.await
        }
    }
}

pub(crate) fn redirect_location(response: &Response) -> Option<&str> {
    match response.status {
        301 | 302 | 303 | 307 | 308 => response
            .header("location")
            .filter(|value| !value.is_empty()),
        _ => None,
    }
}

async fn discard_body(initial: Vec<u8>, stream: &mut AnyStream, body: ProbeBody) -> io::Result<()> {
    let mut reader = BufReader::new(initial.as_slice().chain(stream));
    if matches!(body, ProbeBody::Chunked) {
        let mut line = Vec::new();
        loop {
            line.clear();
            (&mut reader)
                .take(MAX_CHUNK_LINE as u64 + 2)
                .read_until(b'\n', &mut line)
                .await?;
            let size = line
                .strip_suffix(b"\r\n")
                .and_then(parse_chunk_size)
                .ok_or_else(|| io::Error::other("invalid probe chunk size"))?;
            if size == 0 {
                // Consume trailers and wait for the real end of the body.
                loop {
                    line.clear();
                    (&mut reader)
                        .take(MAX_CHUNK_LINE as u64 + 2)
                        .read_until(b'\n', &mut line)
                        .await?;
                    if line == b"\r\n" {
                        return Ok(());
                    }
                    if !line.ends_with(b"\r\n") || !line.contains(&b':') {
                        return Err(io::Error::other("invalid probe chunk trailer"));
                    }
                }
            }
            discard_exact(&mut reader, size as u64).await?;
            let mut end = [0; 2];
            reader.read_exact(&mut end).await?;
            if end != *b"\r\n" {
                return Err(io::Error::other("invalid probe chunk terminator"));
            }
        }
    }
    match body {
        ProbeBody::Empty => Ok(()),
        ProbeBody::Fixed(size) => discard_exact(&mut reader, size).await,
        ProbeBody::UntilClose => tokio::io::copy(&mut reader, &mut tokio::io::sink())
            .await
            .map(|_| ()),
        ProbeBody::Chunked => unreachable!("chunked bodies are handled above"),
    }
}

async fn discard_exact(reader: impl tokio::io::AsyncRead + Unpin, size: u64) -> io::Result<()> {
    let read = tokio::io::copy(&mut reader.take(size), &mut tokio::io::sink()).await?;
    if read != size {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated probe body",
        ));
    }
    Ok(())
}

/// Longest chunk-size line accepted, extensions included.
const MAX_CHUNK_LINE: usize = 4 * 1024;

/// `Content-Length` (RFC 9112 §6.3): decimal digits only. Repeated values,
/// in one header as a list or in several headers, must all be the same.
/// `None` when the header is absent; an error when it is malformed or too
/// large for `usize`.
fn content_length(headers: &[(String, String)]) -> io::Result<Option<usize>> {
    let mut length = None;
    for (key, value) in headers {
        if key != "content-length" {
            continue;
        }
        for part in value.split(',') {
            let part = part.trim();
            let parsed = (!part.is_empty())
                .then_some(part)
                .filter(|p| p.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|p| p.parse::<usize>().ok());
            match (parsed, length) {
                (Some(n), None) => length = Some(n),
                (Some(n), Some(seen)) if n == seen => {}
                _ => return Err(io::Error::other(format!("bad content-length {value:?}"))),
            }
        }
    }
    Ok(length)
}

/// `transfer-encoding: chunked`: size line, data, CRLF, until a zero chunk.
/// The chunk sizes come from the peer, so every size is parsed strictly and
/// checked against what is left of `limit` before any of its data is read.
/// Release builds have no overflow checks and abort on panic: an unchecked
/// `start + size` here once let one response stop the whole process.
async fn decode_chunked_limited(
    initial: Vec<u8>,
    stream: &mut AnyStream,
    limit: usize,
) -> io::Result<Vec<u8>> {
    let too_large = || io::Error::other("response body too large");
    let mut buffer = initial;
    let mut body = Vec::new();
    let mut scratch = [0u8; 8 * 1024];
    loop {
        let (size, start) = loop {
            let Some(at) = find_crlf(&buffer) else {
                // A line of MAX_CHUNK_LINE bytes may already have its CR
                // buffered while the LF is still in flight; only a buffer
                // longer than that can no longer hold a line within the limit.
                if buffer.len() > MAX_CHUNK_LINE + 1 {
                    return Err(io::Error::other("chunk size line too long"));
                }
                let read = stream.read(&mut scratch).await?;
                if read == 0 {
                    return Err(io::Error::other("truncated chunked body"));
                }
                buffer.extend_from_slice(&scratch[..read]);
                continue;
            };
            if at > MAX_CHUNK_LINE {
                return Err(io::Error::other("chunk size line too long"));
            }
            let size = parse_chunk_size(&buffer[..at]).ok_or_else(|| {
                io::Error::other(format!(
                    "bad chunk size {:?}",
                    String::from_utf8_lossy(&buffer[..at])
                ))
            })?;
            break (size, at + 2);
        };
        if size == 0 {
            return Ok(body);
        }
        // the limit counts what is already in `body`
        if size > limit.saturating_sub(body.len()) {
            return Err(too_large());
        }
        let data_end = start.checked_add(size).ok_or_else(too_large)?;
        let needed = data_end.checked_add(2).ok_or_else(too_large)?;
        while buffer.len() < needed {
            let read = stream.read(&mut scratch).await?;
            if read == 0 {
                return Err(io::Error::other("truncated chunked body"));
            }
            buffer.extend_from_slice(&scratch[..read]);
        }
        if &buffer[data_end..needed] != b"\r\n" {
            return Err(io::Error::other("chunk data not followed by CRLF"));
        }
        body.extend_from_slice(&buffer[start..data_end]);
        buffer.drain(..needed);
    }
}

/// `chunk-size [ chunk-ext ]` (RFC 9112 §7.1): one or more hex digits, then
/// optional whitespace and extensions after `;`. A sign, a `0x` prefix or a
/// value that does not fit in `usize` is refused.
fn parse_chunk_size(line: &[u8]) -> Option<usize> {
    let end = line.iter().position(|&b| b == b';').unwrap_or(line.len());
    let digits = line[..end].trim_ascii();
    if digits.is_empty() {
        return None;
    }
    let mut size: usize = 0;
    for &b in digits {
        let digit = (b as char).to_digit(16)? as usize;
        size = size.checked_mul(16)?.checked_add(digit)?;
    }
    Some(size)
}

fn find_crlf(buffer: &[u8]) -> Option<usize> {
    buffer.windows(2).position(|window| window == b"\r\n")
}

fn find_head_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    const CRLF: &str = "\r\n";

    fn url(raw: &str) -> Url {
        Url::parse(raw).expect("url")
    }

    #[test]
    fn a_named_client_is_resolved_by_its_tag() {
        let root = serde_json::json!({
            "http_clients": [
                {"tag": "clash", "detour": "proxy", "headers": {"user-agent": "meta"}},
                {"tag": "plain"}
            ]
        });
        let registry = Registry::from_config(&root).expect("registry");
        let route = serde_json::Map::new();

        // an object is the client itself, a string names a registry entry
        assert_eq!(
            registry
                .resolve(Some(&serde_json::json!({"detour": "direct"})), "rs")
                .expect("object"),
            Some(serde_json::json!({"detour": "direct"}))
        );
        assert_eq!(
            registry
                .resolve(Some(&serde_json::json!("clash")), "rs")
                .expect("tag")
                .expect("entry")["detour"],
            serde_json::json!("proxy")
        );
        assert!(
            registry
                .resolve(Some(&serde_json::json!("nope")), "rs")
                .expect_err("unknown tag")
                .to_string()
                .contains("http client not found: nope")
        );

        // `route.default_http_client` is the one named for every other fetch
        assert!(
            registry
                .default_client(&route)
                .expect("no default")
                .is_none()
        );
        let with_default = serde_json::Map::from_iter([(
            "default_http_client".into(),
            serde_json::json!("plain"),
        )]);
        assert!(
            registry
                .default_client(&with_default)
                .expect("default")
                .expect("entry")["tag"]
                == "plain"
        );
    }

    #[test]
    fn url_parsing() {
        let parsed = url("https://example.com/a/b?c=d");
        assert!(parsed.secure);
        assert_eq!(parsed.host, "example.com");
        assert_eq!(parsed.port, 443);
        assert_eq!(parsed.path, "/a/b?c=d");
        assert_eq!(parsed.authority(), "example.com");
        assert_eq!(url("http://1.2.3.4:8080").port, 8080);
        assert_eq!(url("http://1.2.3.4:8080").authority(), "1.2.3.4:8080");
        assert_eq!(url("https://[::1]:8443/x").host, "::1");
        assert_eq!(url("https://host").path, "/");
        assert_eq!(url("https://[::1]:8443?q=v").authority(), "[::1]:8443");
        assert_eq!(url("https://h?q=v").path, "/?q=v");
        assert!(url("https://h/a").same_origin(&url("https://H:443/b")));
        assert!(!url("https://h/a").same_origin(&url("http://h/b")));
        assert!(!url("https://h/a").same_origin(&url("https://other/b")));
        assert!(Url::parse("ftp://host/x").is_err());
        assert!(Url::parse("host/x").is_err());
    }

    #[test]
    fn url_join() {
        let base = url("https://a.test/x/y?q=1");
        assert_eq!(base.join("/abs").unwrap().path, "/abs");
        assert_eq!(base.join("rel").unwrap().path, "/x/rel");
        assert_eq!(base.join("//b.test/z").unwrap().host, "b.test");
        assert_eq!(base.join("https://c.test/w").unwrap().host, "c.test");
    }

    #[test]
    fn client_config_parsing() {
        let value = serde_json::json!({
            "detour": "proxy",
            "headers": [{"key": "X-Test", "value": "1"}]
        });
        let client = HttpClient::from_config(Some(&value), "test").expect("client");
        assert_eq!(client.detour.as_deref(), Some("proxy"));
        assert_eq!(
            client.headers,
            vec![("X-Test".to_string(), "1".to_string())]
        );
        let insecure = serde_json::json!({"tls": {"enabled": true, "insecure": true}});
        let client = HttpClient::from_config(Some(&insecure), "test").expect("client");
        assert!(client.tls.is_some());
        let empty = HttpClient::from_config(None, "test").expect("client");
        assert!(empty.detour.is_none() && empty.tls.is_none());
    }

    #[test]
    fn chunked_body_decoding() {
        // 5 "hello", 6 " world", then the terminating zero chunk
        let data: Vec<u8> = ["5", "hello", "6", " world", "0", ""]
            .join(CRLF)
            .into_bytes();
        let mut buffer = data.clone();
        let mut body = Vec::new();
        for _ in 0..4 {
            let Some(at) = find_crlf(&buffer) else {
                panic!("no CRLF in {:?}", String::from_utf8_lossy(&buffer));
            };
            let line = String::from_utf8_lossy(&buffer[..at]).to_string();
            let size = usize::from_str_radix(line.trim(), 16).expect("size");
            if size == 0 {
                break;
            }
            let start = at + 2;
            let needed = start + size + 2;
            body.extend_from_slice(&buffer[start..start + size]);
            buffer.drain(..needed);
        }
        assert_eq!(body, b"hello world");
    }

    /// A stream that delivers `pieces` one write at a time, then either ends
    /// or, with `hold_open`, stays open so a decoder that waits for more data
    /// would hang instead of failing.
    fn piecewise(pieces: Vec<Vec<u8>>, hold_open: bool) -> AnyStream {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            for piece in pieces {
                if server.write_all(&piece).await.is_err() {
                    return;
                }
                let _ = server.flush().await;
                tokio::task::yield_now().await;
            }
            if hold_open {
                std::future::pending::<()>().await;
            }
        });
        Box::new(client)
    }

    async fn decode(pieces: &[&[u8]], limit: usize) -> io::Result<Vec<u8>> {
        decode_open(pieces, limit, false).await
    }

    async fn decode_open(pieces: &[&[u8]], limit: usize, hold_open: bool) -> io::Result<Vec<u8>> {
        let mut stream = piecewise(pieces.iter().map(|p| p.to_vec()).collect(), hold_open);
        tokio::time::timeout(
            Duration::from_secs(5),
            decode_chunked_limited(Vec::new(), &mut stream, limit),
        )
        .await
        .expect("the decoder must answer, not wait for more data")
    }

    fn error_text(result: io::Result<Vec<u8>>) -> String {
        result
            .expect_err("malformed body must be an error")
            .to_string()
    }

    #[tokio::test]
    async fn chunked_valid_bodies_decode() {
        // several chunks, an extension, uppercase hex, a trailer after the zero chunk
        let body =
            b"5\r\nhello\r\n6;name=value\r\n world\r\nA\r\n0123456789\r\n0\r\nX-T: 1\r\n\r\n";
        assert_eq!(
            decode(&[body], MAX_BODY).await.unwrap(),
            b"hello world0123456789"
        );
        // the same bytes arriving one at a time
        let bytes: Vec<&[u8]> = body.chunks(1).collect();
        assert_eq!(
            decode(&bytes, MAX_BODY).await.unwrap(),
            b"hello world0123456789"
        );
        // a body that is only the zero chunk
        assert_eq!(decode(&[b"0\r\n\r\n"], MAX_BODY).await.unwrap(), b"");
        // exactly at the limit is allowed
        assert_eq!(
            decode(&[b"5\r\nhello\r\n0\r\n\r\n"], 5).await.unwrap(),
            b"hello"
        );
        // data already read with the head is used first
        let mut stream = piecewise(vec![b"lo\r\n0\r\n\r\n".to_vec()], false);
        let decoded = decode_chunked_limited(b"5\r\nhel".to_vec(), &mut stream, MAX_BODY)
            .await
            .unwrap();
        assert_eq!(decoded, b"hello");
    }

    #[tokio::test]
    async fn chunked_huge_sizes_are_errors_not_panics() {
        // usize::MAX: `start + size + 2` used to overflow and panic
        let max = format!("{:x}\r\nabc", usize::MAX);
        let text = error_text(decode(&[max.as_bytes()], MAX_BODY).await);
        assert!(text.contains("too large"), "{text}");
        // one hex digit more than fits in usize
        let wider = format!("1{}\r\n", "0".repeat(usize::BITS as usize / 4));
        let text = error_text(decode(&[wider.as_bytes()], MAX_BODY).await);
        assert!(text.contains("bad chunk size"), "{text}");
        // over the limit: refused before any data is read or buffered,
        // even though the peer keeps the connection open
        let text = error_text(decode_open(&[b"5\r\n"], 4, true).await);
        assert!(text.contains("too large"), "{text}");
    }

    #[tokio::test]
    async fn chunked_total_over_the_limit_is_refused() {
        // each chunk fits, the sum does not; the second one is refused
        // before its data is read
        let text = error_text(decode_open(&[b"5\r\nhello\r\n6\r\n"], 10, true).await);
        assert!(text.contains("too large"), "{text}");
        let text =
            error_text(decode(&[b"5\r\nhello\r\n5\r\nworld\r\n1\r\n!\r\n0\r\n\r\n"], 10).await);
        assert!(text.contains("too large"), "{text}");
    }

    #[tokio::test]
    async fn chunked_truncated_bodies_are_errors() {
        for pieces in [
            &[&b""[..]][..],
            &[b"5"],
            &[b"5\r\nhel"],
            &[b"5\r\nhello"],
            &[b"5\r\nhello\r\n"],
        ] {
            let text = error_text(decode(pieces, MAX_BODY).await);
            assert!(text.contains("truncated"), "{pieces:?}: {text}");
        }
    }

    #[tokio::test]
    async fn chunked_malformed_sizes_are_errors() {
        for line in [&b"zz"[..], b"", b"+5", b"-1", b"0x5", b"5 5", b";ext"] {
            let mut body = line.to_vec();
            body.extend_from_slice(b"\r\nhello\r\n0\r\n\r\n");
            let text = error_text(decode(&[&body], MAX_BODY).await);
            assert!(text.contains("bad chunk size"), "{line:?}: {text}");
        }
        // data not followed by CRLF
        let text = error_text(decode(&[b"5\r\nhelloXY0\r\n\r\n"], MAX_BODY).await);
        assert!(text.contains("chunk data"), "{text}");
        // a size line that never ends
        let endless = vec![b'1'; 8 * 1024];
        let text = error_text(decode_open(&[&endless], MAX_BODY, true).await);
        assert!(text.contains("size line too long"), "{text}");
    }

    /// A size line of `len` bytes: "5;x=" padded with an extension value.
    fn size_line(len: usize) -> Vec<u8> {
        let mut line = b"5;x=".to_vec();
        line.resize(len, b'a');
        line
    }

    /// Decode `line` + CRLF + "hello" + the zero chunk. With `split`, the CR
    /// is already buffered (as if read with the response head) and the LF
    /// only arrives from the stream, so the line's end is seen in two reads.
    async fn decode_line(len: usize, split: bool) -> io::Result<Vec<u8>> {
        let mut initial = size_line(len);
        let rest: &[u8] = b"hello\r\n0\r\n\r\n";
        let mut pieces = Vec::new();
        if split {
            initial.push(b'\r');
            pieces.push(b"\n".to_vec());
        } else {
            initial.extend_from_slice(b"\r\n");
        }
        pieces.push(rest.to_vec());
        let mut stream = piecewise(pieces, true);
        tokio::time::timeout(
            Duration::from_secs(5),
            decode_chunked_limited(initial, &mut stream, MAX_BODY),
        )
        .await
        .expect("the decoder must answer, not wait for more data")
    }

    #[tokio::test]
    async fn chunk_size_line_limit_is_the_same_whole_or_split() {
        assert_eq!(MAX_CHUNK_LINE, 4096);
        for split in [false, true] {
            for len in [MAX_CHUNK_LINE - 1, MAX_CHUNK_LINE] {
                let decoded = decode_line(len, split)
                    .await
                    .unwrap_or_else(|e| panic!("len {len}, split {split}: {e}"));
                assert_eq!(decoded, b"hello", "len {len}, split {split}");
            }
            let text = error_text(decode_line(MAX_CHUNK_LINE + 1, split).await);
            assert!(text.contains("size line too long"), "split {split}: {text}");
        }
    }

    /// Read one response from `pieces` with a body limit of `limit`.
    async fn respond(pieces: &[&[u8]], limit: usize, hold_open: bool) -> io::Result<Response> {
        let mut stream = piecewise(pieces.iter().map(|p| p.to_vec()).collect(), hold_open);
        tokio::time::timeout(
            Duration::from_secs(5),
            read_response_limited(&mut stream, limit),
        )
        .await
        .expect("the reader must answer, not wait for more data")
    }

    fn with_length(value: &str, body: &str) -> Vec<u8> {
        format!("HTTP/1.1 200 OK\r\nContent-Length: {value}\r\n\r\n{body}").into_bytes()
    }

    fn response_error(result: io::Result<Response>) -> String {
        result.expect_err("must be an error").to_string()
    }

    // Content-Length tests come in three groups:
    // - valid responses: read the same before and after the SEC-07 fix;
    // - SEC-07: a declared length over MAX_BODY is refused from the header;
    // - deliberate changes that came with it: the limit boundary,
    //   malformed and repeated values, truncated bodies, 204/304.

    // --- valid responses -------------------------------------------------

    #[tokio::test]
    async fn content_length_valid_bodies_are_read() {
        // zero length: no body to wait for, even with the connection open
        let response = respond(&[&with_length("0", "")], MAX_BODY, true)
            .await
            .unwrap();
        assert_eq!(response.body, b"");
        // the whole body arrives with the head
        let response = respond(&[&with_length("5", "hello")], MAX_BODY, true)
            .await
            .unwrap();
        assert_eq!(response.body, b"hello");
        // part of the body arrives with the head, the rest in later reads
        let head = with_length("11", "hel");
        let response = respond(&[&head, b"lo", b" ", b"world"], MAX_BODY, true)
            .await
            .unwrap();
        assert_eq!(response.body, b"hello world");
        // the head itself split across reads, then the body byte by byte
        let mut pieces: Vec<&[u8]> = vec![b"HTTP/1.1 200 OK\r\nConte", b"nt-Length: 5\r\n\r\n"];
        pieces.extend(b"hello".chunks(1));
        let response = respond(&pieces, MAX_BODY, true).await.unwrap();
        assert_eq!(response.body, b"hello");
        // bytes past the declared length are not part of the body
        let response = respond(&[&with_length("5", "helloEXTRA")], MAX_BODY, false)
            .await
            .unwrap();
        assert_eq!(response.body, b"hello");
    }

    #[tokio::test]
    async fn content_length_at_the_limit_is_read() {
        let response = respond(&[&with_length("5", "hello")], 5, true)
            .await
            .unwrap();
        assert_eq!(response.body, b"hello");
    }

    // --- SEC-07 ----------------------------------------------------------

    #[tokio::test]
    async fn sec07_declared_length_over_max_body_is_refused_before_reading() {
        // The declared size alone is enough: the server keeps the connection
        // open and sends no body. Before the fix the client waited for the
        // body (and buffered whatever came) up to the declared length.
        let declared = (MAX_BODY + 1).to_string();
        let text = response_error(respond(&[&with_length(&declared, "")], MAX_BODY, true).await);
        assert!(text.contains("too large"), "{text}");
        let text = response_error(
            respond(
                &[&with_length(&u64::MAX.to_string(), "abc")],
                MAX_BODY,
                true,
            )
            .await,
        );
        assert!(text.contains("too large"), "{text}");
    }

    // --- deliberate changes that came with the fix -----------------------

    #[tokio::test]
    async fn content_length_one_over_the_limit_is_refused() {
        let text = response_error(respond(&[&with_length("6", "")], 5, true).await);
        assert!(text.contains("too large"), "{text}");
    }

    #[tokio::test]
    async fn content_length_identical_list_is_one_length() {
        // RFC 9112 §6.3: a list of identical values is one length. Before,
        // such a header did not parse and was ignored.
        let response = respond(&[&with_length("5, 5", "hello")], MAX_BODY, true)
            .await
            .unwrap();
        assert_eq!(response.body, b"hello");
    }

    #[tokio::test]
    async fn content_length_malformed_values_are_errors() {
        let overflow = format!("{}0", usize::MAX);
        for value in [
            "abc",
            "-1",
            "+5",
            "5 5",
            "0x5",
            "",
            "5, 6",
            "5,",
            overflow.as_str(),
        ] {
            let text =
                response_error(respond(&[&with_length(value, "hello")], MAX_BODY, true).await);
            assert!(text.contains("bad content-length"), "{value:?}: {text}");
        }
        // two headers that disagree
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello";
        let text = response_error(respond(&[head], MAX_BODY, true).await);
        assert!(text.contains("bad content-length"), "{text}");
    }

    #[tokio::test]
    async fn content_length_truncated_body_is_an_error() {
        let text = response_error(respond(&[&with_length("10", "hell")], MAX_BODY, false).await);
        assert!(text.contains("truncated"), "{text}");
        let text = response_error(respond(&[&with_length("5", "")], MAX_BODY, false).await);
        assert!(text.contains("truncated"), "{text}");
    }

    #[tokio::test]
    async fn bodiless_statuses_ignore_content_length() {
        // a 304 may carry the length of the representation it refers to
        // (RFC 9110 §8.6); there is no body to read or wait for
        for status in ["304 Not Modified", "204 No Content"] {
            let head = format!("HTTP/1.1 {status}\r\nContent-Length: 1000\r\n\r\n");
            let response = respond(&[head.as_bytes()], MAX_BODY, true).await.unwrap();
            assert!(response.body.is_empty(), "{status}");
        }
    }

    #[tokio::test]
    async fn sec07_get_refuses_a_content_length_over_the_limit() {
        // SEC-07 end to end: before the fix the client read until the peer
        // closed and returned the short body as a success
        let router = test_router().await;
        let declared = (MAX_BODY + 1).to_string();
        let (url, server) = serve_once(
            [
                "HTTP/1.1 200 OK",
                &format!("Content-Length: {declared}"),
                "",
                "abc",
            ]
            .join(CRLF),
        )
        .await;
        let error = HttpClient::default()
            .get(&router, &url, &[])
            .await
            .expect_err("declared body over the limit");
        server.await.ok();
        assert!(error.to_string().contains("too large"), "{error}");
    }

    #[tokio::test]
    async fn get_refuses_an_overflowing_chunk_size() {
        let router = test_router().await;
        let (url, server) = serve_once(
            [
                "HTTP/1.1 200 OK",
                "Transfer-Encoding: chunked",
                "",
                &format!("{:x}", usize::MAX),
                "abc",
            ]
            .join(CRLF),
        )
        .await;
        let error = HttpClient::default()
            .get(&router, &url, &[])
            .await
            .expect_err("overflowing chunk size");
        server.await.ok();
        assert!(error.to_string().contains("too large"), "{error}");
    }

    async fn serve_once(response: String) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let handle = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut head = [0u8; 1024];
                let _ = stream.read(&mut head).await;
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.flush().await;
            }
        });
        (format!("http://{addr}/ruleset.srs"), handle)
    }

    async fn test_router() -> Arc<crate::route::Router> {
        crate::route::Router::new(&serde_json::json!({
            "log": {"level": "error"},
            "outbounds": [{"type": "direct", "tag": "direct"}]
        }))
        .expect("router")
    }

    #[tokio::test]
    async fn get_reads_status_headers_and_body() {
        let router = test_router().await;
        let (url, server) = serve_once(
            [
                "HTTP/1.1 200 OK",
                "Content-Length: 5",
                "Etag: \"abc\"",
                "",
                "hello",
            ]
            .join(CRLF),
        )
        .await;
        let response = HttpClient::default()
            .get(&router, &url, &[])
            .await
            .expect("get");
        server.await.ok();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"hello");
        assert_eq!(response.header("etag"), Some("\"abc\""));
    }

    #[tokio::test]
    async fn chunked_bodies_are_decoded() {
        let router = test_router().await;
        let (url, server) = serve_once(
            [
                "HTTP/1.1 200 OK",
                "Transfer-Encoding: chunked",
                "",
                "5",
                "hello",
                "6",
                " world",
                "0",
                "",
                "",
            ]
            .join(CRLF),
        )
        .await;
        let response = HttpClient::default()
            .get(&router, &url, &[])
            .await
            .expect("get");
        server.await.ok();
        assert_eq!(response.body, b"hello world");
    }

    #[tokio::test]
    async fn handshake_respects_the_fetch_budget() {
        let router = test_router().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}/", listener.local_addr().unwrap());
        // The TCP listener accepts connections but never sends ServerHello.
        let client = HttpClient::default();
        let result = tokio::time::timeout(
            Duration::from_secs(3),
            client.get_with_budget(&router, &url, &[], Duration::from_millis(100)),
        )
        .await
        .unwrap();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn xray_probe_applies_basic_auth_without_forwarding_it_to_another_authority() {
        let start = XrayProbeUrl::parse("https://user+%3A:pa%2540ss@original.test/check").unwrap();
        let relative = start.join("путь test%2F?q=x+y").unwrap();
        let cross_origin = start.join("//other.test/next").unwrap();
        let absolute = start.join("https://original.test/next").unwrap();
        let own_userinfo = start.join("https://new:login@other.test/next").unwrap();

        for (url, request_line, host, credentials) in [
            (
                &start,
                "HEAD /check HTTP/1.1",
                "original.test",
                Some("user+::pa%40ss"),
            ),
            (
                &relative,
                "HEAD /%D0%BF%D1%83%D1%82%D1%8C%20test%2F?q=x+y HTTP/1.1",
                "original.test",
                Some("user+::pa%40ss"),
            ),
            (&cross_origin, "HEAD /next HTTP/1.1", "other.test", None),
            (&absolute, "HEAD /next HTTP/1.1", "original.test", None),
            (
                &own_userinfo,
                "HEAD /next HTTP/1.1",
                "other.test",
                Some("new:login"),
            ),
        ] {
            let (client, mut server) = tokio::io::duplex(8192);
            let capture = async {
                let mut head = Vec::new();
                let mut buf = [0; 1024];
                while find_head_end(&head).is_none() {
                    let read = server.read(&mut buf).await.unwrap();
                    assert_ne!(read, 0);
                    head.extend_from_slice(&buf[..read]);
                }
                server
                    .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                    .await
                    .unwrap();
                String::from_utf8(head).unwrap()
            };
            let (response, head) = tokio::time::timeout(Duration::from_secs(2), async {
                tokio::join!(
                    xray_probe(Box::new(client), url, "HEAD", false, true),
                    capture
                )
            })
            .await
            .unwrap();
            assert_eq!(response.unwrap().status, 204);
            let mut lines = head.lines();
            assert_eq!(lines.next(), Some(request_line));
            let host = format!("Host: {host}");
            assert_eq!(lines.next(), Some(host.as_str()));
            let actual = lines
                .find_map(|line| line.strip_prefix("Authorization: Basic "))
                .map(|encoded| {
                    base64::engine::general_purpose::STANDARD
                        .decode(encoded)
                        .unwrap()
                });
            assert_eq!(actual.as_deref(), credentials.map(str::as_bytes));
        }
    }

    async fn probe_reply(method: &str, body: bool, reply: &str) -> io::Result<Response> {
        let stream = piecewise(vec![reply.as_bytes().to_vec()], true);
        let url = XrayProbeUrl::parse("http://fixture.test/check").unwrap();
        tokio::time::timeout(
            Duration::from_secs(2),
            xray_probe(stream, &url, method, body, false),
        )
        .await
        .expect("the probe must finish without waiting for an absent body")
    }

    #[tokio::test]
    async fn xray_probe_validates_status_and_framing_before_reporting_health() {
        let conflicting = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n";
        assert!(probe_reply("HEAD", false, conflicting).await.is_err());
        assert!(probe_reply("GET", false, conflicting).await.is_err());
        for reply in [
            "NOT-HTTP 204 No Content\r\n\r\n",
            "HTTP/1.1 20 OK\r\n\r\n",
            "HTTP/1.1 304 Not Modified\r\nContent-Length: bogus\r\n\r\n",
            "HTTP/1.1 204 No Content\r\nContent-Length: 0, 0\r\n\r\n",
            "HTTP/1.1 204 No Content\r\nLength without a colon\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
            "HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\nTrailer: Content-Length\r\n\r\n",
            "HTTP/1.1 103 Early Hints\r\nContent-Length: bogus\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n",
        ] {
            assert!(probe_reply("GET", true, reply).await.is_err(), "{reply:?}");
        }
        let bodyless = "HTTP/1.0 304 Not Modified\nTransfer-Encoding: gzip\nContent-Length: 42\nContent-Length: 42\n\n";
        assert_eq!(
            probe_reply("GET", true, bodyless).await.unwrap().status,
            304
        );
        let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 42\r\n\r\n2\r\nok\r\n0\r\n\r\n";
        assert_eq!(probe_reply("GET", true, chunked).await.unwrap().status, 200);
        let head = "HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\n";
        assert_eq!(probe_reply("HEAD", false, head).await.unwrap().status, 200);
        assert_eq!(probe_reply("GET", false, head).await.unwrap().status, 200);
    }

    #[tokio::test]
    async fn cross_origin_redirect_omits_custom_headers() {
        let router = test_router().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let destination = listener.local_addr().unwrap();
        let (url, first) = serve_once(format!("HTTP/1.1 302 Found{CRLF}Location: http://{destination}/{CRLF}Content-Length: 0{CRLF}{CRLF}")).await;
        let second = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buf = [0; 1024];
            while find_head_end(&request).is_none() {
                let read = socket.read(&mut buf).await.unwrap();
                assert_ne!(read, 0);
                request.extend_from_slice(&buf[..read]);
            }
            socket
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .unwrap();
            String::from_utf8(request).unwrap()
        });
        let client = HttpClient {
            headers: vec![("Authorization".into(), "fixture".into())],
            ..HttpClient::default()
        };
        assert_eq!(
            client
                .get(&router, &url, &[("X-Private".into(), "fixture".into())])
                .await
                .unwrap()
                .status,
            204
        );
        first.await.unwrap();
        let request = second.await.unwrap();
        assert!(!request.contains("fixture"));
    }

    #[tokio::test]
    async fn redirects_are_followed() {
        let router = test_router().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let target = format!("http://{addr}/final.srs");
        let server = tokio::spawn(async move {
            let (mut first, _) = listener.accept().await.expect("accept");
            let mut head = [0u8; 1024];
            let _ = first.read(&mut head).await;
            let _ = first
                .write_all(
                    format!("HTTP/1.1 302 Found{CRLF}Location: {target}{CRLF}Content-Length: 0{CRLF}{CRLF}")
                        .as_bytes(),
                )
                .await;
            let (mut second, _) = listener.accept().await.expect("accept");
            let _ = second.read(&mut head).await;
            let _ = second
                .write_all(
                    format!("HTTP/1.1 200 OK{CRLF}Content-Length: 2{CRLF}{CRLF}ok").as_bytes(),
                )
                .await;
        });
        let response = HttpClient::default()
            .get(&router, &format!("http://{addr}/start.srs"), &[])
            .await
            .expect("get");
        server.await.ok();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"ok");
    }
}

/// The top-level `http_clients` registry: the named clients a string
/// `http_client` -- or `route.default_http_client` -- points at. A value
/// that is an object is the client itself; a string is a tag into this
/// map, exactly as `option.HTTPClient.UnmarshalJSON` resolves it.
#[derive(Debug, Default, Clone)]
pub struct Registry {
    clients: std::collections::HashMap<String, Value>,
}

impl Registry {
    pub fn from_config(root: &Value) -> anyhow::Result<Self> {
        let mut clients = std::collections::HashMap::new();
        let empty = Vec::new();
        for (i, entry) in root
            .get("http_clients")
            .and_then(Value::as_array)
            .unwrap_or(&empty)
            .iter()
            .enumerate()
        {
            let at = format!("http_clients[{i}]");
            let object = entry
                .as_object()
                .ok_or_else(|| anyhow::anyhow!("{at}: must be a JSON object"))?;
            let tag = object
                .get("tag")
                .and_then(Value::as_str)
                .filter(|tag| !tag.is_empty())
                .ok_or_else(|| anyhow::anyhow!("missing http client tag"))?;
            if clients.insert(tag.to_string(), entry.clone()).is_some() {
                anyhow::bail!("duplicate http client tag: {tag}");
            }
        }
        Ok(Self { clients })
    }

    /// The object a `http_client` value stands for.
    pub fn resolve(&self, value: Option<&Value>, at: &str) -> anyhow::Result<Option<Value>> {
        let Some(value) = value.filter(|value| !value.is_null()) else {
            return Ok(None);
        };
        match value {
            Value::String(tag) => self
                .clients
                .get(tag)
                .cloned()
                .map(Some)
                .ok_or_else(|| anyhow::anyhow!("{at}: http client not found: {tag}")),
            other => Ok(Some(other.clone())),
        }
    }

    /// `route.default_http_client`, named once for every download that
    /// carries no client of its own.
    pub fn default_client(
        &self,
        route: &serde_json::Map<String, Value>,
    ) -> anyhow::Result<Option<Value>> {
        let tag = route
            .get("default_http_client")
            .and_then(Value::as_str)
            .filter(|tag| !tag.is_empty());
        match tag {
            None => Ok(None),
            Some(tag) => self
                .clients
                .get(tag)
                .cloned()
                .map(Some)
                .ok_or_else(|| anyhow::anyhow!("route.default_http_client: not found: {tag}")),
        }
    }
}
