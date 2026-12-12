use std::borrow::Cow;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use http::uri::Authority;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadHalf,
    WriteHalf,
};
use tokio::net::TcpStream;

use crate::clash_state::ConnHandle;
use crate::inbound::{AnyStream, ClientConn, Target, pump_conn_tracked_owned};
use crate::logging;
use crate::route::{ConnContext, Decision, Router, hijack_routed_dns};

use super::{Counted, closed_by_api, connect_tracked};

const REQUEST_HEAD_MAX: usize = 16 * 1024;
const RESPONSE_HEAD_MAX: usize = 64 * 1024;
const CHUNK_LINE_MAX: usize = 8 * 1024;

const BAD_REQUEST: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const BAD_GATEWAY: &[u8] =
    b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const PROXY_AUTH_REQUIRED: &[u8] = b"HTTP/1.1 407 Proxy Authentication Required\r\n\
    Proxy-Authenticate: Basic realm=\"xrust\"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const REWRITTEN_REQUEST_HEADERS: [&str; 9] = [
    "host",
    "content-length",
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "upgrade",
];

async fn connect(
    mut client: ClientConn,
    peer: SocketAddr,
    tag: &str,
    router: &Arc<Router>,
    target: Target,
    auth_user: Option<String>,
) -> io::Result<()> {
    // CONNECT replies before sniffing, which may need the first tunnel bytes.
    client
        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await?;
    let mut ctx = ConnContext::new(tag, peer, target, "tcp");
    ctx.auth_user = auth_user;
    let generation = router.generation();
    match generation
        .scope(router.route(&mut client, &mut ctx))
        .await?
    {
        Decision::HijackDns => hijack_routed_dns(&mut client, &ctx, router, generation).await,
        Decision::Outbound(idx) => {
            let (conn, tracker) = generation.scope(connect_tracked(router, idx, &ctx)).await?;
            drop(generation);
            logging::info(format_args!(
                "mixed[{tag}] {peer} CONNECT {}",
                ctx.destination
            ));
            pump_conn_tracked_owned(client, conn, ctx.sniff_prefix, Some(&tracker)).await
        }
    }
}

struct Origin {
    target: Target,
    auth_user: Option<String>,
    input: BufReader<ReadHalf<AnyStream>>,
    output: WriteHalf<AnyStream>,
    tracker: ConnHandle,
}

impl Origin {
    async fn dial(
        router: &Router,
        peer: SocketAddr,
        tag: &str,
        target: Target,
        auth_user: Option<String>,
    ) -> io::Result<Self> {
        let mut ctx = ConnContext::new(tag, peer, target.clone(), "tcp");
        ctx.protocol = Some("http".to_owned());
        // Keep the requested name available to rules after an explicit resolve.
        if let Target::Domain(host, _) = &target {
            ctx.domain = Some(host.clone());
        }
        ctx.auth_user = auth_user.clone();
        let generation = router.generation();
        let (conn, tracker) = generation
            .scope(async {
                let Decision::Outbound(idx) = router.route_raw(&mut ctx).await? else {
                    return Err(io::Error::other(
                        "hijack-dns not supported for HTTP forward",
                    ));
                };
                connect_tracked(router, idx, &ctx).await
            })
            .await?;
        let (input, output) = tokio::io::split(conn.into_plain()?);
        Ok(Self {
            target,
            auth_user,
            input: BufReader::new(input),
            output,
            tracker,
        })
    }

    async fn exchange(
        &mut self,
        input: &mut (impl AsyncBufRead + Unpin),
        output: &mut (impl AsyncWrite + Unpin),
        request: &Request<'_>,
    ) -> io::Result<bool> {
        let mut upload = Counted::<_, true> {
            inner: &mut self.output,
            tracker: Some(&self.tracker),
        };
        upload.write_all(&request.rewrite()).await?;
        upload.flush().await?;

        if request.head.websocket() {
            let response = forward_response(
                &mut self.input,
                output,
                request.method,
                Some(&self.tracker),
                true,
            )
            .await?;
            if let Response::Http(keep) = response {
                return Ok(keep && request.keep_alive);
            }
            // Both readers can already hold bytes from the upgraded protocol.
            let mut client = tokio::io::join(
                input,
                Counted::<_> {
                    inner: output,
                    tracker: Some(&self.tracker),
                },
            );
            let mut origin = tokio::io::join(&mut self.input, upload);
            tokio::io::copy_bidirectional(&mut client, &mut origin).await?;
            return Ok(false);
        }

        // The origin can send 100 Continue or a final rejection while the
        // client is still waiting to upload. Poll both directions.
        let send = async {
            copy_body(input, &mut upload, request.body).await?;
            upload.flush().await
        };
        let receive = forward_response(
            &mut self.input,
            output,
            request.method,
            Some(&self.tracker),
            false,
        );
        tokio::pin!(receive);
        tokio::select! {
            biased;
            result = send => {
                result?;
                Ok(matches!(receive.await?,Response::Http(true)) && request.keep_alive)
            }
            result = &mut receive => {
                result?;
                Ok(false)
            }
        }
    }
}

pub(super) async fn serve(
    stream: TcpStream,
    first: u8,
    peer: SocketAddr,
    tag: &str,
    users: &[(String, String)],
    router: &Arc<Router>,
) -> io::Result<()> {
    let mut bytes = vec![first];
    let local = stream.local_addr()?;
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    read_head(&mut reader, &mut bytes, REQUEST_HEAD_MAX).await?;
    let mut origin: Option<Origin> = None;
    loop {
        let method = bytes
            .split(u8::is_ascii_whitespace)
            .next()
            .unwrap_or_default();
        if method.eq_ignore_ascii_case(b"CONNECT") {
            let parsed = Head::parse(&bytes).and_then(|head| {
                let (_, authority, _) = request_line(head.start)?;
                let target = authority_target(authority, None)
                    .ok_or_else(|| invalid("invalid CONNECT authority"))?;
                Ok((head, target))
            });
            let (head, target) = match parsed {
                Ok(parsed) => parsed,
                Err(err) => {
                    writer.write_all(BAD_REQUEST).await?;
                    return Err(err);
                }
            };
            let Ok(auth_user) = proxy_user(&head, users) else {
                return writer.write_all(PROXY_AUTH_REQUIRED).await;
            };
            drop(origin.take());
            let client = if reader.buffer().is_empty() {
                let stream = reader
                    .into_inner()
                    .reunite(writer)
                    .map_err(io::Error::other)?;
                ClientConn::http(stream)
            } else {
                // Bytes read beyond the CONNECT headers belong to the tunnel.
                ClientConn::framed(Box::new(tokio::io::join(reader, writer)), local)
            };
            return connect(client, peer, tag, router, target, auth_user).await;
        }

        let request = match Request::parse(&bytes) {
            Ok(request) => request,
            Err(err) => {
                writer.write_all(BAD_REQUEST).await?;
                return Err(err);
            }
        };
        let Ok(auth_user) = proxy_user(&request.head, users) else {
            return writer.write_all(PROXY_AUTH_REQUIRED).await;
        };
        if !origin
            .as_ref()
            .is_some_and(|conn| conn.target == request.target && conn.auth_user == auth_user)
        {
            drop(origin.take());
            match Origin::dial(router, peer, tag, request.target.clone(), auth_user).await {
                Ok(conn) => origin = Some(conn),
                Err(err) => {
                    writer.write_all(BAD_GATEWAY).await?;
                    return Err(err);
                }
            }
            logging::info(format_args!(
                "mixed[{tag}] {peer} HTTP {} {}",
                request.method, request.target
            ));
        }
        let conn = origin.as_mut().expect("connected above");
        let signal = conn.tracker.close_signal();
        let keep = tokio::select! {
            biased;
            _ = signal.wait() => return Err(closed_by_api()),
            result = conn.exchange(&mut reader, &mut writer, &request) => result?,
        };
        if !keep {
            return Ok(());
        }
        drop(request);
        bytes.clear();
        let next = read_head(&mut reader, &mut bytes, REQUEST_HEAD_MAX);
        tokio::pin!(next);
        let next = tokio::select! {
            biased;
            _ = signal.wait() => return Err(closed_by_api()),
            _ = conn.input.fill_buf() => {
                // The final response is complete. EOF, an error, or
                // unsolicited bytes retire this origin before sending again.
                // The client may have sent part of its next header already.
                drop(origin.take());
                next.await
            }
            result = &mut next => result,
        };
        match next {
            Ok(true) => {}
            Ok(false) => return Ok(()),
            Err(err) => {
                writer.write_all(BAD_REQUEST).await?;
                return Err(err);
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Body {
    Empty,
    Length(u64),
    Chunked,
    Close,
}

struct Header<'a> {
    name: &'a str,
    value: &'a [u8],
    raw: &'a [u8],
}

impl<'a> Header<'a> {
    fn parse(raw: &'a [u8]) -> io::Result<Self> {
        let Some(colon) = raw.iter().position(|&b| b == b':') else {
            return Err(invalid("invalid HTTP header"));
        };
        let name = &raw[..colon];
        let value = &raw[colon + 1..];
        if !is_token(name) || value.iter().any(|&b| (b < b' ' && b != b'\t') || b == 0x7f) {
            return Err(invalid("invalid HTTP header"));
        }
        Ok(Self {
            name: std::str::from_utf8(name).expect("ASCII token"),
            value: value.trim_ascii(),
            raw,
        })
    }
}

struct Head<'a> {
    start: &'a [u8],
    fields: Vec<Header<'a>>,
}

impl<'a> Head<'a> {
    fn parse(bytes: &'a [u8]) -> io::Result<Self> {
        let block = bytes
            .strip_suffix(b"\r\n")
            .ok_or_else(|| invalid("incomplete HTTP header"))?;
        let mut lines = block.split_inclusive(|&b| b == b'\n').map(|line| {
            line.strip_suffix(b"\r\n")
                .ok_or_else(|| invalid("invalid HTTP line ending"))
        });
        let start = lines.next().transpose()?.unwrap_or_default();
        let fields = lines
            .map(|line| Header::parse(line?))
            .collect::<io::Result<_>>()?;
        Ok(Self { start, fields })
    }

    fn values<'b>(&'b self, name: &'b str) -> impl Iterator<Item = &'a [u8]> + 'b {
        self.fields
            .iter()
            .filter(move |h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value)
    }

    fn tokens<'b>(&'b self, name: &'b str) -> impl Iterator<Item = &'a [u8]> + 'b {
        self.values(name)
            .flat_map(|value| value.split(|&b| b == b',').map(<[u8]>::trim_ascii))
    }

    fn websocket(&self) -> bool {
        self.tokens("connection")
            .any(|v| v.eq_ignore_ascii_case(b"upgrade"))
            && self
                .values("upgrade")
                .any(|v| v.eq_ignore_ascii_case(b"websocket"))
    }

    fn keep_alive(&self, version: &str) -> bool {
        let mut keep = version == "HTTP/1.1";
        for token in self.tokens("connection") {
            if token.eq_ignore_ascii_case(b"close") {
                return false;
            }
            keep |= token.eq_ignore_ascii_case(b"keep-alive");
        }
        keep
    }

    fn framing(&self, response: bool) -> io::Result<Body> {
        let mut length = None;
        for value in self.tokens("content-length") {
            let n = parse_number(value, 10).ok_or_else(|| invalid("invalid Content-Length"))?;
            if let Some(previous) = length.replace(n)
                && previous != n
            {
                return Err(invalid("inconsistent Content-Length"));
            }
        }
        let mut encoded = false;
        let mut chunked = false;
        for coding in self.tokens("transfer-encoding") {
            if coding.is_empty() || chunked {
                return Err(invalid("invalid Transfer-Encoding"));
            }
            encoded = true;
            chunked = coding.eq_ignore_ascii_case(b"chunked");
        }
        if encoded {
            if length.is_some() {
                return Err(invalid("multiple HTTP body delimiters"));
            }
            if chunked {
                return Ok(Body::Chunked);
            }
            if !response {
                return Err(invalid("unframed HTTP request body"));
            }
        }
        let default = if response { Body::Close } else { Body::Empty };
        Ok(length.map_or(default, Body::Length))
    }
}

struct Request<'a> {
    head: Head<'a>,
    method: &'a str,
    version: &'a str,
    target: Target,
    authority: &'a str,
    path: Cow<'a, str>,
    body: Body,
    keep_alive: bool,
}

impl<'a> Request<'a> {
    fn parse(bytes: &'a [u8]) -> io::Result<Self> {
        let head = Head::parse(bytes)?;
        let (method, uri, version) = request_line(head.start)?;
        let (target, authority, path) =
            forward_uri(uri).ok_or_else(|| invalid("invalid absolute HTTP URI"))?;
        let body = head.framing(false)?;
        if version == "HTTP/1.0" && body == Body::Chunked {
            return Err(invalid("chunked request requires HTTP/1.1"));
        }
        if (head
            .tokens("upgrade")
            .any(|v| v.eq_ignore_ascii_case(b"websocket"))
            || uri
                .get(..5)
                .is_some_and(|s| s.eq_ignore_ascii_case("ws://")))
            && !(head.websocket()
                && method == "GET"
                && version == "HTTP/1.1"
                && matches!(body, Body::Empty | Body::Length(0)))
        {
            return Err(invalid("unsupported HTTP upgrade"));
        }
        let keep_alive = head.keep_alive(version);
        Ok(Self {
            head,
            method,
            version,
            target,
            authority,
            path,
            body,
            keep_alive,
        })
    }

    fn rewrite(&self) -> Vec<u8> {
        let mut out = format!(
            "{} {} {}\r\nHost: {}\r\n",
            self.method, self.path, self.version, self.authority
        )
        .into_bytes();
        let options: Vec<_> = self
            .head
            .tokens("connection")
            .chain(self.head.tokens("proxy-connection"))
            .collect();
        for header in &self.head.fields {
            let chunk_header = header.name.eq_ignore_ascii_case("transfer-encoding")
                || header.name.eq_ignore_ascii_case("trailer");
            let omit = if chunk_header {
                self.body != Body::Chunked
            } else {
                REWRITTEN_REQUEST_HEADERS
                    .iter()
                    .any(|name| header.name.eq_ignore_ascii_case(name))
                    || options
                        .iter()
                        .any(|name| name.eq_ignore_ascii_case(header.name.as_bytes()))
            };
            if omit {
                continue;
            }
            out.extend_from_slice(header.raw);
            out.extend_from_slice(b"\r\n");
        }
        if let Body::Length(n) = self.body {
            out.extend_from_slice(format!("Content-Length: {n}\r\n").as_bytes());
        }
        out.extend_from_slice(if self.head.websocket() {
            b"Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
        } else if self.keep_alive {
            b"Connection: keep-alive\r\n\r\n"
        } else {
            b"Connection: close\r\n\r\n"
        });
        out
    }
}

fn request_line(line: &[u8]) -> io::Result<(&str, &str, &str)> {
    let text = std::str::from_utf8(line).map_err(|_| invalid("invalid HTTP request line"))?;
    let mut fields = text.split_ascii_whitespace();
    let (Some(method), Some(uri), Some(version), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Err(invalid("invalid HTTP request line"));
    };
    if !is_token(method.as_bytes()) || !is_version(version) {
        return Err(invalid("invalid HTTP request line"));
    }
    Ok((method, uri, version))
}

fn is_version(version: &str) -> bool {
    matches!(version, "HTTP/1.1" | "HTTP/1.0")
}

fn is_token(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b))
}

fn authority_target(text: &str, default_port: Option<u16>) -> Option<Target> {
    let authority = Authority::try_from(text).ok()?;
    let host = authority.host();
    if host.is_empty() || text.contains('@') {
        return None;
    }
    let port = match text.strip_prefix(host)? {
        "" | ":" => default_port?,
        suffix => u16::try_from(parse_number(suffix.strip_prefix(':')?.as_bytes(), 10)?).ok()?,
    };
    let ip = if let Some(bracketed) = host.strip_prefix('[') {
        Some(IpAddr::V6(
            bracketed.strip_suffix(']')?.parse::<Ipv6Addr>().ok()?,
        ))
    } else {
        host.parse::<IpAddr>().ok()
    };
    Some(match ip {
        Some(ip) => Target::Ip(SocketAddr::new(ip, port)),
        None => Target::Domain(host.to_owned(), port),
    })
}

fn forward_uri(uri: &str) -> Option<(Target, &str, Cow<'_, str>)> {
    let (scheme, rest) = uri.split_once("://")?;
    if !(scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("ws"))
        || rest
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b'#')
    {
        return None;
    }
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    let path = match path.as_bytes().first() {
        Some(b'?') => Cow::Owned(format!("/{path}")),
        Some(_) => Cow::Borrowed(path),
        None => Cow::Borrowed("/"),
    };
    Some((authority_target(authority, Some(80))?, authority, path))
}

fn proxy_user(head: &Head<'_>, users: &[(String, String)]) -> Result<Option<String>, ()> {
    if users.is_empty() {
        return Ok(None);
    }
    let raw = head.values("proxy-authorization").next().ok_or(())?;
    let value = std::str::from_utf8(raw).map_err(|_| ())?;
    let (scheme, credentials) = value.split_once(' ').ok_or(())?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return Err(());
    }
    let raw = crate::util::decode_base64_std(credentials.trim()).map_err(|_| ())?;
    let (user, password) = std::str::from_utf8(&raw)
        .map_err(|_| ())?
        .split_once(':')
        .ok_or(())?;
    users
        .iter()
        .find(|(u, p)| u == user && p == password)
        .map(|(u, _)| Some(u.clone()))
        .ok_or(())
}

async fn read_head(
    reader: &mut (impl AsyncBufRead + Unpin),
    bytes: &mut Vec<u8>,
    limit: usize,
) -> io::Result<bool> {
    loop {
        let n = read_line(reader, bytes, limit - bytes.len()).await?;
        match n {
            0 if bytes.is_empty() => return Ok(false),
            0 => return Err(invalid("incomplete or oversized HTTP header")),
            2 => return Ok(true),
            _ => {}
        }
    }
}

async fn read_line(
    reader: &mut (impl AsyncBufRead + Unpin),
    bytes: &mut Vec<u8>,
    limit: usize,
) -> io::Result<usize> {
    let n = reader.take(limit as u64).read_until(b'\n', bytes).await?;
    if n > 0 && (n < 2 || !bytes.ends_with(b"\r\n")) {
        return Err(invalid("incomplete or oversized HTTP line"));
    }
    Ok(n)
}

fn response_line(line: &[u8]) -> io::Result<(&str, u16)> {
    let mut fields = line.splitn(3, |&b| b == b' ');
    let version = fields
        .next()
        .and_then(|s| std::str::from_utf8(s).ok())
        .filter(|v| is_version(v));
    let status = fields
        .next()
        .filter(|s| s.len() == 3)
        .and_then(|s| parse_number(s, 10));
    match (version, status) {
        (Some(version), Some(status @ 100..=599)) => Ok((version, status as u16)),
        _ => Err(invalid("invalid HTTP response status")),
    }
}

#[derive(Debug, PartialEq)]
enum Response {
    Http(bool),
    WebSocket,
}

async fn forward_response(
    reader: &mut (impl AsyncBufRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    method: &str,
    tracker: Option<&ConnHandle>,
    websocket: bool,
) -> io::Result<Response> {
    let mut bytes = Vec::new();
    loop {
        let parsed = async {
            bytes.clear();
            if !read_head(reader, &mut bytes, RESPONSE_HEAD_MAX).await? {
                return Err(eof("EOF before HTTP response"));
            }
            let head = Head::parse(&bytes)?;
            let (version, status) = response_line(head.start)?;
            if status == 101 && !(websocket && version == "HTTP/1.1" && head.websocket()) {
                return Err(invalid("unexpected HTTP upgrade"));
            }
            let body = if method == "HEAD" || status < 200 || matches!(status, 204 | 304) {
                Body::Empty
            } else {
                head.framing(true)?
            };
            Ok((status, body, head.keep_alive(version)))
        }
        .await;
        let (status, body, keep_alive) = match parsed {
            Ok(parsed) => parsed,
            Err(err) => {
                writer.write_all(BAD_GATEWAY).await?;
                return Err(err);
            }
        };
        let mut writer = Counted::<_> {
            inner: &mut *writer,
            tracker,
        };
        writer.write_all(&bytes).await?;
        if status == 101 {
            writer.flush().await?;
            return Ok(Response::WebSocket);
        }
        if status < 200 {
            writer.flush().await?;
            continue;
        }
        copy_body(reader, &mut writer, body).await?;
        writer.flush().await?;
        return Ok(Response::Http(keep_alive && body != Body::Close));
    }
}

async fn copy_body(
    src: &mut (impl AsyncBufRead + Unpin),
    dst: &mut (impl AsyncWrite + Unpin),
    body: Body,
) -> io::Result<()> {
    match body {
        Body::Empty => Ok(()),
        Body::Length(n) => copy_exact(src, dst, n).await,
        Body::Chunked => copy_chunked(src, dst).await,
        Body::Close => tokio::io::copy(src, dst).await.map(|_| ()),
    }
}

async fn copy_exact(
    src: &mut (impl AsyncBufRead + Unpin),
    dst: &mut (impl AsyncWrite + Unpin),
    mut remaining: u64,
) -> io::Result<()> {
    while remaining > 0 {
        let bytes = src.fill_buf().await?;
        if bytes.is_empty() {
            return Err(eof("EOF in HTTP body"));
        }
        let n = remaining.min(bytes.len() as u64) as usize;
        dst.write_all(&bytes[..n]).await?;
        src.consume(n);
        remaining -= n as u64;
    }
    Ok(())
}

async fn copy_chunked(
    src: &mut (impl AsyncBufRead + Unpin),
    dst: &mut (impl AsyncWrite + Unpin),
) -> io::Result<()> {
    let mut line = Vec::new();
    loop {
        line.clear();
        if read_line(src, &mut line, CHUNK_LINE_MAX).await? == 0 {
            return Err(eof("EOF before HTTP chunk"));
        }
        let size = line[..line.len() - 2]
            .split(|&b| b == b';')
            .next()
            .unwrap_or_default();
        let len = parse_number(size.trim_ascii_end(), 16)
            .ok_or_else(|| invalid("invalid HTTP chunk size"))?;
        dst.write_all(&line).await?;
        if len == 0 {
            break;
        }
        copy_exact(src, dst, len).await?;
        let mut ending = [0; 2];
        src.read_exact(&mut ending).await?;
        if &ending != b"\r\n" {
            return Err(invalid("invalid HTTP chunk terminator"));
        }
        dst.write_all(&ending).await?;
    }
    let mut remaining = RESPONSE_HEAD_MAX;
    loop {
        line.clear();
        match read_line(src, &mut line, remaining).await? {
            0 => return Err(invalid("incomplete or oversized HTTP trailers")),
            2 => return dst.write_all(&line).await,
            n => {
                Header::parse(&line[..n - 2])?;
                dst.write_all(&line).await?;
                remaining -= n;
            }
        }
    }
}

fn parse_number(bytes: &[u8], radix: u32) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    bytes.iter().try_fold(0u64, |number, &byte| {
        let digit = char::from(byte).to_digit(radix)?;
        number
            .checked_mul(u64::from(radix))?
            .checked_add(u64::from(digit))
    })
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn eof(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_length_and_ipv6_authority_are_rewritten_once() {
        let req = Request::parse(
            b"POST http://[2001:db8::1]?p=1 HTTP/1.1\r\nHost: example.test\r\n\
              Content-Length: 4\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        assert_eq!(req.target, Target::Ip("[2001:db8::1]:80".parse().unwrap()));
        assert!(req.body == Body::Length(4));
        assert_eq!(
            req.rewrite(),
            b"POST /?p=1 HTTP/1.1\r\nHost: [2001:db8::1]\r\n\
              Content-Length: 4\r\nConnection: close\r\n\r\n"
        );
        assert_eq!(
            authority_target("[2001:db8::1]:443", None),
            Some(Target::Ip("[2001:db8::1]:443".parse().unwrap()))
        );
    }

    #[test]
    fn optional_h2c_upgrade_allows_plain_http() {
        let req=Request::parse(b"GET http://example.test/ HTTP/1.1\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: x\r\n\r\n").unwrap();
        assert_eq!(
            req.rewrite(),
            b"GET / HTTP/1.1\r\nHost: example.test\r\nConnection: keep-alive\r\n\r\n"
        );
    }

    #[tokio::test]
    async fn buffered_upgrade_preserves_first_frames() {
        let mut client = BufReader::new(b"ET ws://host.test/chat HTTP/1.1\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\r\nclient".as_slice());
        let mut bytes = vec![b'G'];
        read_head(&mut client, &mut bytes, REQUEST_HEAD_MAX)
            .await
            .unwrap();
        let req = Request::parse(&bytes).unwrap();
        assert!(
            req.rewrite()
                .ends_with(b"Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
        );
        assert_eq!(client.buffer(), b"client");
        let mut server=BufReader::new(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nserver".as_slice());
        assert_eq!(
            forward_response(&mut server, &mut Vec::new(), "GET", None, true)
                .await
                .unwrap(),
            Response::WebSocket
        );
        assert_eq!(server.buffer(), b"server");
    }

    #[tokio::test]
    async fn chunked_message_ends_after_its_trailers() {
        let chunks = b"3;note=part\r\nabc\r\n2\r\nde\r\n0\r\nX-Checksum: five\r\n\r\n";
        let next = b"GET /next HTTP/1.1\r\nHost: example.test\r\n\r\n";
        let wire = [chunks.as_slice(), next.as_slice()].concat();
        let mut src = BufReader::with_capacity(3, wire.as_slice());
        let mut out = Vec::new();
        copy_chunked(&mut src, &mut out).await.unwrap();
        assert_eq!(out, chunks);
        out.clear();
        src.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, next);
    }

    #[tokio::test]
    async fn interrupted_chunked_transfer_does_not_repeat_written_bytes() {
        let sent = b"3\r\nabc\r\n";
        let mut src = BufReader::new(sent.as_slice());
        let mut out = Vec::new();
        let err = copy_chunked(&mut src, &mut out).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(out, sent);
    }

    #[tokio::test]
    async fn head_and_bodyless_statuses_keep_message_boundaries() {
        let responses = [
            b"HTTP/1.1 200 OK\r\nContent-Length: 17\r\n\r\n".as_slice(),
            b"HTTP/1.1 204 No Content\r\n\r\n".as_slice(),
            b"HTTP/1.1 304 Not Modified\r\nContent-Length: 17\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".as_slice(),
        ];
        let wire = responses.concat();
        let mut src = BufReader::new(wire.as_slice());
        for (index, (method, response)) in ["HEAD", "GET", "GET", "GET"]
            .into_iter()
            .zip(responses)
            .enumerate()
        {
            let mut out = Vec::new();
            let keep = forward_response(&mut src, &mut out, method, None, false)
                .await
                .unwrap();
            assert_eq!(keep, Response::Http(index < 3));
            assert_eq!(out, response);
        }
    }

    #[tokio::test]
    async fn exchange_relays_continue_and_counts_bytes_in_both_directions() {
        use crate::clash_state::{ConnMeta, connection};
        use tokio::io::{duplex, split};

        const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";
        const UPLOAD: &[u8] = b"3\r\nabc\r\n0\r\n\r\n";
        const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let request = Request::parse(
            b"POST http://fixture.test/upload HTTP/1.1\r\nHost: fixture.test\r\n\
              Transfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n",
        )
        .unwrap();
        let head = request.rewrite();

        let tracker = ConnHandle::open(ConnMeta {
            network: "tcp",
            inbound: "test".into(),
            source: "127.0.0.1:12345".into(),
            host: "fixture.test".into(),
            destination: "fixture.test:80".into(),
            chains: Vec::new(),
            rule: String::new(),
            rule_payload: String::new(),
        });
        let (upstream, mut server) = duplex(256);
        let (input, output) = split(Box::new(upstream) as AnyStream);
        let mut origin = Origin {
            target: request.target.clone(),
            auth_user: None,
            input: BufReader::new(input),
            output,
            tracker,
        };
        let (downstream, mut client) = duplex(256);
        let (down_in, mut down_out) = split(downstream);
        let mut down_in = BufReader::new(down_in);
        let upload_len = (head.len() + UPLOAD.len()) as u64;
        let receive_at_origin = async {
            let mut received = vec![0; head.len()];
            server.read_exact(&mut received).await.unwrap();
            assert_eq!(received, head);
            server.write_all(CONTINUE).await.unwrap();
            received.resize(UPLOAD.len(), 0);
            server.read_exact(&mut received).await.unwrap();
            assert_eq!(received, UPLOAD);
            server.write_all(RESPONSE).await.unwrap();
        };
        let receive_at_client = async {
            let mut received = vec![0; CONTINUE.len()];
            client.read_exact(&mut received).await.unwrap();
            assert_eq!(received, CONTINUE);
            client.write_all(UPLOAD).await.unwrap();
            received.resize(RESPONSE.len(), 0);
            client.read_exact(&mut received).await.unwrap();
            assert_eq!(received, RESPONSE);
        };
        let (result, _, _) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            tokio::join!(
                origin.exchange(&mut down_in, &mut down_out, &request),
                receive_at_origin,
                receive_at_client
            )
        })
        .await
        .unwrap();
        assert!(result.unwrap());
        let row = connection(origin.tracker.id()).unwrap();
        assert_eq!(row.upload, upload_len);
        assert_eq!(row.download, (CONTINUE.len() + RESPONSE.len()) as u64);
    }
}
