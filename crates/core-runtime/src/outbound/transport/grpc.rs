//! gRPC (v2ray "gun") transport client: HTTP/2 prior-knowledge (or ALPN `h2`
//! over TLS) carrying a bidirectional `POST /{service_name}/Tun` stream of
//! gRPC `Hunk` messages — the wire format shared by sing-box's full grpc-go
//! client and the gun-lite implementation:
//!
//! ```text
//! 00 <u32be len> 0A <varint data_len> <data>
//! ```
//!
//! (`00` = uncompressed, `len` = protobuf payload size, `0A` = protobuf
//! field 1 length-delimited, varint = byte length of the payload bytes.)
//! Xray's multi mode uses the same wire tag repeated within a MultiHunk. Each
//! upload can still carry one field; downloads must read every field in order.

use std::collections::VecDeque;
use std::io;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::inbound::AnyStream;

use super::h2io::{H2Io, H2Stream};

/// Go's `url.PathEscape` (encodePathSegment): unreserved plus
/// `$&+=:@` kept raw, everything else — notably `/` — percent-encoded.
fn path_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        let keep = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'_' | b'.' | b'~' | b'$' | b'&' | b'+' | b':' | b'=' | b'@'
            );
        if keep {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Xray custom service names starting with `/` specify both the service
/// path and method; ordinary names use the escaped service and mode's method.
fn service_path(service: &str, multi_mode: bool) -> String {
    if !service.starts_with('/') {
        let method = if multi_mode { "TunMulti" } else { "Tun" };
        return format!("/{}/{method}", path_escape(service));
    }
    let last = service.rfind('/').unwrap_or(0);
    let body = &service[1..last.max(1)];
    let mut methods = service[last + 1..].split('|');
    let first = methods.next().unwrap_or("");
    let method = if multi_mode {
        methods.next().unwrap_or(first)
    } else {
        first
    };
    let body = body
        .split('/')
        .map(path_escape)
        .collect::<Vec<_>>()
        .join("/");
    format!("/{body}/{}", path_escape(method))
}

/// The request a tunnel opens, the way grpc-go sends it.
fn request(service_name: &str, authority: &str, multi_mode: bool) -> io::Result<http::Request<()>> {
    // Escape ordinary service names as one segment, but preserve Xray's
    // explicit custom service/method path when the name starts with `/`.
    let path = service_path(service_name, multi_mode);
    // `:scheme` is `http` even over TLS: the reference hands grpc-go insecure
    // credentials, because the TLS is its own layer underneath, and grpc-go
    // then has no reason to call the connection anything else
    // (`grpc/dial.go`, `insecure.NewCredentials()`).
    let mut request = http::Request::builder()
        .method("POST")
        .uri(format!("http://{authority}{path}"))
        // grpc-go's field order (`createHeaderFields`): content type, user
        // agent, te, and nothing else without compression or a deadline.
        .header("content-type", "application/grpc");
    // The reference dresses the connection as a browser and strips grpc-go's
    // own `grpc-go/<version>` suffix, so a gRPC node of Xray's carries a
    // Chrome user agent and ours carried a grpc-go version that was years
    // old. A profile that asks for no user agent at all sends none.
    if let Some(ua) = super::browser::profile_user_agent(None) {
        request = request.header("user-agent", ua);
    }
    request
        .header("te", "trailers")
        .body(())
        .map_err(|e| io::Error::other(format!("grpc: build request: {e}")))
}

/// A tunnel with a connection of its own: the handshake is part of the dial,
/// and the stream owns the task that drives the connection.
pub(super) async fn connect(
    stream: AnyStream,
    service_name: &str,
    authority: &str,
    multi_mode: bool,
) -> io::Result<AnyStream> {
    let (send_request, connection) = super::h2io::grpc_client_builder()
        .handshake(stream)
        .await
        .map_err(|e| io::Error::other(format!("grpc: h2 handshake: {e}")))?;
    let conn_task = tokio::spawn(async move {
        let _ = connection.await;
    });
    let mut send_request = send_request
        .ready()
        .await
        .map_err(|e| io::Error::other(format!("grpc: h2 ready: {e}")))?;
    let (response, send) = send_request
        .send_request(request(service_name, authority, multi_mode)?, false)
        .map_err(|e| io::Error::other(format!("grpc: send_request: {e}")))?;

    Ok(Box::new(GrpcStream {
        io: H2Io {
            h2: H2Stream::new(response, send, conn_task),
        },
        data_left: 0,
        skip: 0,
        multi_frame_left: multi_mode.then_some(0),
        expect_response_trailers: true,
        needs_credit_check: false,
        response_error: None,
    }))
}

/// A tunnel on a pooled connection, which several tunnels share and which is
/// driven and closed by the pool rather than by this stream.
pub(super) fn open_pooled(
    send_req: &mut h2::client::SendRequest<Bytes>,
    service_name: &str,
    authority: &str,
    multi_mode: bool,
) -> io::Result<AnyStream> {
    let (response, send) = send_req
        .send_request(request(service_name, authority, multi_mode)?, false)
        .map_err(|e| io::Error::other(format!("grpc: send_request: {e}")))?;
    Ok(Box::new(GrpcStream {
        io: H2Io {
            h2: H2Stream::shared(response, send),
        },
        data_left: 0,
        skip: 0,
        multi_frame_left: multi_mode.then_some(0),
        expect_response_trailers: true,
        needs_credit_check: false,
        response_error: None,
    }))
}

pub(crate) struct GrpcStream {
    io: H2Io,
    /// Payload bytes of the current Hunk still to be handed out. The payload is
    /// served straight out of the h2 receive buffer as it arrives; a whole
    /// message is never gathered, copied or allocated for.
    data_left: usize,
    /// Bytes of the current message that follow its payload (unknown protobuf
    /// fields, normally none), dropped before the next message starts.
    skip: usize,
    /// Remaining MultiHunk body bytes after the current field, or None for gun.
    multi_frame_left: Option<usize>,
    expect_response_trailers: bool,
    /// The last accepted Hunk exceeded the observed send window.
    needs_credit_check: bool,
    response_error: Option<ResponseError>,
}

/// The server half of the same stream: the request body is the downlink, the
/// response side the uplink, and the framing is the one Hunk codec above -- the
/// reference's `GunConn` writes and reads exactly these bytes from either end.
#[cfg(any(feature = "server-inbounds", test))]
pub(crate) fn server(recv: h2::RecvStream, send: h2::SendStream<Bytes>) -> AnyStream {
    Box::new(GrpcStream {
        io: H2Io {
            h2: H2Stream::server(recv, send),
        },
        data_left: 0,
        skip: 0,
        multi_frame_left: None,
        expect_response_trailers: false,
        needs_credit_check: false,
        response_error: None,
    })
}

impl GrpcStream {
    fn encode_frame(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + data.len());
        Self::encode_frame_into(data, &mut out);
        out
    }

    fn encode_frame_into(data: &[u8], out: &mut Vec<u8>) {
        let mut varint = [0u8; 10];
        let vl = write_varint(data.len() as u64, &mut varint);
        let inner_len = 1 + vl + data.len();
        out.push(0);
        out.extend_from_slice(&(inner_len as u32).to_be_bytes());
        out.push(0x0A);
        out.extend_from_slice(&varint[..vl]);
        out.extend_from_slice(data);
    }
}

#[derive(Clone, Copy)]
enum ResponseError {
    InvalidStatus,
    RemoteStatus(u64),
}

impl ResponseError {
    fn from_headers(headers: &http::HeaderMap) -> Option<Self> {
        let status = headers.get("grpc-status")?;
        if !status.as_bytes().iter().all(u8::is_ascii_digit) {
            return Some(Self::InvalidStatus);
        }
        match status.to_str().ok().and_then(|raw| raw.parse().ok()) {
            Some(0) => None,
            Some(code) => Some(Self::RemoteStatus(code)),
            None => Some(Self::InvalidStatus),
        }
    }

    fn as_io_error(self) -> io::Error {
        match self {
            Self::InvalidStatus => io::Error::other("grpc: invalid remote status"),
            Self::RemoteStatus(code) => io::Error::other(format!("grpc: remote status {code}")),
        }
    }
}

impl AsyncRead for GrpcStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = &mut *self;
        if let Some(error) = this.response_error {
            return Poll::Ready(Err(error.as_io_error()));
        }
        loop {
            if this.data_left > 0 {
                if !this.io.h2.pending.is_empty() {
                    let n = this.io.h2.serve(out, this.data_left);
                    this.data_left -= n;
                    return Poll::Ready(Ok(()));
                }
            } else if this.skip > 0 {
                let n = this.skip.min(this.io.h2.pending_len);
                if n > 0 {
                    this.io.h2.skip_pending(n);
                    this.skip -= n;
                    continue;
                }
            } else {
                let field = if let Some(frame_left) = &mut this.multi_frame_left {
                    start_multi_field(&mut this.io.h2, frame_left)?
                } else {
                    let before = this.io.h2.pending_len;
                    let hunk = start_hunk(&mut this.io.h2.pending, &mut this.io.h2.pending_len)?;
                    // start_hunk consumed the frame header from pending.
                    this.io.h2.release(before - this.io.h2.pending_len);
                    hunk
                };
                if let Some((data, skip)) = field {
                    this.data_left = data;
                    this.skip = skip;
                    continue;
                }
            }
            if this.io.h2.is_eof() {
                if !this.io.h2.pending.is_empty()
                    || this.data_left > 0
                    || this.skip > 0
                    || this.multi_frame_left.is_some_and(|len| len > 0)
                {
                    return Poll::Ready(Err(io::Error::other("grpc: stream ended mid-frame")));
                }
                if this.expect_response_trailers {
                    let trailers = ready!(this.io.h2.poll_recv_trailers(cx))?;
                    this.expect_response_trailers = false;
                    // Older tunnel peers send END_STREAM without grpc-status.
                    // They remain compatible, but an explicit error is terminal.
                    this.response_error = trailers.as_ref().and_then(ResponseError::from_headers);
                    if let Some(error) = this.response_error {
                        return Poll::Ready(Err(error.as_io_error()));
                    }
                }
                return Poll::Ready(Ok(()));
            }
            let response_error = &mut this.response_error;
            ready!(this.io.h2.poll_recv_more(cx, |headers| {
                *response_error = ResponseError::from_headers(headers);
                if let Some(error) = *response_error {
                    Err(error.as_io_error())
                } else {
                    Ok(())
                }
            }))?;
        }
    }
}

impl AsyncWrite for GrpcStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // A cancelled Pending write must leave no Hunk or payload behind.
        // Reserve the exact frame length, including the prefix, tag and varint.
        let take = buf.len().min(super::h2io::WRITE_CHUNK - 16);
        let frame_len = 6 + write_varint(take as u64, &mut [0; 10]) + take;
        let capacity = ready!(self.io.h2.poll_send_capacity(cx, frame_len))?;
        // Even a positive window can be smaller than a Hunk. Hand the entire
        // bounded frame to h2 so its driver sends the tail without another
        // write or flush. h2 subtracts buffered DATA from subsequent capacity.
        let frame = if super::h2io::upload_pool_enabled() {
            let mut frame = super::h2io::upload_buffer(super::h2io::WRITE_CHUNK);
            Self::encode_frame_into(&buf[..take], &mut frame);
            super::h2io::own_upload_buffer(frame, super::h2io::WRITE_CHUNK)
        } else {
            Bytes::from(Self::encode_frame(&buf[..take]))
        };
        self.io.h2.send_chunk(frame)?;
        // Positive capacity already accounts for all earlier buffered DATA.
        self.needs_credit_check = capacity < frame_len;
        Poll::Ready(Ok(take))
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        ready!(std::pin::Pin::new(&mut self.io).poll_flush(cx))?;
        // The driver owns the entire Hunk, but its tail may still be
        // waiting for credit. No surplus window is required to flush.
        if self.needs_credit_check {
            ready!(self.io.h2.poll_send_credit_covered(cx))?;
            self.needs_credit_check = false;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        self.io.h2.poll_shutdown(cx)
    }
}

fn write_varint(mut v: u64, out: &mut [u8; 10]) -> usize {
    let mut i = 0;
    while v >= 0x80 {
        out[i] = v as u8 | 0x80;
        v >>= 7;
        i += 1;
    }
    out[i] = v as u8;
    i + 1
}

fn read_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let mut v = 0u64;
    let mut i = 0;
    loop {
        let b = *buf.get(i)?;
        if i == 9 && b > 1 {
            return None;
        }
        v |= u64::from(b & 0x7F) << (7 * i);
        if b & 0x80 == 0 {
            return Some((v, i + 1));
        }
        i += 1;
        if i >= 10 {
            return None;
        }
    }
}

fn copy_prefix(pending: &VecDeque<Bytes>, dst: &mut [u8]) {
    let mut at = 0;
    for chunk in pending {
        let len = chunk.len().min(dst.len() - at);
        dst[at..at + len].copy_from_slice(&chunk[..len]);
        at += len;
        if at == dst.len() {
            break;
        }
    }
}

/// Read a gRPC prefix or the next protobuf field header directly from the
/// HTTP/2 queue. Body bytes remain queued and are streamed by poll_read.
fn start_multi_field(
    h2: &mut H2Stream,
    frame_left: &mut usize,
) -> io::Result<Option<(usize, usize)>> {
    if *frame_left == 0 {
        let mut prefix = [0; 5];
        if h2.pending_len < prefix.len() {
            return Ok(None);
        }
        copy_prefix(&h2.pending, &mut prefix);
        if prefix[0] != 0 {
            return Err(io::Error::other("grpc: compressed frames unsupported"));
        }
        *frame_left = u32::from_be_bytes([prefix[1], prefix[2], prefix[3], prefix[4]]) as usize;
        h2.skip_pending(prefix.len());
        return Ok(Some((0, 0)));
    }

    // A protobuf field key and its length or varint value fit in 20 bytes.
    let mut scratch = [0; 20];
    let have = h2.pending_len.min(*frame_left).min(scratch.len());
    let raw = &mut scratch[..have];
    copy_prefix(&h2.pending, raw);
    let Some((key, key_len)) = multi_varint(raw, *frame_left)? else {
        return Ok(None);
    };
    if !(1..=0x1fff_ffff).contains(&(key >> 3)) || (key >> 3 == 1 && key != 0x0a) {
        return Err(io::Error::other("grpc: invalid MultiHunk field key"));
    }
    let (head, body) = match key & 7 {
        0 | 2 => {
            let Some((value, len)) = multi_varint(&raw[key_len..], *frame_left - key_len)? else {
                return Ok(None);
            };
            let body = if key & 7 == 2 {
                usize::try_from(value)
                    .map_err(|_| io::Error::other("grpc: invalid MultiHunk field length"))?
            } else {
                0
            };
            (key_len + len, body)
        }
        1 => (key_len, 8),
        5 => (key_len, 4),
        _ => return Err(io::Error::other("grpc: unsupported MultiHunk wire type")),
    };
    if body > *frame_left - head {
        return Err(io::Error::other("grpc: truncated MultiHunk field"));
    }
    *frame_left -= head + body;
    h2.skip_pending(head);
    if key == 0x0a {
        Ok(Some((body, 0)))
    } else {
        Ok(Some((0, body)))
    }
}

fn multi_varint(raw: &[u8], remaining: usize) -> io::Result<Option<(u64, usize)>> {
    match read_varint(raw) {
        None if raw.len() >= remaining || raw.len() >= 10 => {
            Err(io::Error::other("grpc: bad MultiHunk varint"))
        }
        parsed => Ok(parsed),
    }
}

/// Consume the header of the next Hunk (5-byte gRPC prefix, protobuf tag and
/// length varint) and return `(payload_len, trailing_len)`: the payload bytes
/// that follow in the buffer, and any bytes of the message after them. Only
/// the header has to be buffered; the payload is served as it arrives.
///
/// A header needs at most 16 bytes (`5 + tag + 10-byte varint`), so it is
/// read out of the deque into a stack scratch no matter how the chunks cut
/// it, and only the consumed bytes -- the header itself -- are dropped from
/// the front. Chunks are never joined.
fn start_hunk(
    pending: &mut VecDeque<Bytes>,
    pending_len: &mut usize,
) -> io::Result<Option<(usize, usize)>> {
    if *pending_len < 5 {
        return Ok(None);
    }
    let mut scratch = [0u8; 16];
    let have = (*pending_len).min(scratch.len());
    copy_prefix(pending, &mut scratch[..have]);
    let Some((payload, trailing, consumed)) = parse_hunk_head(&scratch[..have])? else {
        return Ok(None);
    };
    let mut left = consumed;
    while left > 0 {
        let Some(front) = pending.front_mut() else {
            return Err(io::Error::other("grpc: hunk header ran past the stream"));
        };
        let take = front.len().min(left);
        front.advance(take);
        *pending_len -= take;
        left -= take;
        if front.is_empty() {
            pending.pop_front();
        }
    }
    Ok(Some((payload, trailing)))
}

/// The wire decision on the first `have` (5..16) bytes of a Hunk:
/// `Ok(None)` when there is not enough yet, otherwise
/// `(payload_len, trailing_len, header_bytes_consumed)`.
fn parse_hunk_head(raw: &[u8]) -> io::Result<Option<(usize, usize, usize)>> {
    if raw.len() < 5 {
        return Ok(None);
    }
    if raw[0] != 0 {
        return Err(io::Error::other("grpc: compressed frames unsupported"));
    }
    let len = u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]) as usize;
    if len == 0 {
        return Ok(Some((0, 0, 5)));
    }
    // tag (1) + varint (at most 10) is all that has to be present.
    let want = len.min(11);
    let have = (raw.len() - 5).min(want);
    if have == 0 {
        return Ok(None);
    }
    let head = &raw[5..5 + have];
    if head[0] != 0x0A {
        return Err(io::Error::other("grpc: unexpected Hunk payload tag"));
    }
    let Some((vlen, vl)) = read_varint(&head[1..]) else {
        if have < want {
            return Ok(None);
        }
        return Err(io::Error::other("grpc: bad Hunk length varint"));
    };
    let used = 1 + vl;
    let vlen = usize::try_from(vlen)
        .ok()
        .filter(|v| used.checked_add(*v).is_some_and(|end| end <= len))
        .ok_or_else(|| io::Error::other("grpc: truncated Hunk payload"))?;
    Ok(Some((vlen, len - used - vlen, 5 + used)))
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn grpc_cancel_pending_then_flush_returns_connection_credit() {
        use std::pin::Pin;

        let (client, _peer) = tokio::io::duplex(1024);
        let (mut client, mut driver) = h2::client::handshake(client).await.unwrap();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut stream = open_pooled(&mut client, "svc", "example.com", false).unwrap();
        assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
        let (_second, mut other) = client.send_request(http::Request::new(()), false).unwrap();
        assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
        other.reserve_capacity(65535);
        assert_eq!(other.capacity(), 65535);
        let write = Pin::new(&mut stream).poll_write(&mut cx, b"discard");
        assert!(write.is_pending());
        let flush = Pin::new(&mut stream).poll_flush(&mut cx);
        assert!(matches!(flush, Poll::Ready(Ok(()))));
        other.reserve_capacity(0);
        other.reserve_capacity(65535);
        assert_eq!(other.capacity(), 65535);
    }

    #[tokio::test]
    async fn grpc_cancel_pending_replaces_buffer() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            let (client_io, server_io) = tokio::io::duplex(4096);
            let (resume, wait) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let mut connection = h2::server::Builder::new()
                    .initial_window_size(8)
                    .handshake::<_, Bytes>(server_io)
                    .await
                    .unwrap();
                let (request, mut respond) = connection.accept().await.unwrap().unwrap();
                let mut recv = request.into_body();
                let mut send = respond
                    .send_response(http::Response::new(()), false)
                    .unwrap();
                send.send_data(Bytes::from(GrpcStream::encode_frame(b"!")), false)
                    .unwrap();
                let worker = async move {
                    wait.await.unwrap();
                    let mut upload = Vec::new();
                    while let Some(part) = recv.data().await {
                        let part = part.unwrap();
                        upload.extend_from_slice(&part);
                        recv.flow_control().release_capacity(part.len()).unwrap();
                        // The third Hunk spans two windows. Acknowledge
                        // its last byte before the client flushes or closes.
                        if !part.is_empty() && upload.len() == 8 + 8 + 9 {
                            send.send_data(Bytes::from(GrpcStream::encode_frame(b"+")), false)
                                .unwrap();
                        }
                    }
                    upload
                };
                tokio::select! {
                    upload = worker => upload,
                    _ = connection.accept() => panic!("unexpected connection end"),
                }
            });
            let mut stream = connect(Box::new(client_io), "bench", "example.com", false)
                .await
                .unwrap();
            // Response DATA follows SETTINGS. A single one-byte Hunk now
            // consumes the entire eight-byte window until we resume the peer.
            stream.read_exact(&mut [0]).await.unwrap();
            stream.write_all(b"a").await.unwrap();
            let mut cx = Context::from_waker(std::task::Waker::noop());
            assert!(
                std::pin::Pin::new(&mut stream)
                    .poll_write(&mut cx, b"cancelled")
                    .is_pending()
            );
            resume.send(()).unwrap();
            assert_eq!(stream.write(b"b").await.unwrap(), 1);
            stream.write_all(b"ok").await.unwrap();
            let mut ack = [0];
            stream.read_exact(&mut ack).await.unwrap();
            assert_eq!(&ack, b"+");
            stream.flush().await.unwrap();
            stream.shutdown().await.unwrap();
            assert_eq!(
                server.await.unwrap(),
                [
                    GrpcStream::encode_frame(b"a"),
                    GrpcStream::encode_frame(b"b"),
                    GrpcStream::encode_frame(b"ok"),
                ]
                .concat()
            );
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn grpc_flush_and_shutdown_wait_for_exact_credit_or_reset() {
        for shutdown in [false, true] {
            for reset in [false, true] {
                tokio::time::timeout(
                    std::time::Duration::from_secs(3),
                    grpc_credit_case(shutdown, reset),
                )
                .await
                .unwrap();
            }
        }
    }

    async fn grpc_credit_case(shutdown: bool, reset: bool) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (client_io, server_io) = tokio::io::duplex(4096);
        let (resume, wait) = tokio::sync::oneshot::channel();
        let (done, wait_done) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let mut connection = h2::server::Builder::new()
                .initial_window_size(8)
                .handshake::<_, Bytes>(server_io)
                .await
                .unwrap();
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            let mut recv = request.into_body();
            let mut send = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            send.send_data(Bytes::from(GrpcStream::encode_frame(b"!")), false)
                .unwrap();
            let worker = async move {
                let mut upload = recv.data().await.unwrap().unwrap().to_vec();
                assert_eq!(upload.len(), 8);
                wait.await.unwrap();
                if reset {
                    send.send_reset(h2::Reason::CANCEL);
                    wait_done.await.unwrap();
                } else {
                    // The only WINDOW_UPDATE covers exactly the unsent tail.
                    recv.flow_control().release_capacity(8).unwrap();
                    while let Some(part) = recv.data().await {
                        upload.extend_from_slice(&part.unwrap());
                    }
                    assert_eq!(upload, GrpcStream::encode_frame(b"123456789"));
                }
            };
            tokio::select! {
                () = worker => (),
                _ = connection.accept() => panic!("unexpected connection end"),
            }
        });
        let mut stream = connect(Box::new(client_io), "bench", "example.com", false)
            .await
            .unwrap();
        stream.read_exact(&mut [0]).await.unwrap();
        stream.write_all(b"123456789").await.unwrap();
        let mut resume = Some(resume);
        let result = std::future::poll_fn(|cx| {
            let mut pinned = std::pin::Pin::new(&mut stream);
            let poll = if shutdown {
                pinned.as_mut().poll_shutdown(cx)
            } else {
                pinned.as_mut().poll_flush(cx)
            };
            if let Some(resume) = resume.take() {
                assert!(poll.is_pending());
                resume.send(()).unwrap();
            }
            poll
        })
        .await;
        if reset {
            assert!(result.is_err());
            done.send(()).unwrap();
        } else {
            result.unwrap();
            stream.shutdown().await.unwrap();
            stream.shutdown().await.unwrap();
            stream.flush().await.unwrap();
        }
        server.await.unwrap();
    }

    async fn contract_response(
        parts: Vec<Bytes>,
        status: Option<&'static str>,
        trailers_only: bool,
        multi_mode: bool,
    ) -> (AnyStream, tokio::task::JoinHandle<()>) {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut connection = h2::server::Builder::new()
                .handshake::<_, Bytes>(server_io)
                .await
                .unwrap();
            let (_request, mut respond) = connection.accept().await.unwrap().unwrap();
            let mut response = http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc");
            if trailers_only {
                response = response.header("grpc-status", status.unwrap());
            }
            let mut send = respond
                .send_response(response.body(()).unwrap(), trailers_only)
                .unwrap();
            if !trailers_only {
                for part in parts {
                    send.send_data(part, false).unwrap();
                }
                if let Some(code) = status {
                    let mut trailers = http::HeaderMap::new();
                    trailers.insert("grpc-status", http::HeaderValue::from_static(code));
                    send.send_trailers(trailers).unwrap();
                } else {
                    send.send_data(Bytes::new(), true).unwrap();
                }
            }
            while connection.accept().await.is_some() {}
        });
        let stream = connect(Box::new(client_io), "bench", "example.com", multi_mode)
            .await
            .unwrap();
        (stream, server)
    }

    #[tokio::test]
    async fn contract_empty_final_data_does_not_hide_truncated_payload() {
        use tokio::io::AsyncReadExt;
        for multi_mode in [false, true] {
            let message = Bytes::from(GrpcStream::encode_frame(b"hello"));
            let parts = vec![message.slice(..9)];
            let (mut stream, server) = contract_response(parts, None, false, multi_mode).await;
            let mut payload = Vec::new();
            let err = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                stream.read_to_end(&mut payload),
            )
            .await
            .unwrap()
            .unwrap_err();
            assert_eq!(err.to_string(), "grpc: stream ended mid-frame");
            assert_eq!(payload, b"he");
            server.abort();
        }
    }

    #[tokio::test]
    async fn contract_nonzero_rpc_status_is_not_eof() {
        use tokio::io::AsyncReadExt;
        for multi_mode in [false, true] {
            for trailers_only in [true, false] {
                let message = Bytes::from(GrpcStream::encode_frame(b"before error"));
                let parts = if trailers_only { vec![] } else { vec![message] };
                let (mut stream, server) =
                    contract_response(parts, Some("12"), trailers_only, multi_mode).await;
                let read = async {
                    let mut payload = Vec::new();
                    let err = stream.read_to_end(&mut payload).await.unwrap_err();
                    assert_eq!(err.to_string(), "grpc: remote status 12");
                    assert_eq!(
                        payload,
                        if trailers_only {
                            &b""[..]
                        } else {
                            &b"before error"[..]
                        }
                    );
                    let err = stream.read(&mut [0; 1]).await.unwrap_err();
                    assert_eq!(err.to_string(), "grpc: remote status 12");
                };
                tokio::time::timeout(std::time::Duration::from_secs(2), read)
                    .await
                    .unwrap();
                server.abort();
            }
        }
    }

    #[tokio::test]
    async fn contract_empty_proto_message_is_skipped() {
        use tokio::io::AsyncReadExt;
        for multi_mode in [false, true] {
            let mut response = vec![0; 5];
            response.extend(GrpcStream::encode_frame(b"next"));
            let (mut stream, server) =
                contract_response(vec![Bytes::from(response)], None, false, multi_mode).await;
            let mut payload = Vec::new();
            tokio::time::timeout(
                std::time::Duration::from_secs(2),
                stream.read_to_end(&mut payload),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(payload, b"next");
            server.abort();
        }
    }

    #[test]
    fn contract_hunk_rejects_overflowing_length_varint() {
        let mut message = [0x80; 16];
        message[..6].copy_from_slice(&[0, 0, 0, 0, 11, 0x0a]);
        message[15] = 0x02;
        assert!(parse_hunk_head(&message).is_err());
    }

    #[tokio::test]
    async fn contract_malformed_rpc_status_is_terminal() {
        use tokio::io::AsyncReadExt;
        let (mut stream, server) = contract_response(vec![], Some("invalid"), true, true).await;
        let read =
            tokio::time::timeout(std::time::Duration::from_secs(2), stream.read(&mut [0; 1]))
                .await
                .unwrap();
        assert_eq!(read.unwrap_err().to_string(), "grpc: invalid remote status");
        server.abort();
    }

    #[tokio::test]
    async fn contract_write_half_close_preserves_legacy_response_without_trailers() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for multi_mode in [false, true] {
            let (client_io, server_io) = tokio::io::duplex(4096);
            let server = tokio::spawn(async move {
                let mut connection = h2::server::Builder::new()
                    .handshake::<_, Bytes>(server_io)
                    .await
                    .unwrap();
                let (request, mut respond) = connection.accept().await.unwrap().unwrap();
                let mut recv = request.into_body();
                let worker = tokio::spawn(async move {
                    let mut upload = Vec::new();
                    while let Some(part) = recv.data().await {
                        let part = part.unwrap();
                        upload.extend_from_slice(&part);
                        recv.flow_control().release_capacity(part.len()).unwrap();
                    }
                    assert_eq!(upload, GrpcStream::encode_frame(b"upload before FIN"));
                    let response = http::Response::builder()
                        .status(200)
                        .header("content-type", "application/grpc")
                        .body(())
                        .unwrap();
                    let mut send = respond.send_response(response, false).unwrap();
                    send.send_data(
                        Bytes::from(GrpcStream::encode_frame(b"response after FIN")),
                        false,
                    )
                    .unwrap();
                    send.send_data(Bytes::new(), true).unwrap();
                });
                while connection.accept().await.is_some() {}
                worker.await.unwrap();
            });
            let mut stream = connect(Box::new(client_io), "bench", "example.com", multi_mode)
                .await
                .unwrap();
            let transfer = async {
                stream.write_all(b"upload before FIN").await.unwrap();
                stream.shutdown().await.unwrap();
                let mut bytes = Vec::new();
                stream.read_to_end(&mut bytes).await.unwrap();
                assert_eq!(bytes, b"response after FIN");
            };
            tokio::time::timeout(std::time::Duration::from_secs(2), transfer)
                .await
                .unwrap();
            drop(stream);
            tokio::time::timeout(std::time::Duration::from_secs(2), server)
                .await
                .unwrap()
                .unwrap();
        }
    }

    async fn response_tunnel(
        payload: Vec<u8>,
        end: bool,
        multi_mode: bool,
    ) -> (AnyStream, tokio::task::JoinHandle<()>) {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut connection = h2::server::Builder::new()
                .handshake::<_, Bytes>(server_io)
                .await
                .unwrap();
            let (_request, mut respond) = connection.accept().await.unwrap().unwrap();
            let response = http::Response::builder().status(200).body(()).unwrap();
            let mut send = respond.send_response(response, false).unwrap();
            send.send_data(Bytes::from(payload), end).unwrap();
            while connection.accept().await.is_some() {}
        });
        let tunnel = connect(Box::new(client_io), "bench", "example.com", multi_mode)
            .await
            .unwrap();
        (tunnel, server)
    }

    #[tokio::test]
    async fn available_hunk_does_not_wait_for_another_message() {
        use tokio::io::AsyncReadExt;
        let (mut tunnel, server) =
            response_tunnel(GrpcStream::encode_frame(b"hello"), false, false).await;
        let mut out = [0; 128];
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), tunnel.read(&mut out))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&out[..n], b"hello");
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(2), tunnel.read(&mut []))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        drop(tunnel);
        server.abort();
    }

    #[tokio::test]
    async fn multi_hunk_reads_all_fields_across_h2_chunks() {
        use tokio::io::AsyncReadExt;

        // The second field's length starts at the default 16 KiB DATA boundary.
        let first = vec![0x5a; 16_375];
        let mut multi = GrpcStream::encode_frame(&first);
        multi.extend_from_slice(b"\x0a\x05hello\x10\x01\x0a\x00\x0a\x05world");
        let body_len = (multi.len() - 5) as u32;
        multi[1..5].copy_from_slice(&body_len.to_be_bytes());
        multi.extend_from_slice(b"\0\0\0\0\0");
        multi.extend_from_slice(&GrpcStream::encode_frame(b"next frame"));

        let (mut tunnel, server) = response_tunnel(multi, true, true).await;
        let mut got = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            tunnel.read_to_end(&mut got),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(got, [first.as_slice(), b"helloworldnext frame"].concat());
        server.abort();
    }

    #[tokio::test]
    async fn multi_hunk_rejects_a_truncated_field() {
        use tokio::io::AsyncReadExt;

        let bytes = b"\0\0\0\0\x05\x0a\x03ab".to_vec();
        let (mut tunnel, server) = response_tunnel(bytes, true, true).await;
        let mut got = Vec::new();
        let err = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            tunnel.read_to_end(&mut got),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(err.to_string(), "grpc: stream ended mid-frame");
        assert_eq!(got, b"ab");
        server.abort();
    }

    #[test]
    fn pooled_encoding_preserves_every_grpc_and_protobuf_byte() {
        for len in [
            0,
            1,
            127,
            128,
            16383,
            16384,
            super::super::h2io::WRITE_CHUNK - 16,
        ] {
            let data = vec![0x5a; len];
            let mut frame = super::super::h2io::upload_buffer(super::super::h2io::WRITE_CHUNK);
            super::GrpcStream::encode_frame_into(&data, &mut frame);
            let owned =
                super::super::h2io::own_upload_buffer(frame, super::super::h2io::WRITE_CHUNK);
            assert_eq!(owned.as_ref(), super::GrpcStream::encode_frame(&data));
        }
    }
    use super::*;

    /// The request a gRPC node gets, the way Xray's dialer sends it: `:scheme`
    /// `http` even over TLS, the authority without a port, and a browser user
    /// agent instead of grpc-go's own.
    #[tokio::test]
    async fn the_request_is_shaped_like_the_reference() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut connection = h2::server::Builder::new()
                .handshake::<_, Bytes>(server_io)
                .await
                .expect("server handshake");
            let (request, mut respond) = connection
                .accept()
                .await
                .expect("a request")
                .expect("accepted");
            let response = http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc")
                .body(())
                .expect("response");
            let _send = respond.send_response(response, false).expect("respond");
            request
        });

        let stream: AnyStream = Box::new(client_io);
        let _tunnel = connect(stream, "GunService", "example.com", false)
            .await
            .expect("connect");
        let request = server.await.expect("server task");

        assert_eq!(request.method(), http::Method::POST);
        assert_eq!(
            request.uri().scheme_str(),
            Some("http"),
            "{:?}",
            request.uri()
        );
        assert_eq!(
            request.uri().authority().map(|a| a.as_str()),
            Some("example.com"),
            "the authority carries no port"
        );
        assert_eq!(request.uri().path(), "/GunService/Tun");
        let header = |name: &str| {
            request
                .headers()
                .get(name)
                .map(|v| v.to_str().expect("ascii").to_string())
        };
        assert_eq!(header("content-type").as_deref(), Some("application/grpc"));
        assert_eq!(header("te").as_deref(), Some("trailers"));
        let ua = header("user-agent").expect("a user agent");
        assert!(
            ua.contains("Chrome/") && ua.contains("Safari/537.36"),
            "{ua}"
        );
        assert!(!ua.contains("grpc-go"), "{ua}");
        assert!(header("grpc-accept-encoding").is_none(), "no compressors");
    }

    /// Everything still buffered, as one contiguous copy (test view only).
    fn buffered(pending: &VecDeque<Bytes>) -> Vec<u8> {
        pending.iter().flat_map(|b| b.iter()).copied().collect()
    }

    fn solo(bytes: &[u8]) -> (VecDeque<Bytes>, usize) {
        let len = bytes.len();
        (VecDeque::from([Bytes::copy_from_slice(bytes)]), len)
    }

    /// Consume `n` bytes from the front the way the reader does.
    fn drain(pending: &mut VecDeque<Bytes>, len: &mut usize, mut n: usize) {
        while n > 0 {
            let mut front = pending.pop_front().expect("drain past the end");
            let take = front.len().min(n);
            front.advance(take);
            *len -= take;
            n -= take;
            if !front.is_empty() {
                pending.push_front(front);
            }
        }
    }

    /// `:path` carries the Go-escaped service name — Xray matches the
    /// escaped form and hangs up on the raw slash.
    #[test]
    fn service_name_escapes_the_slash() {
        assert_eq!(path_escape("api/test"), "api%2Ftest");
        assert_eq!(path_escape("plain"), "plain");
        assert_eq!(path_escape("a b"), "a%20b");
        assert_eq!(path_escape("a?b,c;d"), "a%3Fb%2Cc%3Bd");
        assert_eq!(path_escape("k:v@w"), "k:v@w");
        assert_eq!(service_path("api/test", false), "/api%2Ftest/Tun");
        assert_eq!(service_path("api/test", true), "/api%2Ftest/TunMulti");
        assert_eq!(service_path("/20763/test", false), "/20763/test");
        assert_eq!(service_path("/20763/test", true), "/20763/test");
        assert_eq!(service_path("/a b/c?d|Multi", false), "/a%20b/c%3Fd");
        assert_eq!(service_path("/a b/c?d|Multi", true), "/a%20b/Multi");
        assert_eq!(service_path("/Tun", false), "//Tun");
        assert_eq!(service_path("/", false), "//");
    }

    #[test]
    fn hunk_roundtrip() {
        let mut both = GrpcStream::encode_frame(b"hello");
        both.extend_from_slice(&GrpcStream::encode_frame(&[0x5A; 40000]));
        let mut pending = VecDeque::from([Bytes::from(both)]);
        let mut len = pending.front().expect("chunk").len();
        let (n, skip) = start_hunk(&mut pending, &mut len)
            .unwrap()
            .expect("first hunk");
        assert_eq!((n, skip), (5, 0));
        assert_eq!(&buffered(&pending)[..n], &b"hello"[..]);
        drain(&mut pending, &mut len, n);
        let (n, skip) = start_hunk(&mut pending, &mut len)
            .unwrap()
            .expect("second hunk");
        assert_eq!((n, skip), (40000, 0));
        assert!(buffered(&pending)[..n].iter().all(|b| *b == 0x5A));
        // the body has to be read out before the next header: leftover 0x5A
        // bytes would be parsed as a fresh frame's compression flag
        drain(&mut pending, &mut len, n);
        assert!(start_hunk(&mut pending, &mut len).unwrap().is_none());
        assert!(pending.is_empty());
    }

    /// The header cut across two chunks -- the shape the join used to copy
    /// a whole chunk for. It must parse from the scratch and consume only
    /// the header bytes from the front.
    #[test]
    fn hunk_header_straddles_chunks() {
        let frame = GrpcStream::encode_frame(b"straddle");
        for split in 1..frame.len() {
            let (mut pending, mut len) = (
                VecDeque::from([
                    Bytes::copy_from_slice(&frame[..split]),
                    Bytes::copy_from_slice(&frame[split..]),
                ]),
                frame.len(),
            );
            let got = start_hunk(&mut pending, &mut len)
                .unwrap()
                .unwrap_or_else(|| panic!("parse at split {split}"));
            assert_eq!(got, (8, 0), "split {split}");
            assert_eq!(&buffered(&pending)[..8], &b"straddle"[..], "split {split}");
        }
    }

    #[test]
    fn hunk_partial_buffer() {
        let frame = GrpcStream::encode_frame(b"partial");
        let (mut pending, mut len) = solo(&frame[..4]);
        assert!(start_hunk(&mut pending, &mut len).unwrap().is_none());
        let (mut pending, mut len) = solo(&frame);
        assert_eq!(start_hunk(&mut pending, &mut len).unwrap().unwrap(), (7, 0));
        assert_eq!(&buffered(&pending)[..], &b"partial"[..]);
    }

    #[test]
    fn hunk_header_only_is_enough() {
        let frame = GrpcStream::encode_frame(&[7u8; 1000]);
        let (mut pending, mut len) = solo(&frame[..8]);
        assert_eq!(
            start_hunk(&mut pending, &mut len).unwrap().unwrap(),
            (1000, 0)
        );
        assert!(pending.is_empty());
    }

    #[test]
    fn hunk_trailing_fields_are_skipped() {
        // Payload: data field (3 bytes) followed by 2 bytes of an unknown field.
        let raw = b"\x00\x00\x00\x00\x07\x0a\x03abc\x10\x01";
        assert_eq!(parse_hunk_head(raw).unwrap().unwrap(), (3, 2, 5 + 1 + 1));
    }

    #[test]
    fn hunk_rejects_compression_flag() {
        assert!(parse_hunk_head(b"\x01\x00\x00\x00\x01\x0a\x01x").is_err());
    }

    #[test]
    fn hunk_rejects_overlong_data() {
        assert!(parse_hunk_head(b"\x00\x00\x00\x00\x03\x0a\x09x").is_err());
    }

    #[test]
    fn varint_boundaries() {
        for v in [0u64, 1, 127, 128, 300, 16383, 16384, 40000, u64::MAX] {
            let mut buf = [0u8; 10];
            let n = write_varint(v, &mut buf);
            assert_eq!(read_varint(&buf[..n]), Some((v, n)), "v={v}");
        }
    }
}
