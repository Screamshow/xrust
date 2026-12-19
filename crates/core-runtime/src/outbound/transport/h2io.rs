//! Shared HTTP/2 client plumbing for the grpc and http transports:
//! handshake + connection task, response-status gate on first read,
//! flow-controlled writes, and receive-buffer management.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use h2::RecvStream;
use h2::client::ResponseFuture;
#[cfg(any(feature = "server-inbounds", test))]
use http::Response;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::task::JoinHandle;

use crate::inbound::AnyStream;

/// Receive window per stream and per connection a server this side runs
/// advertises: 8 MiB a stream, 32 MiB a connection, sized to sustain 10+ Gbps
/// transfers without ballooning RSS across concurrent connections. The window
/// is also the memory ceiling for whatever a fast peer has in flight to a slow
/// reader.
#[cfg(any(feature = "server-inbounds", test))]
const STREAM_WINDOW: u32 = 8 << 20;
#[cfg(any(feature = "server-inbounds", test))]
const CONN_WINDOW: u32 = 32 << 20;
/// Largest DATA frame a server this side runs asks the peer to send.
#[cfg(any(feature = "server-inbounds", test))]
const MAX_FRAME: u32 = 256 * 1024;

/// What a client's opening SETTINGS and connection WINDOW_UPDATE say, byte for
/// byte what Go's `x/net/http2` Transport sends, because the reference clients
/// are Go clients and this set is part of their HTTP/2 fingerprint:
/// `transportDefaultStreamFlow` 4 MiB per stream, `transportDefaultConnFlow`
/// 1 GiB a connection (the opening WINDOW_UPDATE is that minus the protocol's
/// own 65535), `MaxReadFrameSize` 16 KiB and `maxHeaderListSize` 10 MiB. Push
/// off, and nothing else: a HEADER_TABLE_SIZE or MAX_CONCURRENT_STREAMS
/// setting would be one entry more than Go sends.
///
/// The connection window is pure flow-control credit -- no buffer is sized
/// from it -- so what a peer can hold in our buffers stays bounded by the
/// per-stream window times the streams on the connection.
const GO_STREAM_WINDOW: u32 = 4 << 20;
const GO_CONN_WINDOW: u32 = 1 << 30;
const GO_MAX_FRAME: u32 = 16 << 10;
const GO_MAX_HEADER_LIST: u32 = 10 << 20;

/// The smallest window the protocol starts every connection with; a smaller
/// override would mean advertising a shrink, so it is the floor.
const MIN_WINDOW: u32 = 65_535;

/// `XRUST_H2_STREAM_WINDOW` / `XRUST_H2_CONN_WINDOW`, in bytes: the escape
/// hatch for a deployment that would rather have a tighter receive brake than
/// the Go windows (the old values here were 8 MiB and 32 MiB). Either one is
/// visible on the wire and takes the client's HTTP/2 fingerprint away from the
/// reference, so neither is set by default.
fn window_from_env(name: &str, fallback: u32) -> u32 {
    crate::env_var(name)
        .and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|v| *v >= MIN_WINDOW)
        .unwrap_or(fallback)
}

fn client_stream_window() -> u32 {
    static WINDOW: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *WINDOW.get_or_init(|| window_from_env("H2_STREAM_WINDOW", GO_STREAM_WINDOW))
}

fn client_conn_window() -> u32 {
    static WINDOW: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *WINDOW.get_or_init(|| window_from_env("H2_CONN_WINDOW", GO_CONN_WINDOW))
}

/// Bound each owned upload allocation, including gRPC framing overhead.
/// Partial AsyncWrite writes preserve backpressure without retaining an
/// arbitrarily large caller buffer while an H2 stream has no send capacity.
/// 48 KiB also stays below musl's large-allocation threshold.
pub(super) const WRITE_CHUNK: usize = 48 * 1024;

static SMALL_UPLOAD_POOL: crate::bufpool::Pool = crate::bufpool::Pool::new();
static LARGE_UPLOAD_POOL: crate::bufpool::Pool = crate::bufpool::Pool::new();

/// Reuse upload storage without changing frame sizes or flow control. Bytes
/// owns the buffer until H2 drops its last slice/reference. Set
/// XRUST_H2_UPLOAD_POOL=0 to disable reuse for diagnostics.
pub(super) fn upload_pool_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| crate::env_var("H2_UPLOAD_POOL").is_none_or(|v| v != "0"))
}

struct UploadOwner {
    bytes: Vec<u8>,
    pool: &'static crate::bufpool::Pool,
}

impl AsRef<[u8]> for UploadOwner {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Drop for UploadOwner {
    fn drop(&mut self) {
        self.pool.give(std::mem::take(&mut self.bytes));
    }
}

pub(super) fn upload_buffer(size: usize) -> Vec<u8> {
    let pool = if size <= 8192 {
        &SMALL_UPLOAD_POOL
    } else {
        &LARGE_UPLOAD_POOL
    };
    let mut bytes = pool.take();
    bytes.reserve(if size <= 8192 { 8192 } else { WRITE_CHUNK });
    bytes
}

pub(super) fn own_upload_buffer(bytes: Vec<u8>, size: usize) -> Bytes {
    let pool = if size <= 8192 {
        &SMALL_UPLOAD_POOL
    } else {
        &LARGE_UPLOAD_POOL
    };
    Bytes::from_owner(UploadOwner { bytes, pool })
}

fn copy_upload(data: &[u8]) -> Bytes {
    if !upload_pool_enabled() {
        return Bytes::copy_from_slice(data);
    }
    let mut bytes = upload_buffer(data.len());
    bytes.extend_from_slice(data);
    own_upload_buffer(bytes, data.len())
}

/// The client handshake the h2-based transports share: the SETTINGS set Go
/// sends, the preface and window update in one write, a window update per
/// 4 KiB read, and the request pseudo-headers in Go's order -- what the
/// reference's HTTP/2 client (`x/net/http2`) does, which is what XHTTP, the
/// HTTP/2 transport and the h2 mux run on. The order the settings go on the
/// wire is by identifier, not by the calls below.
pub(crate) fn client_builder() -> h2::client::Builder {
    let mut builder = base_client_builder();
    builder.pseudo_header_order(h2::PseudoOrder::AuthorityMethodPathScheme);
    builder
}

/// The same, for the gRPC transport: grpc-go sends the pseudo-headers in its
/// own order (`createHeaderFields`), not `net/http`'s.
pub(crate) fn grpc_client_builder() -> h2::client::Builder {
    let mut builder = base_client_builder();
    builder
        .pseudo_header_order(h2::PseudoOrder::MethodSchemePathAuthority)
        .recycle_received_data(true);
    builder
}

fn base_client_builder() -> h2::client::Builder {
    let mut builder = h2::client::Builder::new();
    builder
        .enable_push(false)
        .initial_window_size(client_stream_window())
        .initial_connection_window_size(client_conn_window())
        .max_frame_size(GO_MAX_FRAME)
        .max_header_list_size(GO_MAX_HEADER_LIST)
        .go_client_writes(true)
        .window_update_min_refresh(Some(4 << 10));
    builder
}

/// The server half, with the throughput windows above: a server this side runs
/// is not imitating anyone's client.
#[cfg(any(feature = "server-inbounds", test))]
pub(crate) fn server_builder() -> h2::server::Builder {
    let mut builder = h2::server::Builder::new();
    builder
        .initial_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONN_WINDOW)
        .max_frame_size(MAX_FRAME);
    builder
}

/// One HTTP/2 request/response stream wrapped as raw byte pipes.
pub(crate) struct H2Stream {
    send: Option<h2::SendStream<Bytes>>,
    response: Option<Pin<Box<ResponseFuture>>>,
    recv: Option<RecvStream>,
    /// Received bytes not yet handed to the caller, chunk by chunk. A new
    /// h2 DATA chunk is pushed as it arrives: the receive path never joins
    /// chunks into one buffer, which used to allocate and copy both sides
    /// of the join whenever a frame header straddled two chunks -- on a
    /// bulk transfer that is a megabyte copied and freed per boundary.
    pub(crate) pending: VecDeque<Bytes>,
    /// Total bytes across `pending`; kept so the readers do not walk the
    /// deque for a length.
    pub(crate) pending_len: usize,
    /// Upper bound for a single write to the H2 send stream.
    write_chunk: usize,
    eof: bool,
    read_error: Option<io::Error>,
    request_gzip: bool,
    gzip: Option<Box<super::xhttp_gzip::H2Decoder>>,
    /// `None` when a shared owner drives the connection, as mux does
    conn_task: Option<JoinHandle<()>>,
}

impl H2Stream {
    pub(crate) fn new(
        response: ResponseFuture,
        send: h2::SendStream<Bytes>,
        conn_task: JoinHandle<()>,
    ) -> Self {
        Self::build(response, send, Some(conn_task))
    }

    /// A stream that borrows a connection task owned by a session pool.
    /// Stage at most `chunk` bytes per write, so each DATA frame carries no
    /// more than that.
    pub(crate) fn with_write_chunk(mut self, chunk: usize) -> Self {
        self.write_chunk = chunk.clamp(1, WRITE_CHUNK);
        self
    }

    pub(crate) fn with_gzip(mut self, requested: bool) -> Self {
        self.request_gzip = requested;
        self
    }

    pub(crate) fn shared(response: ResponseFuture, send: h2::SendStream<Bytes>) -> Self {
        Self::build(response, send, None)
    }

    /// Write-only stream borrow for XHTTP `stream-up` over HTTP/2, where the
    /// response status and body are watched by a separate ack task.
    pub(crate) fn upload_only(send: h2::SendStream<Bytes>) -> Self {
        Self {
            send: Some(send),
            response: None,
            recv: None,
            pending: VecDeque::new(),
            pending_len: 0,
            write_chunk: WRITE_CHUNK,
            eof: true,
            read_error: None,
            request_gzip: false,
            gzip: None,
            conn_task: None,
        }
    }

    /// The same, for a caller that has already read the head -- naive does, so
    /// that a refused CONNECT is reported as itself rather than as a stream that
    /// happens to be closed. The body is left live even if the head came with an
    /// end-of-stream flag: a CONNECT response that says so is the server's
    /// mistake, and treating it as EOF would drop a tunnel that is still open.
    #[cfg(any(feature = "server-inbounds", test))]
    pub(crate) fn from_response(
        response: Response<RecvStream>,
        send: h2::SendStream<Bytes>,
        conn_task: Option<JoinHandle<()>>,
    ) -> Self {
        Self {
            send: Some(send),
            response: None,
            recv: Some(response.into_body()),
            pending: VecDeque::new(),
            pending_len: 0,
            write_chunk: WRITE_CHUNK,
            eof: false,
            read_error: None,
            request_gzip: false,
            gzip: None,
            conn_task,
        }
    }

    /// The server side of a stream: the request body arrived with the request
    /// and the response side is already open, so there is no response future to
    /// wait for -- the status gate in [`H2Stream::poll_recv_more`] never runs.
    /// There is no connection task to own either: the connection outlives the
    /// stream (a client that pools connections comes back for the next one), and
    /// the accept loop that hands these out is what drives it, so dropping a
    /// session must not take the connection down with it.
    #[cfg(any(feature = "server-inbounds", test))]
    pub(crate) fn server(recv: RecvStream, send: h2::SendStream<Bytes>) -> Self {
        Self::from_response(Response::new(recv), send, None)
    }

    fn build(
        response: ResponseFuture,
        send: h2::SendStream<Bytes>,
        conn_task: Option<JoinHandle<()>>,
    ) -> Self {
        Self {
            send: Some(send),
            response: Some(Box::pin(response)),
            recv: None,
            pending: VecDeque::new(),
            pending_len: 0,
            write_chunk: WRITE_CHUNK,
            eof: false,
            read_error: None,
            request_gzip: false,
            gzip: None,
            conn_task,
        }
    }

    /// Copy up to `max` pending bytes into `out` and return how many went.
    pub(crate) fn serve(&mut self, out: &mut ReadBuf<'_>, max: usize) -> usize {
        let mut left = out.remaining().min(max).min(self.pending_len);
        let want = left;
        while left > 0 {
            let Some(front) = self.pending.front_mut() else {
                break;
            };
            let take = front.len().min(left);
            out.put_slice(&front[..take]);
            front.advance(take);
            self.pending_len -= take;
            left -= take;
            if front.is_empty() {
                self.pending.pop_front();
            }
        }
        let went = want - left;
        self.release(went);
        went
    }

    /// Repay `n` bytes that left `pending`. The window is only repaid when
    /// bytes actually leave our buffer: advertising buffered-but-unread data
    /// tells the peer it may keep sending into a reader that stopped, and
    /// the connection half of the window is shared with the pooled session.
    pub(crate) fn release(&mut self, n: usize) {
        if n > 0
            && let Some(recv) = self.recv.as_mut()
        {
            let _ = recv.flow_control().release_capacity(n);
        }
    }

    /// Drop `n` pending bytes without copying them.
    pub(crate) fn skip_pending(&mut self, mut n: usize) {
        let start = n;
        while n > 0 {
            let Some(front) = self.pending.front_mut() else {
                break;
            };
            let take = front.len().min(n);
            front.advance(take);
            self.pending_len -= take;
            n -= take;
            if front.is_empty() {
                self.pending.pop_front();
            }
        }
        self.release(start - n);
    }

    /// Register the current task before returning Pending. Never retain a
    /// caller's bytes while waiting: the next write may use a different buffer.
    pub(crate) fn poll_send_capacity(
        &mut self,
        cx: &mut Context<'_>,
        want: usize,
    ) -> Poll<io::Result<usize>> {
        let Some(send) = self.send.as_mut() else {
            return Poll::Ready(Err(io::Error::other("h2: stream send side closed")));
        };
        send.reserve_capacity(want);
        // poll_capacity notifies about changes, not already assigned credit.
        let available = send.capacity();
        if available > 0 {
            return Poll::Ready(Ok(available));
        }
        match ready!(send.poll_capacity(cx)) {
            Some(Ok(cap)) => Poll::Ready(Ok(cap)),
            Some(Err(e)) => Poll::Ready(Err(io::Error::other(format!("h2: capacity: {e}")))),
            None => Poll::Ready(Err(io::Error::other("h2: stream closed for writing"))),
        }
    }

    pub(crate) fn poll_send_credit_covered(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let Some(send) = self.send.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        send.poll_send_credit_covered(cx)
            .map_err(|e| io::Error::other(format!("h2: send credit: {e}")))
    }

    pub(crate) fn send_chunk(&mut self, chunk: Bytes) -> io::Result<()> {
        self.send
            .as_mut()
            .ok_or_else(|| io::Error::other("h2: stream send side closed"))?
            .send_data(chunk, false)
            .map_err(|e| io::Error::other(format!("h2: send_data: {e}")))
    }

    /// Wait for the next received chunk into `pending`.
    /// `Ok(false)` means the response body ended (EOF latched).
    pub(crate) fn poll_recv_more(
        &mut self,
        cx: &mut Context<'_>,
        check_head: impl FnOnce(&http::HeaderMap) -> io::Result<()>,
    ) -> Poll<io::Result<bool>> {
        if self.recv.is_none() {
            let Some(response) = self.response.as_mut() else {
                // Response already consumed; recv stream exhausted.
                self.eof = true;
                return Poll::Ready(Ok(false));
            };
            let resp = match ready!(response.as_mut().poll(cx)) {
                Ok(resp) => resp,
                Err(e) => {
                    return Poll::Ready(Err(io::Error::other(format!("h2: response: {e}"))));
                }
            };
            if resp.status().as_u16() != 200 {
                return Poll::Ready(Err(io::Error::other(format!(
                    "h2: unexpected status: {}",
                    resp.status()
                ))));
            }
            let checked = check_head(resp.headers());
            self.recv = Some(resp.into_body());
            self.response = None;
            checked?;
        }
        let recv = self.recv.as_mut().expect("recv set above");
        match recv.poll_data(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(chunk))) => {
                let len = chunk.len();
                // pushed as it arrived: no join, no copy of either side.
                // Capacity is repaid when the bytes leave `pending`, not
                // while we are still holding them.
                // An empty DATA event is not EOF. Keeping it in pending
                // would wake a reader with a nonempty deque and zero bytes.
                if len != 0 {
                    self.pending.push_back(chunk);
                    self.pending_len += len;
                }
                Poll::Ready(Ok(true))
            }
            Poll::Ready(Some(Err(e))) => {
                Poll::Ready(Err(io::Error::other(format!("h2: recv: {e}"))))
            }
            Poll::Ready(None) => {
                self.eof = true;
                Poll::Ready(Ok(false))
            }
        }
    }

    pub(crate) fn poll_recv_trailers(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<Option<http::HeaderMap>>> {
        let Some(recv) = self.recv.as_mut() else {
            return Poll::Ready(Ok(None));
        };
        recv.poll_trailers(cx)
            .map_err(|e| io::Error::other(format!("h2: recv trailers: {e}")))
    }

    pub(crate) fn is_eof(&self) -> bool {
        self.eof
    }

    /// Read into `out`, draining `pending` and pulling all available chunks
    /// from `recv` without blocking before returning. Returns `Ready(Ok(()))` if any
    /// bytes were placed into `out` or if EOF was reached. Returns `Pending` only if
    /// no bytes could be read and the stream is not at EOF.
    pub(crate) fn poll_read_into(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some(error) = self.read_error.take() {
            return Poll::Ready(Err(error));
        }
        let initial_filled = out.filled().len();
        loop {
            if !self.pending.is_empty() {
                self.serve(out, usize::MAX);
                if out.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
            }

            if self.eof {
                return Poll::Ready(Ok(()));
            }

            if self.recv.is_none() {
                let Some(response) = self.response.as_mut() else {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                };
                let resp = match ready!(response.as_mut().poll(cx)) {
                    Ok(resp) => resp,
                    Err(e) => {
                        return Poll::Ready(Err(io::Error::other(format!("h2: response: {e}"))));
                    }
                };
                if resp.status().as_u16() != 200 {
                    return Poll::Ready(Err(io::Error::other(format!(
                        "h2: unexpected status: {}",
                        resp.status()
                    ))));
                }
                if self.request_gzip
                    && super::xhttp_gzip::encoded(resp.headers())
                    && !resp.body().is_end_stream()
                {
                    self.gzip = Some(Box::new(super::xhttp_gzip::H2Decoder::new()));
                }
                self.recv = Some(resp.into_body());
                self.response = None;
            }

            let recv = self.recv.as_mut().expect("recv set above");
            if let Some(gzip) = &mut self.gzip {
                let result = gzip.poll_read(cx, recv, out, false);
                if matches!(result, Poll::Ready(Err(_))) {
                    self.eof = true;
                    self.recv = None;
                }
                return result;
            }
            match recv.poll_data(cx) {
                Poll::Ready(Some(Ok(mut chunk))) => {
                    let len = chunk.len();
                    let want = out.remaining();
                    // Only what reaches the caller right now is repaid; the
                    // tail waits in `pending` and is repaid by `serve`.
                    let served = want.min(len);
                    if served > 0 {
                        let _ = recv.flow_control().release_capacity(served);
                    }
                    if want >= len {
                        out.put_slice(&chunk);
                    } else if want > 0 {
                        out.put_slice(&chunk[..want]);
                        chunk.advance(want);
                        self.pending_len += chunk.len();
                        self.pending.push_back(chunk);
                        return Poll::Ready(Ok(()));
                    } else {
                        self.pending_len += len;
                        self.pending.push_back(chunk);
                        return Poll::Ready(Ok(()));
                    }
                }
                Poll::Ready(Some(Err(e))) => {
                    let error = io::Error::other(format!("h2: recv: {e}"));
                    if out.filled().len() > initial_filled {
                        // The caller can only consume bytes from a successful read.
                        self.read_error = Some(error);
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(None) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => {
                    if out.filled().len() > initial_filled {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Pending;
                }
            }
        }
    }

    /// Queue END_STREAM after all DATA already accepted by h2.
    pub(crate) fn poll_shutdown(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(mut send) = self.send.take()
            && let Err(e) = send.send_data(Bytes::new(), true)
        {
            return Poll::Ready(Err(io::Error::other(format!("h2: end stream: {e}"))));
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for H2Stream {
    fn drop(&mut self) {
        // Whatever is still in `pending` was counted against the shared
        // connection window: repay it, or a stream dropped with an unread
        // body shrinks the window the pooled session runs on for good.
        let unread = self.pending_len;
        self.release(unread);
        if let Some(mut send) = self.send.take() {
            send.send_reset(h2::Reason::CANCEL);
        }
        if let Some(task) = self.conn_task.take() {
            task.abort();
        }
    }
}

/// Serve `buf`-style state machines over [`H2Stream`]: reads drain `pending`,
/// writes hand only the accepted prefix to the H2 driver.
pub(crate) struct H2Io {
    pub(crate) h2: H2Stream,
}

impl AsyncRead for H2Io {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.h2.poll_read_into(cx, out)
    }
}

impl AsyncWrite for H2Io {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let want = buf.len().min(self.h2.write_chunk);
        let capacity = ready!(self.h2.poll_send_capacity(cx, want))?;
        let take = capacity.min(want);
        self.h2.send_chunk(copy_upload(&buf[..take]))?;
        // A short write commits only its prefix. Leave queued DATA covered,
        // but don't claim future connection credit for a suffix the caller
        // might never submit again.
        if take < want
            && let Some(send) = self.h2.send.as_mut()
        {
            send.reserve_capacity(0);
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: std::pin::Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // A cancelled Pending write can still have an outstanding reservation.
        // h2 retains the credit needed for DATA it has already accepted.
        if let Some(send) = self.get_mut().h2.send.as_mut() {
            send.reserve_capacity(0);
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.h2.poll_shutdown(cx)
    }
}

#[cfg(test)]
mod backpressure_tests {
    use super::*;

    #[test]
    fn concurrent_upload_owners_preserve_live_slices_across_pool_reuse() {
        let barrier = std::sync::Barrier::new(16);
        std::thread::scope(|scope| {
            for worker in 0..16u8 {
                let barrier = &barrier;
                scope.spawn(move || {
                    for round in 0..64u8 {
                        let size = if round % 2 == 0 { 8192 } else { WRITE_CHUNK };
                        let marker = worker.wrapping_mul(17).wrapping_add(round);
                        let mut buffer = upload_buffer(size);
                        buffer.resize(size, marker);
                        let bytes = own_upload_buffer(buffer, size);
                        let slice = bytes.slice(1..size - 1);
                        drop(bytes);
                        barrier.wait();
                        // Reusing other storage must not overwrite a live H2 slice.
                        let mut other = upload_buffer(size);
                        other.resize(size, !marker);
                        let other = own_upload_buffer(other, size);
                        assert!(slice.iter().all(|byte| *byte == marker));
                        assert!(other.iter().all(|byte| *byte == !marker));
                        drop(other);
                        drop(slice);
                        barrier.wait();
                    }
                });
            }
        });
    }

    #[test]
    fn upload_owner_returns_storage_only_after_the_last_h2_slice() {
        let pool = Box::leak(Box::new(crate::bufpool::Pool::new()));
        let storage = vec![0x5a; 8192];
        let pointer = storage.as_ptr();
        let bytes = Bytes::from_owner(UploadOwner {
            bytes: storage,
            pool,
        });
        let slice = bytes.slice(100..300);
        let clone = slice.clone();
        drop(bytes);
        drop(slice);
        assert!(pool.take().is_empty());
        assert!(clone.iter().all(|b| *b == 0x5a));
        assert_eq!(pool.take().capacity(), 0);
        drop(clone);
        let returned = pool.take();
        assert!(returned.is_empty());
        assert_eq!(returned.as_ptr(), pointer);
        assert!(returned.capacity() >= 8192);
    }
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use std::time::Duration;
    use tokio::io::AsyncReadExt;

    async fn cancel_at_window_boundary(available: usize) {
        use tokio::io::AsyncWriteExt;
        tokio::time::timeout(Duration::from_secs(3), async {
            let (client, server) = tokio::io::duplex(4096);
            let (resume, wait) = tokio::sync::oneshot::channel();
            let peer = tokio::spawn(async move {
                let mut conn = h2::server::Builder::new()
                    .initial_window_size(4)
                    .handshake::<_, Bytes>(server)
                    .await
                    .unwrap();
                let (request, mut respond) = conn.accept().await.unwrap().unwrap();
                let _send = respond
                    .send_response(http::Response::new(()), false)
                    .unwrap();
                let collect = async move {
                    let mut recv = request.into_body();
                    wait.await.unwrap();
                    let mut bytes = Vec::new();
                    while let Some(part) = recv.data().await {
                        let part = part.unwrap();
                        bytes.extend_from_slice(&part);
                        recv.flow_control().release_capacity(part.len()).unwrap();
                    }
                    bytes
                };
                tokio::select! {
                    bytes = collect => bytes,
                    _ = conn.accept() => panic!("unexpected connection end"),
                }
            });
            let (mut client, conn) = h2::client::handshake(client).await.unwrap();
            let driver = tokio::spawn(conn);
            let (response, send) = client.send_request(http::Request::new(()), false).unwrap();
            // Response headers follow the peer's SETTINGS. No WINDOW_UPDATE
            // can arrive before resume because the peer defers consumption.
            let _response = response.await.unwrap();
            let mut writer = H2Io {
                h2: H2Stream::upload_only(send),
            };
            let mut expected = b"abcd"[..4 - available].to_vec();
            writer.write_all(&expected).await.unwrap();
            let mut cx = Context::from_waker(std::task::Waker::noop());
            let mut writer = Pin::new(&mut writer);
            if available > 0 {
                let n = writer.as_mut().poll_write(&mut cx, b"partial");
                assert!(matches!(n, Poll::Ready(Ok(n)) if n == available), "{n:?}");
                expected.extend_from_slice(&b"partial"[..available]);
            }
            assert!(
                writer
                    .as_mut()
                    .poll_write(&mut cx, b"cancelled")
                    .is_pending()
            );
            resume.send(()).unwrap();
            assert_eq!(writer.write(b"!").await.unwrap(), 1);
            expected.push(b'!');
            writer.flush().await.unwrap();
            writer.shutdown().await.unwrap();
            assert_eq!(peer.await.unwrap(), expected);
            driver.abort();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn h2_cancel_pending_zero_window() {
        cancel_at_window_boundary(0).await;
    }

    #[tokio::test]
    async fn h2_cancel_pending_partial_window() {
        cancel_at_window_boundary(2).await;
    }

    #[tokio::test]
    async fn short_write_releases_unused_connection_credit() {
        // Keep the driver parked to control all 65535 bytes of connection
        // credit without races with peer WINDOW_UPDATE or stream closure.
        let (client, _peer) = tokio::io::duplex(1024);
        let (mut client, mut driver) = h2::client::handshake(client).await.unwrap();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let (_first, send) = client.send_request(http::Request::new(()), false).unwrap();
        assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
        let (_second, mut other) = client.send_request(http::Request::new(()), false).unwrap();
        assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
        other.reserve_capacity(65534);
        assert_eq!(other.capacity(), 65534);
        let mut writer = H2Io {
            h2: H2Stream::upload_only(send),
        };
        let short = Pin::new(&mut writer).poll_write(&mut cx, b"partial");
        assert!(matches!(short, Poll::Ready(Ok(1))), "{short:?}");
        // The caller accepts the short count and never retries the suffix.
        // Returning a byte to the connection must let the other stream use it.
        other.reserve_capacity(65533);
        other.reserve_capacity(65534);
        assert_eq!(other.capacity(), 65534);
    }

    #[tokio::test]
    async fn cancel_pending_then_flush_returns_connection_credit() {
        let (client, _peer) = tokio::io::duplex(1024);
        let (mut client, mut driver) = h2::client::handshake(client).await.unwrap();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let (_first, send) = client.send_request(http::Request::new(()), false).unwrap();
        assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
        let (_second, mut other) = client.send_request(http::Request::new(()), false).unwrap();
        assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
        other.reserve_capacity(65535);
        assert_eq!(other.capacity(), 65535);
        let mut writer = H2Io {
            h2: H2Stream::upload_only(send),
        };
        let write = Pin::new(&mut writer).poll_write(&mut cx, b"discard");
        assert!(write.is_pending());
        let flush = Pin::new(&mut writer).poll_flush(&mut cx);
        assert!(matches!(flush, Poll::Ready(Ok(()))));
        // The cancelled write must not claim any newly released capacity.
        other.reserve_capacity(0);
        other.reserve_capacity(65535);
        assert_eq!(other.capacity(), 65535);
    }

    #[tokio::test]
    async fn assigned_capacity_does_not_require_another_window_update() {
        use tokio::io::AsyncWriteExt;
        let (client, server) = tokio::io::duplex(1024);
        let server_task = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server).await.unwrap();
            let (request, mut respond) = conn.accept().await.unwrap().unwrap();
            let _send = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            let _recv = request.into_body();
            while conn.accept().await.is_some() {}
        });
        let (mut send, connection) = h2::client::handshake(client).await.unwrap();
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        let (_, mut stream) = send.send_request(http::Request::new(()), false).unwrap();
        stream.reserve_capacity(8192);
        let capacity = std::future::poll_fn(|cx| stream.poll_capacity(cx))
            .await
            .unwrap()
            .unwrap();
        assert!(capacity >= 3);
        let mut writer = H2Io {
            h2: H2Stream::upload_only(stream),
        };
        tokio::time::timeout(Duration::from_secs(1), writer.write_all(b"abc"))
            .await
            .expect("already assigned capacity must be spendable")
            .unwrap();
        drop(writer);
        drop(send);
        driver.abort();
        server_task.abort();
    }

    #[tokio::test]
    async fn large_uploads_use_bounded_writes_and_preserve_payload() {
        use tokio::io::AsyncWriteExt;
        for grpc in [false, true] {
            let (client, server) = tokio::io::duplex(1024);
            let server_task = tokio::spawn(async move {
                let mut conn = h2::server::handshake(server).await.unwrap();
                let (request, mut respond) = conn.accept().await.unwrap().unwrap();
                let send = respond
                    .send_response(http::Response::new(()), false)
                    .unwrap();
                let mut writer: crate::inbound::AnyStream = if grpc {
                    super::super::grpc::server(request.into_body(), send)
                } else {
                    Box::new(H2Io {
                        h2: H2Stream::server(request.into_body(), send),
                    })
                };
                let upload = tokio::spawn(async move {
                    let payload = vec![0x5a; 1024 * 1024];
                    let n = writer.write(&payload).await.unwrap();
                    assert!(n > 0 && n <= WRITE_CHUNK);
                    writer.write_all(&payload[n..]).await.unwrap();
                    writer.shutdown().await.unwrap();
                });
                while conn.accept().await.is_some() {}
                upload.await.unwrap();
            });
            let (mut send, connection) = h2::client::handshake(client).await.unwrap();
            let driver = tokio::spawn(async move {
                let _ = connection.await;
            });
            let (response, stream) = send.send_request(http::Request::new(()), true).unwrap();
            let mut reader = H2Io {
                h2: H2Stream::new(response, stream, driver),
            };
            let mut raw = Vec::new();
            tokio::time::timeout(Duration::from_secs(10), reader.read_to_end(&mut raw))
                .await
                .unwrap()
                .unwrap();
            if grpc {
                let mut payload_len = 0;
                let mut wire = raw.as_slice();
                while !wire.is_empty() {
                    assert_eq!(wire[0], 0);
                    let frame_len = u32::from_be_bytes(wire[1..5].try_into().unwrap()) as usize;
                    assert!(frame_len + 5 <= WRITE_CHUNK);
                    assert_eq!(wire[5], 0x0a);
                    let mut at = 6;
                    let mut len = 0usize;
                    let mut shift = 0;
                    loop {
                        let b = wire[at];
                        at += 1;
                        len |= usize::from(b & 0x7f) << shift;
                        if b & 0x80 == 0 {
                            break;
                        }
                        shift += 7;
                    }
                    assert_eq!(at + len, frame_len + 5);
                    assert!(wire[at..at + len].iter().all(|b| *b == 0x5a));
                    payload_len += len;
                    wire = &wire[frame_len + 5..];
                }
                assert_eq!(payload_len, 1024 * 1024);
            } else {
                assert_eq!(raw, vec![0x5a; 1024 * 1024]);
            }
            drop(reader);
            drop(send);
            tokio::time::timeout(Duration::from_secs(3), server_task)
                .await
                .unwrap()
                .unwrap();
        }
    }

    #[tokio::test]
    async fn unread_body_stops_sender_and_drain_reopens_the_window() {
        const WINDOW: usize = 32 * 1024;
        const BODY: usize = WINDOW * 8;
        let (client, server) = tokio::io::duplex(128 * 1024);
        let sent = Arc::new(AtomicUsize::new(0));
        let count = sent.clone();
        let server_task = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server).await.unwrap();
            let (_, mut respond) = conn.accept().await.unwrap().unwrap();
            let mut stream = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            let sender = tokio::spawn(async move {
                let mut remaining = BODY;
                while remaining > 0 {
                    stream.reserve_capacity(remaining);
                    let capacity = if stream.capacity() > 0 {
                        stream.capacity()
                    } else {
                        std::future::poll_fn(|cx| stream.poll_capacity(cx))
                            .await
                            .unwrap()
                            .unwrap()
                    };
                    if capacity == 0 {
                        continue;
                    }
                    let len = capacity.min(remaining).min(16 * 1024);
                    remaining -= len;
                    stream
                        .send_data(Bytes::from(vec![0x5a; len]), remaining == 0)
                        .unwrap();
                    count.fetch_add(len, Ordering::SeqCst);
                }
            });
            while conn.accept().await.is_some() {}
            sender.await.unwrap();
        });
        let (mut send, connection) = h2::client::Builder::new()
            .initial_window_size(WINDOW as u32)
            .initial_connection_window_size((WINDOW * 2) as u32)
            .handshake(client)
            .await
            .unwrap();
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        let (response, stream) = send.send_request(http::Request::new(()), true).unwrap();
        let mut io = H2Io {
            h2: H2Stream::new(response, stream, driver),
        };
        let mut first = [0u8; 1];
        tokio::time::timeout(Duration::from_secs(3), io.read_exact(&mut first))
            .await
            .expect("first byte deadline")
            .unwrap();
        assert_eq!(first, [0x5a]);
        // Poll without consuming, as gRPC's header parser does while buffering.
        tokio::time::timeout(
            Duration::from_secs(3),
            std::future::poll_fn(|cx| io.h2.poll_recv_more(cx, |_| Ok(()))),
        )
        .await
        .expect("buffer second frame deadline")
        .unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(sent.load(Ordering::SeqCst) <= WINDOW + 1);
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), io.read_to_end(&mut rest))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rest.len() + 1, BODY);
        assert!(rest.iter().all(|byte| *byte == 0x5a));
        drop(io);
        drop(send);
        server_task.abort();
    }
}

#[cfg(test)]
mod settings_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Reads one HTTP/2 frame: `(type, flags, stream id, payload)`.
    async fn read_frame<R: AsyncRead + Unpin>(io: &mut R) -> (u8, u8, u32, Vec<u8>) {
        let mut head = [0u8; 9];
        io.read_exact(&mut head).await.expect("frame header");
        let len = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
        let stream = u32::from_be_bytes([head[5] & 0x7f, head[6], head[7], head[8]]);
        let mut payload = vec![0u8; len];
        io.read_exact(&mut payload).await.expect("frame payload");
        (head[3], head[4], stream, payload)
    }

    #[tokio::test]
    async fn body_data_is_delivered_before_a_queued_reset() {
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            let (client_io, mut peer) = tokio::io::duplex(4096);
            let (mut client, connection) = h2::client::handshake(client_io).await.unwrap();
            let driver = tokio::spawn(async move {
                let _ = connection.await;
            });
            let (response, send) = client.send_request(http::Request::new(()), true).unwrap();

            let mut preface = [0; 24];
            peer.read_exact(&mut preface).await.unwrap();
            let (kind, _, stream, _) = read_frame(&mut peer).await;
            assert_eq!((kind, stream), (0x4, 0));
            peer.write_all(&[0, 0, 0, 0x4, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            loop {
                let (kind, _, stream, _) = read_frame(&mut peer).await;
                if kind == 0x1 {
                    assert_eq!(stream, 1);
                    break;
                }
            }

            peer.write_all(&[
                // Response headers with the indexed :status 200.
                0, 0, 1, 0x1, 0x4, 0, 0, 0, 1, 0x88,
                // DATA still waiting to be collected by the caller.
                0, 0, 4, 0x0, 0, 0, 0, 0, 1, b't', b'a', b'i', b'l', // RST_STREAM (CANCEL).
                0, 0, 4, 0x3, 0, 0, 0, 0, 1, 0, 0, 0, 8, // PING.
                0, 0, 8, 0x6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8,
            ])
            .await
            .unwrap();
            // The ACK proves the client driver has already processed DATA and RST.
            loop {
                let (kind, flags, stream, payload) = read_frame(&mut peer).await;
                if (kind, flags, stream) == (0x6, 1, 0) {
                    assert_eq!(payload, [1, 2, 3, 4, 5, 6, 7, 8]);
                    break;
                }
            }

            let mut io = H2Io {
                h2: H2Stream::new(response, send, driver),
            };
            let mut buf = [0; 32];
            let n = io.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"tail");
            assert_eq!(io.read(&mut []).await.unwrap(), 0);
            let error = io.read(&mut buf).await.unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("h2: recv: stream error received: {}", h2::Reason::CANCEL)
            );
        })
        .await
        .expect("HTTP/2 reset fixture completed");
    }

    fn settings_of(payload: &[u8]) -> Vec<(u16, u32)> {
        payload
            .chunks(6)
            .map(|c| {
                (
                    u16::from_be_bytes([c[0], c[1]]),
                    u32::from_be_bytes([c[2], c[3], c[4], c[5]]),
                )
            })
            .collect()
    }

    /// What Go's HTTP/2 client opens with, which is what we must open with:
    /// the preface, a SETTINGS frame holding exactly ENABLE_PUSH 0,
    /// INITIAL_WINDOW_SIZE 4 MiB, MAX_FRAME_SIZE 16 KiB and
    /// MAX_HEADER_LIST_SIZE 10 MiB in identifier order, then a connection
    /// WINDOW_UPDATE raising the window to 1 GiB -- all before the server has
    /// said anything.
    #[tokio::test]
    async fn the_client_opens_with_gos_settings() {
        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let handshake = tokio::spawn(async move {
            let _ = client_builder().handshake::<_, Bytes>(client_io).await;
        });

        let mut preface = [0u8; 24];
        server_io.read_exact(&mut preface).await.expect("preface");
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");

        let (kind, flags, stream, payload) = read_frame(&mut server_io).await;
        assert_eq!((kind, flags, stream), (0x4, 0, 0), "SETTINGS frame");
        assert_eq!(
            settings_of(&payload),
            vec![
                (0x2, 0),
                (0x4, GO_STREAM_WINDOW),
                (0x5, GO_MAX_FRAME),
                (0x6, GO_MAX_HEADER_LIST),
            ]
        );

        let (kind, _, stream, payload) = read_frame(&mut server_io).await;
        assert_eq!((kind, stream), (0x8, 0), "connection WINDOW_UPDATE");
        assert_eq!(
            u32::from_be_bytes(payload.try_into().expect("4-byte delta")),
            GO_CONN_WINDOW - MIN_WINDOW
        );

        handshake.abort();
        let _ = server_io.shutdown().await;
    }

    /// The names of the header fields of the first HEADERS frame a client
    /// sends, in the order they are encoded, decoded with a plain HPACK
    /// decoder (the fields here are all literal, never indexed away).
    async fn first_header_names(builder: h2::client::Builder, uri: &str) -> Vec<&'static str> {
        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let uri = uri.to_string();
        let handshake = tokio::spawn(async move {
            let Ok((send, connection)) = builder.handshake::<_, Bytes>(client_io).await else {
                return;
            };
            tokio::spawn(async move {
                let _ = connection.await;
            });
            let mut send = match send.ready().await {
                Ok(send) => send,
                Err(_) => return,
            };
            let request = http::Request::builder()
                .method("POST")
                .uri(uri)
                .body(())
                .expect("request");
            let _ = send.send_request(request, false);
            std::future::pending::<()>().await;
        });

        let mut preface = [0u8; 24];
        server_io.read_exact(&mut preface).await.expect("preface");
        // our SETTINGS and WINDOW_UPDATE, then the server's SETTINGS so the
        // client may open a stream
        let _ = read_frame(&mut server_io).await;
        let _ = read_frame(&mut server_io).await;
        server_io
            .write_all(&[0, 0, 0, 0x4, 0, 0, 0, 0, 0])
            .await
            .expect("server settings");
        let names = loop {
            let (kind, _, stream, payload) = read_frame(&mut server_io).await;
            // skip the SETTINGS ack and anything else before the request
            if kind == 0x1 && stream != 0 {
                break payload;
            }
        };

        handshake.abort();
        pseudo_names(&names)
    }

    /// The pseudo-header names of an HPACK block, in encoding order. The first
    /// HEADERS frame of a connection starts with an empty dynamic table, so
    /// every pseudo-header is either an indexed static entry (1..=7) or a
    /// literal naming one of those indices -- enough to read their order
    /// without a full HPACK decoder.
    fn pseudo_names(block: &[u8]) -> Vec<&'static str> {
        fn static_name(index: u8) -> Option<&'static str> {
            Some(match index {
                1 => ":authority",
                2 | 3 => ":method",
                4 | 5 => ":path",
                6 | 7 => ":scheme",
                _ => return None,
            })
        }
        /// An integer with an `n`-bit prefix (RFC 7541 section 5.1).
        fn integer(block: &[u8], at: &mut usize, mask: u8) -> usize {
            let mut value = usize::from(block[*at] & mask);
            *at += 1;
            if value == usize::from(mask) {
                let mut shift = 0;
                loop {
                    let byte = block[*at];
                    *at += 1;
                    value += usize::from(byte & 0x7f) << shift;
                    shift += 7;
                    if byte & 0x80 == 0 {
                        break;
                    }
                }
            }
            value
        }
        /// Skips one length-prefixed string (Huffman coded or not).
        fn skip_string(block: &[u8], at: &mut usize) {
            let len = integer(block, at, 0x7f);
            *at += len;
        }

        let mut names = Vec::new();
        let mut at = 0;
        while at < block.len() {
            let first = block[at];
            if first & 0x80 != 0 {
                // indexed header field: name and value both from the table
                let index = integer(block, &mut at, 0x7f);
                if let Some(name) = static_name(index as u8) {
                    names.push(name);
                }
                continue;
            }
            if first & 0xe0 == 0x20 {
                // dynamic table size update: no field follows
                integer(block, &mut at, 0x1f);
                continue;
            }
            // literal header field; the prefix width depends on the form
            let mask = if first & 0x40 != 0 { 0x3f } else { 0x0f };
            let index = integer(block, &mut at, mask);
            if index == 0 {
                // the name is spelled out
                skip_string(block, &mut at);
            } else if let Some(name) = static_name(index as u8) {
                names.push(name);
            }
            skip_string(block, &mut at);
        }
        names
    }

    /// XHTTP, the HTTP/2 transport and the h2 mux imitate Go's `net/http`
    /// client, which encodes `:authority`, `:method`, `:path`, `:scheme`.
    #[tokio::test]
    async fn the_client_sends_pseudo_headers_in_gos_order() {
        let names = first_header_names(client_builder(), "https://example.com/tunnel").await;
        assert_eq!(
            &names[..4],
            [":authority", ":method", ":path", ":scheme"],
            "{names:?}"
        );
    }

    /// The gRPC transport imitates grpc-go, which encodes `:method`,
    /// `:scheme`, `:path`, `:authority`.
    #[tokio::test]
    async fn the_grpc_client_sends_pseudo_headers_in_grpc_gos_order() {
        let names = first_header_names(grpc_client_builder(), "https://example.com/svc/Tun").await;
        assert_eq!(
            &names[..4],
            [":method", ":scheme", ":path", ":authority"],
            "{names:?}"
        );
    }

    #[tokio::test]
    #[ignore = "throughput probe"]
    async fn throughput_probe() {
        use crate::inbound::AnyStream;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        const TOTAL: usize = 512 * 1024 * 1024;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut conn = server_builder().handshake::<_, Bytes>(tcp).await.unwrap();
            let (request, mut respond) = conn.accept().await.unwrap().unwrap();
            let send = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            let upload = tokio::spawn(async move {
                let mut writer: AnyStream = Box::new(H2Io {
                    h2: H2Stream::server(request.into_body(), send),
                });
                let chunk = vec![0x5a; 256 * 1024];
                let mut left = TOTAL;
                while left > 0 {
                    let n = chunk.len().min(left);
                    writer.write_all(&chunk[..n]).await.unwrap();
                    left -= n;
                }
                writer.shutdown().await.unwrap();
            });
            while conn.accept().await.is_some() {}
            upload.await.unwrap();
        });
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut send, connection) = client_builder().handshake(tcp).await.unwrap();
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        let (response, stream) = send.send_request(http::Request::new(()), true).unwrap();
        let mut reader = H2Io {
            h2: H2Stream::new(response, stream, driver),
        };
        let started = std::time::Instant::now();
        let mut buf = vec![0u8; 256 * 1024];
        let mut got = 0usize;
        loop {
            let n = reader.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            got += n;
        }
        let took = started.elapsed();
        assert_eq!(got, TOTAL);
        println!(
            "stream window {} conn window {} max frame {}: {:.2} Gbit/s ({:?})",
            client_stream_window(),
            client_conn_window(),
            GO_MAX_FRAME,
            (got as f64 * 8.0) / took.as_secs_f64() / 1e9,
            took
        );
        server.abort();
    }

    /// The server half keeps the throughput windows: it is not imitating a
    /// client, and a 16 KiB frame cap there would cost downloads.
    #[tokio::test]
    async fn the_server_keeps_its_own_windows() {
        let (server_side, mut client_side) = tokio::io::duplex(64 * 1024);
        let handshake = tokio::spawn(async move {
            let _ = server_builder().handshake::<_, Bytes>(server_side).await;
        });
        client_side
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            .await
            .expect("preface");
        // an empty client SETTINGS, so the server may send its own
        client_side
            .write_all(&[0, 0, 0, 0x4, 0, 0, 0, 0, 0])
            .await
            .expect("client settings");
        let (kind, _, _, payload) = read_frame(&mut client_side).await;
        assert_eq!(kind, 0x4, "SETTINGS frame");
        let settings = settings_of(&payload);
        assert!(
            settings.contains(&(0x4, STREAM_WINDOW)) && settings.contains(&(0x5, MAX_FRAME)),
            "server settings changed: {settings:?}"
        );
        handshake.abort();
    }
}

// ---------------------------------------------------------------------------
// Pooled HTTP/2 connections, shared by every transport that speaks HTTP/2:
// XHTTP, gRPC and the HTTP/2 transport. One connection carries several
// tunnels, as one Go client's does -- Xray's gRPC dialer keeps a single
// `ClientConn` per destination in its `globalDialerMap` and its XHTTP
// transport multiplexes over an `http2.Transport` pool -- so a node sees one
// TLS handshake where ours used to show one per tunnel.
// ---------------------------------------------------------------------------

pub(crate) struct H2Counter {
    active: std::sync::atomic::AtomicUsize,
    notify: std::sync::Arc<tokio::sync::Notify>,
    activity: tokio::sync::Notify,
    xmux: Option<super::xmux::Lifetime>,
    retiring: std::sync::atomic::AtomicBool,
}

impl H2Counter {
    pub(crate) fn try_take_packet(&self) -> bool {
        self.xmux
            .as_ref()
            .is_none_or(|limits| limits.try_take_packet())
    }

    fn retire(&self) {
        self.retiring
            .store(true, std::sync::atomic::Ordering::Release);
        self.activity.notify_waiters();
    }

    async fn retired_and_idle(&self) -> &'static str {
        loop {
            let notified = self.activity.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.retiring.load(std::sync::atomic::Ordering::Acquire) && !self.has_streams() {
                return "xmux client retired";
            }
            notified.await;
        }
    }

    fn add_stream(&self) {
        if self.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0 {
            self.activity.notify_waiters();
        }
    }

    fn release_stream(&self) {
        if self.fetch_sub(1, std::sync::atomic::Ordering::Relaxed) == 1 {
            self.activity.notify_waiters();
        }
        self.notify.notify_waiters();
    }

    fn has_streams(&self) -> bool {
        self.active.load(std::sync::atomic::Ordering::Relaxed) != 0
    }

    async fn wait_for_streams(&self, active: bool) {
        loop {
            let notified = self.activity.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.has_streams() == active {
                return;
            }
            notified.await;
        }
    }
}

impl std::ops::Deref for H2Counter {
    type Target = std::sync::atomic::AtomicUsize;
    fn deref(&self) -> &Self::Target {
        &self.active
    }
}

struct PooledClient {
    client: h2::client::SendRequest<Bytes>,
    active_streams: std::sync::Arc<H2Counter>,
}

struct H2PoolState {
    clients: Vec<PooledClient>,
    active_dials: usize,
}

pub(crate) struct H2Pool {
    xmux: Option<super::xmux::XmuxConfig>,
    state: std::sync::Mutex<H2PoolState>,
    notify: std::sync::Arc<tokio::sync::Notify>,
}

pub(crate) enum H2Acquire {
    Ready(h2::client::SendRequest<Bytes>, std::sync::Arc<H2Counter>),
    NeedDial(H2DialGuard),
}

pub(crate) struct H2DialGuard(std::sync::Arc<H2Pool>);

impl Drop for H2DialGuard {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().expect("h2 pool");
        state.active_dials -= 1;
        drop(state);
        self.0.notify.notify_waiters();
    }
}

pub(crate) struct TrackedStream {
    inner: AnyStream,
    counter: std::sync::Arc<H2Counter>,
}

impl TrackedStream {
    /// A stream on a pooled connection: the counter it holds is what keeps
    /// that connection out of the idle close while this stream lives.
    pub(crate) fn new(inner: AnyStream, counter: std::sync::Arc<H2Counter>) -> Self {
        Self { inner, counter }
    }
}

impl Drop for TrackedStream {
    fn drop(&mut self) {
        self.counter.release_stream();
    }
}

impl tokio::io::AsyncRead for TrackedStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for TrackedStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub(crate) struct CounterGuard(Option<std::sync::Arc<H2Counter>>);

impl CounterGuard {
    pub(crate) fn new(c: std::sync::Arc<H2Counter>) -> Self {
        Self(Some(c))
    }

    pub(crate) fn counter(&self) -> &std::sync::Arc<H2Counter> {
        self.0.as_ref().expect("counter present")
    }

    pub(crate) fn into_inner(mut self) -> std::sync::Arc<H2Counter> {
        self.0.take().expect("counter present")
    }
}

impl Drop for CounterGuard {
    fn drop(&mut self) {
        if let Some(c) = self.0.take() {
            c.release_stream();
        }
    }
}

impl H2Pool {
    pub(crate) fn new() -> Self {
        Self::new_with_xmux(None)
    }

    pub(crate) fn new_xmux(config: super::xmux::XmuxConfig) -> Self {
        Self::new_with_xmux(Some(config))
    }

    fn new_with_xmux(xmux: Option<super::xmux::XmuxConfig>) -> Self {
        Self {
            xmux,
            state: std::sync::Mutex::new(H2PoolState {
                clients: Vec::new(),
                active_dials: 0,
            }),
            notify: std::sync::Arc::new(tokio::sync::Notify::new()),
        }
    }

    pub(crate) async fn acquire(
        self: &std::sync::Arc<Self>,
        max_conns: usize,
        max_concurrency: usize,
    ) -> H2Acquire {
        self.acquire_requests(max_conns, max_concurrency, 0).await
    }

    pub(crate) async fn acquire_requests(
        self: &std::sync::Arc<Self>,
        max_conns: usize,
        max_concurrency: usize,
        requests: i32,
    ) -> H2Acquire {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let candidate = {
                let mut guard = self.state.lock().expect("h2 pool");

                if self.xmux.is_some() {
                    guard.clients.retain(|client| {
                        let counter = &client.active_streams;
                        let reusable = counter
                            .xmux
                            .as_ref()
                            .is_none_or(|limits| limits.can_reuse());
                        if !reusable {
                            counter.retire();
                        }
                        reusable
                    });
                }
                let chosen = guard
                    .clients
                    .iter()
                    .filter_map(|client| {
                        let active = client
                            .active_streams
                            .load(std::sync::atomic::Ordering::Relaxed);
                        (max_concurrency == 0 || active < max_concurrency)
                            .then_some((client, active))
                    })
                    .min_by_key(|(_, active)| *active);
                if (max_concurrency == 0 || chosen.is_none())
                    && guard.clients.len() + guard.active_dials < max_conns
                {
                    guard.active_dials += 1;
                    return H2Acquire::NeedDial(H2DialGuard(self.clone()));
                }
                chosen.map(|(chosen, _)| {
                    let counter = chosen.active_streams.clone();
                    if let Some(limits) = &counter.xmux {
                        limits.take_use();
                        limits.take_requests(requests);
                    }
                    counter.add_stream();
                    (chosen.client.clone(), counter)
                })
            };

            let Some((candidate, active_streams)) = candidate else {
                notified.await;
                continue;
            };

            let stream_guard = CounterGuard::new(active_streams.clone());
            let client = candidate;
            match client.ready().await {
                Ok(client) => {
                    return H2Acquire::Ready(client, stream_guard.into_inner());
                }
                Err(_) => {
                    drop(stream_guard);
                    self.evict(&active_streams).await;
                }
            }
        }
    }

    /// How many dial reservations are outstanding, for the tests that check a
    /// cancelled dial gives its slot back.
    #[cfg(test)]
    pub(crate) fn active_dials(&self) -> usize {
        self.state.lock().expect("h2 pool").active_dials
    }

    /// How many pooled connections the pool holds.
    #[cfg(test)]
    pub(crate) fn pooled(&self) -> usize {
        self.state.lock().expect("h2 pool").clients.len()
    }

    pub(crate) async fn evict(&self, active_streams: &std::sync::Arc<H2Counter>) {
        let mut guard = self.state.lock().expect("h2 pool");
        guard
            .clients
            .retain(|c| !std::sync::Arc::ptr_eq(&c.active_streams, active_streams));
        drop(guard);
        self.notify.notify_waiters();
    }

    pub(crate) async fn finish_dial(
        &self,
        client: Option<h2::client::SendRequest<Bytes>>,
        max_conns: usize,
    ) -> Option<std::sync::Arc<H2Counter>> {
        self.finish_dial_requests(client, max_conns, 0).await
    }

    pub(crate) async fn finish_dial_requests(
        &self,
        client: Option<h2::client::SendRequest<Bytes>>,
        max_conns: usize,
        requests: i32,
    ) -> Option<std::sync::Arc<H2Counter>> {
        let mut guard = self.state.lock().expect("h2 pool");
        let mut counter = None;
        if let Some(c) = client {
            let xmux = self.xmux.map(|config| {
                let limits = config.lifetime();
                limits.take_use();
                limits.take_requests(requests);
                limits
            });
            let cnt = std::sync::Arc::new(H2Counter {
                active: std::sync::atomic::AtomicUsize::new(1),
                notify: self.notify.clone(),
                activity: tokio::sync::Notify::new(),
                xmux,
                retiring: std::sync::atomic::AtomicBool::new(false),
            });
            if guard.clients.len() >= max_conns {
                let old = guard.clients.remove(0);
                if self.xmux.is_some() {
                    old.active_streams.retire();
                }
            }
            guard.clients.push(PooledClient {
                client: c,
                active_streams: cnt.clone(),
            });
            counter = Some(cnt);
        }
        drop(guard);
        self.notify.notify_waiters();
        counter
    }
}

/// How long a pooled HTTP/2 connection waits for a PING answer. Xray takes
/// the `http2.Transport` default, 15 s.
pub(crate) const H2_PING_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// How long a pooled connection with no stream on it is kept. Xray hands its
/// HTTP/2 and HTTP/1 transports `net.ConnIdleTimeout`, 300 s; without it a
/// connection nobody uses is kept alive by its own PINGs for as long as the
/// process runs, which is both a connection the server holds open for nothing
/// and a 45 s heartbeat an observer can follow long after the traffic stops.
/// `XRUST_H2_IDLE_SECS` overrides it; 0 keeps connections forever.
pub(crate) const H2_CONN_IDLE: std::time::Duration = std::time::Duration::from_secs(300);

pub(crate) fn h2_conn_idle() -> Option<std::time::Duration> {
    static IDLE: std::sync::OnceLock<Option<std::time::Duration>> = std::sync::OnceLock::new();
    *IDLE.get_or_init(|| {
        match crate::env_var("H2_IDLE_SECS").and_then(|v| v.trim().parse::<u64>().ok()) {
            Some(0) => None,
            Some(secs) => Some(std::time::Duration::from_secs(secs)),
            None => Some(H2_CONN_IDLE),
        }
    })
}

/// Completes once this connection has stood at zero streams for `limit`.
/// Pool-wide notifications also fire when other connections release streams.
async fn h2_idle_expired(counter: &H2Counter, limit: std::time::Duration) -> &'static str {
    loop {
        let notified = counter.activity.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if counter.load(std::sync::atomic::Ordering::Relaxed) > 0 {
            notified.await;
            continue;
        }
        if tokio::time::timeout(limit, notified).await.is_err()
            && counter.load(std::sync::atomic::Ordering::Relaxed) == 0
        {
            return "idle with no streams";
        }
    }
}

#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn h2_idle_timeout_ignores_sibling_activity_and_restarts_after_own_stream() {
    use std::{sync::Arc, time::Duration};

    let pool = Arc::new(H2Pool::new());
    let add_connection = || async {
        let (client, peer) = tokio::io::duplex(4096);
        let (send, connection, _) = h2_handshake(Box::new(client), &client_builder(), "test")
            .await
            .unwrap();
        let counter = pool.finish_dial(Some(send), 2).await.unwrap();
        counter.release_stream();
        (counter, connection, peer)
    };
    let (idle, _idle_connection, _idle_peer) = add_connection().await;
    let (sibling, _sibling_connection, _sibling_peer) = add_connection().await;

    let step = Duration::from_secs(100);
    let expired = tokio::spawn({
        let idle = Arc::clone(&idle);
        async move { h2_idle_expired(&idle, 3 * step).await }
    });
    tokio::task::yield_now().await;
    tokio::time::advance(step).await;
    idle.add_stream();
    tokio::task::yield_now().await;
    tokio::time::advance(3 * step).await;
    idle.release_stream();
    tokio::task::yield_now().await;

    for _ in 0..2 {
        tokio::time::advance(step).await;
        sibling.add_stream();
        sibling.release_stream();
        tokio::task::yield_now().await;
        assert!(!expired.is_finished());
    }
    tokio::time::advance(step + Duration::from_millis(1)).await;
    tokio::task::yield_now().await;
    assert!(expired.is_finished());
    assert_eq!(expired.await.unwrap(), "idle with no streams");
}

/// When anything was last read from a pooled HTTP/2 connection.
pub(crate) struct ReadClock {
    base: tokio::time::Instant,
    /// milliseconds since `base`
    last: portable_atomic::AtomicU64,
}

impl ReadClock {
    pub(crate) fn new() -> Self {
        Self {
            base: tokio::time::Instant::now(),
            last: portable_atomic::AtomicU64::new(0),
        }
    }

    pub(crate) fn touch(&self) {
        let ms = self.base.elapsed().as_millis() as u64;
        self.last.store(ms, std::sync::atomic::Ordering::Relaxed);
    }

    fn last(&self) -> u64 {
        self.last.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn idle(&self) -> std::time::Duration {
        self.base
            .elapsed()
            .saturating_sub(std::time::Duration::from_millis(self.last()))
    }
}

/// The socket under a pooled HTTP/2 connection, stamping every read.
pub(crate) struct ReadActivity<S> {
    inner: S,
    clock: std::sync::Arc<ReadClock>,
}

impl<S: AsyncRead + Unpin> AsyncRead for ReadActivity<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(res, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.clock.touch();
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ReadActivity<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub(crate) type H2Connection = h2::client::Connection<ReadActivity<AnyStream>, Bytes>;

pub(crate) type H2Fresh = (
    h2::client::SendRequest<Bytes>,
    H2Connection,
    std::sync::Arc<ReadClock>,
);

/// HTTP/2 handshake on a fresh connection whose reads are tracked for the
/// keep-alive.
pub(crate) async fn h2_handshake(
    stream: AnyStream,
    builder: &h2::client::Builder,
    label: &'static str,
) -> io::Result<H2Fresh> {
    let clock = std::sync::Arc::new(ReadClock::new());
    let io = ReadActivity {
        inner: stream,
        clock: clock.clone(),
    };
    // What the builder puts on the wire -- SETTINGS with push off, Go's
    // windows, frame size and header list size, the preface and window update
    // in one write, then one write per frame and a window update every 4 KiB
    // read -- is what `client_builder` and `grpc_client_builder` set; which of
    // the two the caller passes decides the pseudo-header order as well.
    let (send_request, connection) = builder
        .handshake(io)
        .await
        .map_err(|e| io::Error::other(format!("{label}: h2 handshake: {e}")))?;
    Ok((send_request, connection, clock))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct H2KeepAlive {
    pub period: std::time::Duration,
    pub timeout: std::time::Duration,
    pub permit_without_stream: bool,
}

impl H2KeepAlive {
    pub(crate) fn always(period: std::time::Duration, timeout: std::time::Duration) -> Self {
        Self {
            period,
            timeout,
            permit_without_stream: true,
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn keep_alive_without_streams_respects_the_gating_option() {
    use std::time::Duration;
    for permit_without_stream in [false, true] {
        let (client, _silent_peer) = tokio::io::duplex(4096);
        let (send, connection, clock) = h2_handshake(Box::new(client), &client_builder(), "test")
            .await
            .unwrap();
        let pool = std::sync::Arc::new(H2Pool::new());
        let counter = pool.finish_dial(Some(send), 1).await.unwrap();
        drop(CounterGuard::new(counter.clone()));
        let keep_alive = H2KeepAlive {
            period: Duration::from_millis(25),
            timeout: Duration::from_millis(25),
            permit_without_stream,
        };
        let driver = tokio::spawn(drive_h2_connection(
            connection,
            clock,
            Some(keep_alive),
            std::sync::Arc::downgrade(&pool),
            counter.clone(),
            None,
            "test",
        ));
        let _stream = if permit_without_stream {
            None
        } else {
            tokio::time::sleep(Duration::from_millis(120)).await;
            assert!(!driver.is_finished(), "an idle connection must stay open");
            counter.add_stream();
            Some(CounterGuard::new(counter))
        };
        tokio::time::timeout(Duration::from_secs(2), driver)
            .await
            .expect("configured probe did not evict the silent connection")
            .unwrap();
        assert_eq!(pool.pooled(), 0);
    }
}

/// Returns once the connection fails its liveness check, as Xray's
/// `ReadIdleTimeout` does: after `period` with nothing read, send a PING and
/// give it `ping_timeout` ([`H2_PING_TIMEOUT`]). A connection that keeps delivering frames is
/// never pinged, and one that delivers anything while a PING is out is given
/// another timeout, so only a peer that is silent for the whole timeout fails.
async fn h2_keep_alive(
    ping_pong: &mut h2::PingPong,
    clock: &ReadClock,
    counter: &H2Counter,
    keep_alive: H2KeepAlive,
) -> &'static str {
    let mut resumed = None;
    loop {
        if !keep_alive.permit_without_stream && !counter.has_streams() {
            counter.wait_for_streams(true).await;
            resumed = Some(tokio::time::Instant::now());
        }
        let idle = clock.idle();
        let idle = resumed.map_or(idle, |start| idle.min(start.elapsed()));
        if idle < keep_alive.period {
            let probe_at = tokio::time::sleep(keep_alive.period - idle);
            if keep_alive.permit_without_stream {
                probe_at.await;
            } else {
                tokio::select! {
                    _ = probe_at => {}
                    _ = counter.wait_for_streams(false) => {}
                }
            }
            continue;
        }
        let mut seen = clock.last();
        let ping = ping_pong.ping(h2::Ping::opaque());
        tokio::pin!(ping);
        loop {
            match tokio::time::timeout(keep_alive.timeout, ping.as_mut()).await {
                Ok(Ok(_)) => break,
                Ok(Err(_)) => return "ping failed",
                Err(_) if clock.last() != seen => seen = clock.last(),
                Err(_) => return "no PING answer",
            }
        }
    }
}

/// Drives one pooled HTTP/2 connection. When it ends, stops answering PINGs or
/// stands idle for [`H2_CONN_IDLE`] it leaves the pool; dropping it fails the
/// streams still on it, which is why the idle arm only fires with none left.
pub(crate) async fn drive_h2_connection(
    mut connection: H2Connection,
    clock: std::sync::Arc<ReadClock>,
    keep_alive: Option<H2KeepAlive>,
    pool: std::sync::Weak<H2Pool>,
    counter: std::sync::Arc<H2Counter>,
    idle_limit: Option<std::time::Duration>,
    label: &'static str,
) {
    let ping_pong = keep_alive.and_then(|times| Some((connection.ping_pong()?, times)));
    let idle = async {
        let timeout = async {
            match idle_limit {
                Some(limit) => h2_idle_expired(&counter, limit).await,
                None => std::future::pending().await,
            }
        };
        if counter.xmux.is_none() {
            return timeout.await;
        }
        tokio::select! {
            why = timeout => why,
            why = counter.retired_and_idle() => why,
        }
    };
    tokio::pin!(idle);
    match ping_pong {
        Some((mut ping_pong, keep_alive)) => {
            tokio::select! {
                res = &mut connection => {
                    if let Err(e) = res {
                        crate::logging::debug(format_args!("{label} h2 connection: {e}"));
                    }
                }
                why = h2_keep_alive(&mut ping_pong, &clock, &counter, keep_alive) => {
                    crate::logging::debug(format_args!("{label} h2 connection: {why}, closing"));
                }
                why = &mut idle => {
                    crate::logging::debug(format_args!("{label} h2 connection: {why}, closing"));
                }
            }
        }
        None => {
            tokio::select! {
                res = &mut connection => {
                    if let Err(e) = res {
                        crate::logging::debug(format_args!("{label} h2 connection: {e}"));
                    }
                }
                why = &mut idle => {
                    crate::logging::debug(format_args!("{label} h2 connection: {why}, closing"));
                }
            }
        }
    }
    if let Some(pool) = pool.upgrade() {
        pool.evict(&counter).await;
    }
}
