use crate::codec::UserError;
use crate::codec::UserError::*;
use crate::codec::INITIAL_BUFFER_CAPACITY;
#[cfg(feature = "xrust-test-util")]
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

#[cfg(feature = "xrust-test-util")]
static RELEASED_WRITE_BYTES: AtomicUsize = AtomicUsize::new(0);
#[cfg(feature = "xrust-test-util")]
static RESTORED_WRITE_BYTES: AtomicUsize = AtomicUsize::new(0);

/// Returns released and restored writer bytes for an isolated test process.
#[cfg(feature = "xrust-test-util")]
pub fn idle_write_buffer_activity() -> (usize, usize) {
    (
        RELEASED_WRITE_BYTES.load(Relaxed),
        RESTORED_WRITE_BYTES.load(Relaxed),
    )
}
use crate::frame::{self, Frame, FrameSize};
use crate::hpack;

use bytes::{Buf, BufMut, BytesMut};
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::io::poll_write_buf;

use std::io::{self, Cursor};

// A macro to get around a method needing to borrow &mut self
macro_rules! limited_write_buf {
    ($self:expr) => {{
        let limit = $self.max_frame_size() + frame::HEADER_LEN;
        $self.buf.get_mut().limit(limit)
    }};
}

#[derive(Debug)]
pub struct FramedWrite<T, B> {
    /// Upstream `AsyncWrite`
    inner: T,
    final_flush_done: bool,

    encoder: Encoder<B>,
}

#[derive(Debug)]
struct Encoder<B> {
    /// HPACK encoder
    hpack: hpack::Encoder,

    /// Write buffer
    ///
    /// TODO: Should this be a ring buffer?
    buf: Cursor<BytesMut>,

    /// Capacity to restore on the next encode after releasing the dormant buffer.
    dormant_capacity: usize,

    /// Next frame to encode
    next: Option<Next<B>>,

    /// Last data frame
    last_data_frame: Option<frame::Data<B>>,

    /// Max frame size, this is specified by the peer
    max_frame_size: FrameSize,

    /// Chain payloads bigger than this.
    chain_threshold: usize,

    /// Min buffer required to attempt to write a frame
    min_buffer_capacity: usize,

    /// xrust: accept one frame per write, as Go's x/net http2 client writes
    /// and flushes every frame on its own (see `set_frame_per_write`)
    frame_per_write: bool,

    /// xrust: what is buffered is WINDOW_UPDATE frames only: Go writes the
    /// connection's and the stream's update together before it flushes
    only_window_updates: bool,
    /// Do not append anything past an opt-in consumed-credit flush boundary.
    exact_credit_boundary: bool,
}

#[derive(Debug)]
enum Next<B> {
    Data(frame::Data<B>),
    Continuation(frame::Continuation),
}

/// Preserve the batching limit as the backing buffer grows on demand.
const BULK_WRITE_CAPACITY: usize = 128 * 1024;

/// Chain payloads bigger than this when vectored I/O is enabled.
///
/// xrust: DATA frames under 32 KiB are copied into the write buffer, frame
/// header and all, the way Go's http2 framer writes into its 32 KiB
/// `bufio.Writer`. Chained, every 16 KiB frame went out as its own write --
/// the header and the first bytes, then the rest -- and a TLS stream that
/// seals each write into a record drew pairs of 1041 and 15386 bytes, or a
/// full record and a 9-byte tail, where Go's client sends full 16401-byte
/// records back to back.
const CHAIN_THRESHOLD: usize = 32 * 1024;

/// Chain payloads bigger than this when vectored I/O is **not** enabled.
const CHAIN_THRESHOLD_WITHOUT_VECTORED_IO: usize = 32 * 1024;

// TODO: Make generic
impl<T, B> FramedWrite<T, B>
where
    T: AsyncWrite + Unpin,
    B: Buf,
{
    pub fn new(inner: T) -> FramedWrite<T, B> {
        let chain_threshold = if inner.is_write_vectored() {
            CHAIN_THRESHOLD
        } else {
            CHAIN_THRESHOLD_WITHOUT_VECTORED_IO
        };
        FramedWrite {
            inner,
            final_flush_done: false,
            encoder: Encoder {
                hpack: hpack::Encoder::default(),
                buf: Cursor::new(BytesMut::with_capacity(INITIAL_BUFFER_CAPACITY)),
                dormant_capacity: 0,
                next: None,
                last_data_frame: None,
                max_frame_size: frame::DEFAULT_MAX_FRAME_SIZE,
                chain_threshold,
                min_buffer_capacity: chain_threshold + frame::HEADER_LEN,
                frame_per_write: false,
                only_window_updates: false,
                exact_credit_boundary: false,
            },
        }
    }

    pub(crate) fn can_trim_buffer(&self) -> bool {
        self.encoder.next.is_none()
            && self.encoder.buf.get_ref().is_empty()
            && self.encoder.buf.get_ref().capacity() > INITIAL_BUFFER_CAPACITY
    }

    pub(crate) fn can_release_buffer(&self) -> bool {
        self.encoder.next.is_none()
            && self.encoder.buf.get_ref().is_empty()
            && self.encoder.buf.get_ref().capacity() != 0
    }

    #[cfg(test)]
    pub(crate) fn test_write_capacity(&self) -> usize {
        self.encoder.buf.get_ref().capacity()
    }

    pub(crate) fn release_buffer(&mut self) {
        debug_assert!(self.can_release_buffer());
        self.encoder.dormant_capacity = self.encoder.buf.get_ref().capacity();
        #[cfg(feature = "xrust-test-util")]
        RELEASED_WRITE_BYTES.fetch_add(self.encoder.dormant_capacity, Relaxed);
        self.encoder.buf = Cursor::new(BytesMut::new());
    }

    pub(crate) fn trim_buffer(&mut self) {
        self.encoder.buf = Cursor::new(BytesMut::with_capacity(INITIAL_BUFFER_CAPACITY));
    }

    /// Returns `Ready` when `send` is able to accept a frame
    ///
    /// Calling this function may result in the current contents of the buffer
    /// to be flushed to `T`.
    pub fn poll_ready(&mut self, cx: &mut Context) -> Poll<io::Result<()>> {
        if !self.encoder.has_capacity() {
            // Try flushing
            ready!(self.flush(cx))?;

            if !self.encoder.has_capacity() {
                return Poll::Pending;
            }
        }

        Poll::Ready(Ok(()))
    }

    /// Returns whether a frame can be buffered without first flushing the
    /// underlying I/O object.
    pub(crate) fn has_capacity(&self) -> bool {
        self.encoder.has_capacity()
    }

    /// xrust: write and flush every frame on its own instead of gathering
    /// what is ready into one write. Go's x/net http2 client does this, so
    /// over TLS each of its frames is a record of its own.
    pub(crate) fn set_frame_per_write(&mut self, on: bool) {
        self.encoder.frame_per_write = on;
    }

    pub(crate) fn finish_credit_pair(&mut self) {
        self.encoder.exact_credit_boundary = true;
    }

    pub(crate) fn prepare_credit_pair(&mut self) -> bool {
        if self.encoder.exact_credit_boundary {
            return false;
        }
        // Start on an empty codec so two 13-byte updates cannot straddle the
        // capacity boundary or share an older control frame's flush.
        if !self.encoder.buf.get_ref().is_empty() || self.encoder.next.is_some() {
            self.encoder.exact_credit_boundary = true;
            return false;
        }
        self.encoder.has_capacity()
    }

    /// xrust: buffer bytes that are not a frame -- the client connection
    /// preface -- ahead of the frames that follow, so they share a write.
    pub(crate) fn buffer_raw(&mut self, data: &[u8]) {
        if !data.is_empty() {
            self.encoder.restore_write_buffer();
            self.encoder.buf.get_mut().extend_from_slice(data);
        }
    }

    /// Buffer a frame.
    ///
    /// `poll_ready` must be called first to ensure that a frame may be
    /// accepted.
    pub fn buffer(&mut self, item: Frame<B>) -> Result<(), UserError> {
        self.encoder.buffer(item)
    }

    /// Flush buffered data to the wire
    pub fn flush(&mut self, cx: &mut Context) -> Poll<io::Result<()>> {
        let span = tracing::trace_span!("FramedWrite::flush");
        let _e = span.enter();

        loop {
            while !self.encoder.is_empty() {
                let n = match self.encoder.next {
                    Some(Next::Data(ref mut frame)) => {
                        tracing::trace!(queued_data_frame = true);
                        let mut buf = (&mut self.encoder.buf).chain(frame.payload_mut());
                        ready!(poll_write_buf(Pin::new(&mut self.inner), cx, &mut buf))?
                    }
                    _ => {
                        tracing::trace!(queued_data_frame = false);
                        ready!(poll_write_buf(
                            Pin::new(&mut self.inner),
                            cx,
                            &mut self.encoder.buf
                        ))?
                    }
                };
                if n == 0 {
                    // No progress is possible; retrying would busy-loop.
                    tracing::trace!("write returned zero, but non-zero bytes remaining");
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
            }

            match self.encoder.unset_frame() {
                ControlFlow::Continue => (),
                ControlFlow::Break => break,
            }
        }

        tracing::trace!("flushing buffer");
        // Flush the upstream
        ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
        self.encoder.exact_credit_boundary = false;

        Poll::Ready(Ok(()))
    }

    /// Close the codec
    pub fn shutdown(&mut self, cx: &mut Context) -> Poll<io::Result<()>> {
        if !self.final_flush_done {
            ready!(self.flush(cx))?;
            self.final_flush_done = true;
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[must_use]
enum ControlFlow {
    Continue,
    Break,
}

impl<B> Encoder<B>
where
    B: Buf,
{
    fn unset_frame(&mut self) -> ControlFlow {
        // Clear internal buffer
        self.buf.set_position(0);
        self.buf.get_mut().clear();

        // The data frame has been written, so unset it
        match self.next.take() {
            Some(Next::Data(frame)) => {
                self.last_data_frame = Some(frame);
                debug_assert!(self.is_empty());
                ControlFlow::Break
            }
            Some(Next::Continuation(frame)) => {
                // Buffer the continuation frame, then try to write again
                let mut buf = limited_write_buf!(self);
                if let Some(continuation) = frame.encode(&mut buf) {
                    self.next = Some(Next::Continuation(continuation));
                }
                ControlFlow::Continue
            }
            None => ControlFlow::Break,
        }
    }

    fn buffer(&mut self, item: Frame<B>) -> Result<(), UserError> {
        // Ensure that we have enough capacity to accept the write.
        assert!(self.has_capacity());
        self.restore_write_buffer();
        let span = tracing::trace_span!("FramedWrite::buffer", frame = ?item);
        let _e = span.enter();

        tracing::debug!(frame = ?item, "send");

        let window_update = matches!(item, Frame::WindowUpdate(_));
        self.only_window_updates =
            window_update && (self.buf.get_ref().is_empty() || self.only_window_updates);

        match item {
            Frame::Data(mut v) => {
                // Ensure that the payload is not greater than the max frame.
                let len = v.payload().remaining();

                if len > self.max_frame_size() {
                    return Err(PayloadTooBig);
                }

                if len >= self.chain_threshold {
                    let head = v.head();

                    // Encode the frame head to the buffer
                    head.encode(len, self.buf.get_mut());

                    if self.buf.get_ref().remaining() < self.chain_threshold {
                        let extra_bytes = self.chain_threshold - self.buf.remaining();
                        self.buf.get_mut().put(v.payload_mut().take(extra_bytes));
                    }

                    // Save the data frame
                    self.next = Some(Next::Data(v));
                } else {
                    v.encode_chunk(self.buf.get_mut());

                    // The chunk has been fully encoded, so there is no need to
                    // keep it around
                    assert_eq!(v.payload().remaining(), 0, "chunk not fully encoded");

                    // Save off the last frame...
                    self.last_data_frame = Some(v);
                }
            }
            Frame::Headers(v) => {
                let mut buf = limited_write_buf!(self);
                if let Some(continuation) = v.encode(&mut self.hpack, &mut buf) {
                    self.next = Some(Next::Continuation(continuation));
                }
            }
            Frame::PushPromise(v) => {
                let mut buf = limited_write_buf!(self);
                if let Some(continuation) = v.encode(&mut self.hpack, &mut buf) {
                    self.next = Some(Next::Continuation(continuation));
                }
            }
            Frame::Settings(v) => {
                v.encode(self.buf.get_mut());
                tracing::trace!(rem = self.buf.remaining(), "encoded settings");
            }
            Frame::GoAway(v) => {
                v.encode(self.buf.get_mut());
                tracing::trace!(rem = self.buf.remaining(), "encoded go_away");
            }
            Frame::Ping(v) => {
                v.encode(self.buf.get_mut());
                tracing::trace!(rem = self.buf.remaining(), "encoded ping");
            }
            Frame::WindowUpdate(v) => {
                v.encode(self.buf.get_mut());
                tracing::trace!(rem = self.buf.remaining(), "encoded window_update");
            }

            Frame::Priority(_) => {
                /*
                v.encode(self.buf.get_mut());
                tracing::trace!("encoded priority; rem={:?}", self.buf.remaining());
                */
                unimplemented!();
            }
            Frame::Reset(v) => {
                v.encode(self.buf.get_mut());
                tracing::trace!(rem = self.buf.remaining(), "encoded reset");
            }
        }

        Ok(())
    }

    fn restore_write_buffer(&mut self) {
        let capacity = std::mem::take(&mut self.dormant_capacity);
        if capacity != 0 {
            debug_assert!(self.buf.get_ref().is_empty());
            self.buf = Cursor::new(BytesMut::with_capacity(capacity));
            #[cfg(feature = "xrust-test-util")]
            RESTORED_WRITE_BYTES.fetch_add(capacity, Relaxed);
        }
    }

    fn has_capacity(&self) -> bool {
        if self.exact_credit_boundary {
            return false;
        }
        if self.frame_per_write && !self.buf.get_ref().is_empty() && !self.only_window_updates {
            return false;
        }
        let buf = self.buf.get_ref();
        self.next.is_none()
            && buf
                .capacity()
                .max(self.dormant_capacity)
                .max(BULK_WRITE_CAPACITY)
                - buf.len()
                >= self.min_buffer_capacity
    }

    fn is_empty(&self) -> bool {
        match self.next {
            Some(Next::Data(ref frame)) => !frame.payload().has_remaining(),
            _ => !self.buf.has_remaining(),
        }
    }
}

impl<B> Encoder<B> {
    fn max_frame_size(&self) -> usize {
        self.max_frame_size as usize
    }
}

impl<T, B> FramedWrite<T, B> {
    /// Returns the max frame size that can be sent
    pub fn max_frame_size(&self) -> usize {
        self.encoder.max_frame_size()
    }

    /// Set the peer's max frame size.
    pub fn set_max_frame_size(&mut self, val: usize) {
        assert!(val <= frame::MAX_MAX_FRAME_SIZE as usize);
        self.encoder.max_frame_size = val as FrameSize;
    }

    /// Set the peer's header table size.
    pub fn set_header_table_size(&mut self, val: usize) {
        self.encoder.hpack.update_max_size(val);
    }

    /// Retrieve the last data frame that has been sent
    pub fn take_last_data_frame(&mut self) -> Option<frame::Data<B>> {
        self.encoder.last_data_frame.take()
    }

    pub fn get_mut(&mut self) -> &mut T {
        &mut self.inner
    }
}

impl<T: AsyncRead + Unpin, B> AsyncRead for FramedWrite<T, B> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

// We never project the Pin to `B`.
impl<T: Unpin, B> Unpin for FramedWrite<T, B> {}

#[cfg(feature = "unstable")]
mod unstable {
    use super::*;

    impl<T, B> FramedWrite<T, B> {
        pub fn get_ref(&self) -> &T {
            &self.inner
        }
    }
}
