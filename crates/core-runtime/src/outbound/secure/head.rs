//! A request head that waits for the first payload, so both leave in one write.
//!
//! Over TLS one write is one record, so a head written and flushed on its own
//! is an application-data record of a few dozen bytes that no browser sends.
//! Xray's clients never do that while the client talks first: the head goes into
//! a `BufferedWriter`, the first payload read within a short wait is written
//! behind it, and one flush sends both. When nothing comes in time -- a
//! destination that speaks first, such as SSH or SMTP -- the head goes alone.
//! When the client is gone before it sent anything, Xray sends nothing at all.
//!
//! The streams that use this keep it next to the transport they write to and
//! drive it from all four poll functions: a write joins the head, a read
//! waits out the deadline (nothing can come back before the server has the
//! head), a flush sends the head if the deadline already let it go, and a
//! shutdown before any payload drops it.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use tokio::io::AsyncWrite;

enum State {
    /// Not written yet; joins the first payload, or goes alone at the deadline.
    Waiting(Vec<u8>),
    /// Accepted head and first payload. Only `buf[pos..]` is still queued.
    Writing {
        buf: Vec<u8>,
        pos: usize,
        standalone: bool,
    },
    /// Written, or dropped because the client left first: every call passes
    /// straight through.
    Done,
    /// An incomplete request cannot be retried on the same connection.
    Failed,
}

pub(crate) struct PendingHead {
    state: State,
    /// the most bytes the head's write may carry, head included
    first_write: usize,
    deadline: Option<Pin<Box<tokio::time::Sleep>>>,
    /// the head went out from the read side and still needs a flush
    flush_head: bool,
    waiting_reader: Option<Waker>,
}

impl PendingHead {
    /// `head` waits up to `wait` for the first payload.
    pub(crate) fn new(head: Vec<u8>, wait: Duration, first_write: usize) -> Self {
        Self {
            state: State::Waiting(head),
            first_write,
            deadline: Some(Box::pin(tokio::time::sleep(wait))),
            flush_head: false,
            waiting_reader: None,
        }
    }

    pub(crate) fn is_sent(&self) -> bool {
        matches!(self.state, State::Done)
    }

    /// The head is still waiting for its payload, and when it stops waiting.
    #[cfg(target_os = "linux")]
    pub(crate) fn waiting_until(&self) -> Option<tokio::time::Instant> {
        match (&self.state, &self.deadline) {
            (State::Waiting(_), Some(deadline)) => Some(deadline.deadline()),
            _ => None,
        }
    }

    /// Drain the accepted head and payload before the next write or flush.
    fn poll_head<S>(&mut self, inner: &mut S, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin + ?Sized,
    {
        if matches!(self.state, State::Failed) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let State::Writing {
            buf,
            pos,
            standalone,
        } = &mut self.state
        else {
            return Poll::Ready(Ok(()));
        };
        while *pos < buf.len() {
            let result = match ready!(Pin::new(&mut *inner).poll_write(cx, &buf[*pos..])) {
                Ok(0) => Err(io::ErrorKind::WriteZero.into()),
                result => result,
            };
            match result {
                Ok(n) => *pos += n,
                Err(error) => {
                    self.state = State::Failed;
                    self.wake_reader();
                    return Poll::Ready(Err(error));
                }
            }
        }
        self.flush_head |= *standalone;
        self.state = State::Done;
        self.wake_reader();
        Poll::Ready(Ok(()))
    }

    fn start_write(&mut self, buf: Vec<u8>, standalone: bool) {
        self.state = State::Writing {
            buf,
            pos: 0,
            standalone,
        };
        self.deadline = None;
        if !standalone {
            self.wake_reader();
        }
    }

    fn wake_reader(&mut self) {
        if let Some(reader) = self.waiting_reader.take() {
            reader.wake();
        }
    }

    /// Send the head without a payload: the wait is over.
    pub(crate) fn start_alone(&mut self) {
        if let State::Waiting(head) = &mut self.state {
            let buf = std::mem::take(head);
            self.start_write(buf, true);
        }
    }

    /// The client left before its first byte: like Xray, which returns from
    /// the request without flushing the buffered head, nothing is sent.
    pub(crate) fn abandon(&mut self) {
        if matches!(self.state, State::Waiting(_)) {
            self.state = State::Done;
            self.deadline = None;
            self.wake_reader();
        }
    }

    /// Before a read: wait out the deadline and send the head alone if no
    /// payload came, then flush it.
    pub(crate) fn poll_before_read<S>(
        &mut self,
        inner: &mut S,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin + ?Sized,
    {
        loop {
            match &self.state {
                // nothing can come back before the server has the head
                State::Waiting(_) => {
                    // UDP bridges split reads and writes into separate tasks.
                    // A first write cancels the deadline: wake the reader that
                    // was waiting on it so it can register for server data.
                    self.waiting_reader = Some(cx.waker().clone());
                    if let Some(deadline) = self.deadline.as_mut() {
                        ready!(deadline.as_mut().poll(cx));
                    }
                    self.start_alone();
                }
                State::Writing {
                    standalone: true, ..
                } => {
                    self.waiting_reader = Some(cx.waker().clone());
                    ready!(self.poll_head(inner, cx))?;
                }
                State::Failed => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
                // a write is carrying the head with its payload: that write
                // finishes it, and reading meanwhile is fine
                _ => break,
            }
        }
        if self.flush_head {
            ready!(Pin::new(&mut *inner).poll_flush(cx))?;
            self.flush_head = false;
        }
        Poll::Ready(Ok(()))
    }

    pub(crate) fn poll_write<S>(
        &mut self,
        inner: &mut S,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>>
    where
        S: AsyncWrite + Unpin + ?Sized,
    {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let State::Waiting(head) = &mut self.state {
            let take = buf
                .len()
                .min(self.first_write.saturating_sub(head.len()).max(1));
            let mut joined = std::mem::take(head);
            joined.extend_from_slice(&buf[..take]);
            self.start_write(joined, false);
            if let Poll::Ready(Err(error)) = self.poll_head(inner, cx) {
                return Poll::Ready(Err(error));
            }
            return Poll::Ready(Ok(take));
        }
        ready!(self.poll_head(inner, cx))?;
        Pin::new(&mut *inner).poll_write(cx, buf)
    }

    pub(crate) fn poll_flush<S>(
        &mut self,
        inner: &mut S,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin + ?Sized,
    {
        ready!(self.poll_head(inner, cx))?;
        ready!(Pin::new(&mut *inner).poll_flush(cx))?;
        self.flush_head = false;
        Poll::Ready(Ok(()))
    }

    /// Before a shutdown: a head still waiting for its payload is dropped, one
    /// already on its way is finished.
    pub(crate) fn poll_before_shutdown<S>(
        &mut self,
        inner: &mut S,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin + ?Sized,
    {
        self.abandon();
        self.poll_head(inner, cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use std::task::Wake;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct WakeCount(AtomicUsize);
    impl Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn first_write_wakes_reader_whose_deadline_it_cancels() {
        let (mut io, _peer) = tokio::io::duplex(1024);
        let mut head = PendingHead::new(b"head".to_vec(), Duration::from_secs(60), 1024);
        let reader = Arc::new(WakeCount(AtomicUsize::new(0)));
        let rw = Waker::from(Arc::clone(&reader));
        let mut rcx = Context::from_waker(&rw);
        assert!(head.poll_before_read(&mut io, &mut rcx).is_pending());
        let ww = Waker::noop();
        let mut wcx = Context::from_waker(ww);
        assert!(matches!(
            head.poll_write(&mut io, &mut wcx, b"first"),
            Poll::Ready(Ok(5))
        ));
        assert_eq!(reader.0.load(Ordering::SeqCst), 1);
        assert!(head.poll_before_read(&mut io, &mut rcx).is_ready());
    }

    #[tokio::test]
    async fn a_pending_head_write_does_not_consume_the_next_buffer() {
        for retry in [false, true] {
            let (mut io, mut peer) = tokio::io::duplex(4);
            let mut head = PendingHead::new(b"head".to_vec(), Duration::from_secs(60), 1024);
            let mut cx = Context::from_waker(Waker::noop());
            assert!(matches!(
                head.poll_write(&mut io, &mut cx, b"first"),
                Poll::Ready(Ok(5))
            ));
            assert!(head.poll_write(&mut io, &mut cx, b"discarded").is_pending());

            let (_, received) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::try_join!(
                    async {
                        if retry {
                            let n = std::future::poll_fn(|cx| head.poll_write(&mut io, cx, b"x"))
                                .await?;
                            assert_eq!(n, 1);
                            std::future::poll_fn(|cx| head.poll_flush(&mut io, cx)).await?;
                        } else {
                            std::future::poll_fn(|cx| head.poll_before_shutdown(&mut io, cx))
                                .await?;
                        }
                        io.shutdown().await
                    },
                    async {
                        let mut received = Vec::new();
                        peer.read_to_end(&mut received).await?;
                        Ok(received)
                    }
                )
            })
            .await
            .expect("the accepted head and its payload should drain")
            .unwrap();
            let expected: &[u8] = if retry { b"headfirstx" } else { b"headfirst" };
            assert_eq!(received.as_slice(), expected);
        }
    }
}
