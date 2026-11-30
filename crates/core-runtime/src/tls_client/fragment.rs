use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use core_config::finalmask::{Fragment, Range, TlsHelloFragment};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Sleep;

/// Applies the mask to the first write. The TLS transcript and server reads
/// see the original handshake bytes, reassembled across TLS records.
pub(super) struct FragmentedHello<S> {
    inner: S,
    config: Option<Arc<TlsHelloFragment>>,
    pending: Option<PendingWrite>,
    delay: Option<Pin<Box<Sleep>>>,
}

struct PendingWrite {
    wire: Vec<u8>,
    end_and_delay: std::vec::IntoIter<(usize, Duration)>,
    offset: usize,
    end: usize,
    delay: Duration,
}

impl<S> FragmentedHello<S> {
    pub(super) fn new(inner: S, config: Arc<TlsHelloFragment>) -> Self {
        Self {
            inner,
            config: Some(config),
            pending: None,
            delay: None,
        }
    }
}

fn sample(range: Range) -> io::Result<u32> {
    let span = range.max - range.min;
    if span <= 1 {
        return Ok(range.min);
    }
    let limit = u32::MAX - u32::MAX % span;
    loop {
        let mut bytes = [0; 4];
        crate::util::random_bytes(&mut bytes)?;
        let n = u32::from_ne_bytes(bytes);
        if n < limit {
            return Ok(range.min + n % span);
        }
    }
}

fn at_segment(values: &[Range], index: usize) -> Range {
    values[index.min(values.len() - 1)]
}

fn segment_length(
    config: &Fragment,
    segment: usize,
    remaining: usize,
    cap: usize,
) -> io::Result<usize> {
    let length = sample(at_segment(&config.lengths, segment))? as usize;
    Ok(if cap != 0 && segment + 1 >= cap {
        remaining
    } else {
        length.min(remaining)
    })
}

fn segment_delay(config: &Fragment, segment: usize) -> io::Result<Duration> {
    sample(at_segment(&config.delays, segment)).map(|ms| Duration::from_millis(u64::from(ms)))
}

fn fragment_tls_record(
    config: &Fragment,
    bytes: &[u8],
    wire: &mut Vec<u8>,
    writes: &mut Vec<(usize, Duration)>,
) -> io::Result<()> {
    if bytes.len() <= 5 || bytes[0] != 22 {
        return Ok(());
    }
    let end = 5 + usize::from(u16::from_be_bytes([bytes[3], bytes[4]]));
    if end > bytes.len() {
        return Ok(());
    }
    let max_split = sample(config.max_split)? as usize;
    let merge = matches!(config.delays.as_slice(), [range] if range.max == 0);
    let mut start = 5;
    let mut segment = 0;
    loop {
        let length = segment_length(config, segment, end - start, max_split)?;
        wire.extend_from_slice(&bytes[..3]);
        wire.extend_from_slice(&(length as u16).to_be_bytes());
        wire.extend_from_slice(&bytes[start..start + length]);
        if !merge {
            writes.push((wire.len(), segment_delay(config, segment)?));
        }
        start += length;
        segment += 1;
        if start == end {
            break;
        }
    }
    if merge {
        writes.push((wire.len(), Duration::ZERO));
    }
    if end < bytes.len() {
        wire.extend_from_slice(&bytes[end..]);
        writes.push((wire.len(), Duration::ZERO));
    }
    Ok(())
}

fn encode_first_write(config: &TlsHelloFragment, bytes: &[u8]) -> io::Result<Option<PendingWrite>> {
    if bytes.is_empty() {
        return Ok(None);
    }
    let mut wire = Vec::new();
    let mut writes = Vec::new();
    fragment_tls_record(&config.hello, bytes, &mut wire, &mut writes)?;
    if let Some(outer) = &config.first_write {
        if writes.is_empty() {
            wire.extend_from_slice(bytes);
            writes.push((wire.len(), Duration::ZERO));
        }
        // "1-1" counts logical writes from the inner mask. Split its first
        // write before polling the socket, where partial writes can occur.
        let (end, inner_delay) = writes[0];
        let max_split = sample(outer.max_split)? as usize;
        let mut fragments = Vec::new();
        let mut offset = 0;
        for segment in 0.. {
            offset += segment_length(outer, segment, end - offset, max_split)?;
            let mut delay = segment_delay(outer, segment)?;
            let last = offset == end;
            if last {
                delay += inner_delay;
            }
            fragments.push((offset, delay));
            if last {
                break;
            }
        }
        writes.splice(..1, fragments);
    }
    let mut end_and_delay = writes.into_iter();
    let Some((end, delay)) = end_and_delay.next() else {
        return Ok(None);
    };
    Ok(Some(PendingWrite {
        wire,
        end_and_delay,
        offset: 0,
        end,
        delay,
    }))
}

impl<S: AsyncWrite + Unpin> FragmentedHello<S> {
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let Some(pending) = &mut self.pending {
            while pending.offset < pending.end {
                let slice = &pending.wire[pending.offset..pending.end];
                match ready!(Pin::new(&mut self.inner).poll_write(cx, slice))? {
                    0 => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                    n => pending.offset += n,
                }
            }
            if !pending.delay.is_zero() {
                let delay = self
                    .delay
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(pending.delay)));
                ready!(delay.as_mut().poll(cx));
                self.delay = None;
            }
            match pending.end_and_delay.next() {
                Some((end, delay)) => {
                    pending.end = end;
                    pending.delay = delay;
                }
                None => self.pending = None,
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for FragmentedHello<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for FragmentedHello<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.drain(cx))?;
        if let Some(config) = self.config.as_deref()
            && let Some(pending) = encode_first_write(config, bytes)?
        {
            self.pending = Some(pending);
            self.config = None;
            return Poll::Ready(Ok(bytes.len()));
        }
        let n = ready!(Pin::new(&mut self.inner).poll_write(cx, bytes))?;
        if n > 0 {
            self.config = None;
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn finalmask_chain_splits_only_the_first_inner_write() {
        let mut input = vec![22, 3, 1, 0, 12];
        input.extend(1..=12);
        let trailing = [20, 3, 3, 0, 1, 1];
        input.extend(trailing);

        for (inner_delay, expected) in [
            (0, vec![(6, 1), (10, 1), (22, 1), (28, 0)]),
            (2, vec![(6, 1), (10, 3), (22, 2), (28, 0)]),
        ] {
            let endpoint = json!({
                "tls": {"enabled": true},
                "finalmask": {"tcp": [
                    {"type": "fragment", "settings": {
                        "packets": "tlshello", "lengths": ["5", "2"],
                        "delays": [inner_delay], "maxSplit": "2"
                    }},
                    {"type": "fragment", "settings": {
                        "packets": "1-1", "lengths": ["6", "4"],
                        "delays": ["1"], "maxSplit": "3"
                    }}
                ]}
            });
            let config = TlsHelloFragment::from_endpoint(endpoint.as_object().unwrap(), "out")
                .unwrap()
                .unwrap();
            let first = encode_first_write(&config, &input).unwrap().unwrap();
            let planned: Vec<_> = std::iter::once((first.end, first.delay))
                .chain(first.end_and_delay)
                .map(|(end, delay)| (end, delay.as_millis()))
                .collect();
            assert_eq!(planned, expected);
            assert_eq!(first.wire[..10], [22, 3, 1, 0, 5, 1, 2, 3, 4, 5]);
            assert_eq!(first.wire[10..22], [22, 3, 1, 0, 7, 6, 7, 8, 9, 10, 11, 12]);
            assert_eq!(first.wire[22..], trailing);
        }
    }
}
