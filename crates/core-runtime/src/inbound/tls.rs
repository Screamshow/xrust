//! TLS for the server inbounds: our own handshake, our own record layer.
//!
//! The client half is `tls_utls::FingerprintStream`; this is the same shape over
//! the keys the server side derived, so a vless or trojan inbound with a `tls`
//! block costs one handshake at accept time and nothing after that.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use core_tls::record::{ContentType, Opener, Sealer};
use core_tls::server::{Config, Handshake};

/// A chunk big enough to hold a whole record, so the ordinary case is one read
/// from the socket. A compile-time assertion, not a test: a runtime check of a
/// constant is a comment.
const CHUNK: usize = {
    assert!(core_tls::record::MAX_FRAGMENT + 512 <= 18 * 1024);
    18 * 1024
};

/// How long a client has to finish its half of the handshake. It runs inside the
/// accept task, so an endless one is a task that never ends and a socket that
/// never becomes readable again.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// `close_notify`: warning(1) plus description 0.
const CLOSE_NOTIFY: [u8; 2] = [1, 0];

/// What `tls` on an inbound gives us: the chain, the key and the protocols.
pub struct ServerTls {
    chain: Vec<Vec<u8>>,
    key: Option<Arc<dyn core_tls::rustls::sign::SigningKey>>,
    alpn: Vec<Vec<u8>>,
    cipher_suites: Vec<u16>,
    reality: Option<core_tls::server::ServerReality>,
}

impl ServerTls {
    /// Parse the `tls` block of a server inbound; `None` when it is absent or
    /// says `enabled: false`. The gate lives here rather than in the caller so
    /// that a disabled block is never mistaken for a broken one.
    pub fn from_inbound(obj: &Value, at: &str) -> anyhow::Result<Option<Arc<Self>>> {
        let Some(tls) = obj.get("tls").filter(|tls| !tls.is_null()) else {
            return Ok(None);
        };
        if tls
            .as_object()
            .and_then(|tls| tls.get("enabled"))
            .and_then(Value::as_bool)
            != Some(true)
        {
            return Ok(None);
        }
        let mut this = Self::from_config(tls, at)?;
        // The transport type is part of the handshake, both ways: gRPC over
        // TLS is HTTP/2, and the reference appends `h2` to the listener's
        // ALPN before it serves (transport/v2ray/grpc.go), because a grpc-go
        // client that negotiates nothing refuses the connection outright. XHTTP
        // is the mirror image: this server speaks its HTTP/1.1 wire only, and
        // a reference XHTTP client left to itself asks for `h2`, so the
        // listener has to answer with `http/1.1` for the two to meet on one
        // protocol at all.
        let ty = obj
            .get("transport")
            .and_then(|t| t.get("type"))
            .and_then(Value::as_str);
        match ty {
            Some("grpc") if !this.alpn.iter().any(|p| p == b"h2") => {
                this.alpn.push(b"h2".to_vec());
            }
            Some("http" | "h2") => {
                if !this.alpn.iter().any(|p| p == b"h2") {
                    this.alpn.insert(0, b"h2".to_vec());
                }
            }
            Some("xhttp") => {
                if !this.alpn.iter().any(|p| p == b"h2") {
                    this.alpn.insert(0, b"h2".to_vec());
                }
                if !this.alpn.iter().any(|p| p == b"http/1.1") {
                    this.alpn.push(b"http/1.1".to_vec());
                }
            }
            _ => {}
        }
        Ok(Some(Arc::new(this)))
    }

    /// Read the block the way the reference's `common/tls.NewSTDServer` does:
    /// the certificate and the key, from the files or inline, and nothing else
    /// invented.
    pub fn from_config(tls: &Value, at: &str) -> anyhow::Result<Self> {
        let object = tls
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("{at}: tls: must be a JSON object"))?;
        if let Some(provider) = object.get("certificate_provider") {
            let ty = provider
                .as_object()
                .and_then(|p| p.get("type"))
                .and_then(Value::as_str)
                .unwrap_or("?");
            anyhow::bail!(
                "{at}: tls: certificate_provider {ty:?} is not supported by this \
                 server yet (check accepts it, start does not)"
            );
        }
        if object.get("acme").is_some_and(|acme| !acme.is_null()) {
            anyhow::bail!("{at}: tls: acme is not supported by this server yet");
        }
        if object
            .get("insecure")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            && !has_material(object, "certificate", "certificate_path")
        {
            // `check` lets this through: the reference answers it with a
            // throwaway key pair it builds out of the ClientHello. We have no
            // way to sign a certificate yet, and a server with no certificate
            // would have nothing to answer with, so it is refused by name.
            anyhow::bail!(
                "{at}: tls: insecure without a certificate needs an ephemeral \
                 key pair, which this server cannot generate"
            );
        }

        let reality_cfg = object.get("reality").filter(|r| !r.is_null());
        let reality_enabled = reality_cfg
            .and_then(|r| r.get("enabled"))
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let (chain, key, reality) = if reality_enabled {
            let robj = reality_cfg
                .and_then(Value::as_object)
                .ok_or_else(|| anyhow::anyhow!("{at}: tls: reality: must be an object"))?;
            let priv_key_str = robj
                .get("private_key")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("{at}: tls: reality: missing private_key"))?;
            let private_key = crate::tls_client::parse_reality_key(priv_key_str)
                .map_err(|e| anyhow::anyhow!("{at}: tls: reality: parse private_key: {e}"))?;

            let mut short_ids = Vec::new();
            if let Some(sids) = robj.get("short_id") {
                match sids {
                    Value::String(s) => {
                        short_ids.push(
                            crate::tls_client::parse_short_id(s)
                                .map_err(|e| anyhow::anyhow!("{at}: tls: reality: {e}"))?,
                        );
                    }
                    Value::Array(list) => {
                        for item in list {
                            if let Some(s) = item.as_str() {
                                short_ids.push(
                                    crate::tls_client::parse_short_id(s)
                                        .map_err(|e| anyhow::anyhow!("{at}: tls: reality: {e}"))?,
                                );
                            }
                        }
                    }
                    _ => anyhow::bail!(
                        "{at}: tls: reality: short_id must be string or array of strings"
                    ),
                }
            }

            let max_time_difference = robj.get("max_time_difference").and_then(|v| {
                if v.is_string() {
                    crate::outbound::urltest::parse_duration(
                        Some(v),
                        std::time::Duration::from_secs(600),
                        at,
                    )
                    .ok()
                    .map(|d| d.as_secs())
                } else {
                    v.as_u64()
                }
            });

            (
                Vec::new(),
                None,
                Some(core_tls::server::ServerReality {
                    private_key,
                    short_ids,
                    max_time_difference,
                }),
            )
        } else {
            let certificate = match object.get("certificate_path").and_then(Value::as_str) {
                Some(path) => std::fs::read_to_string(path)
                    .map_err(|e| anyhow::anyhow!("{at}: tls: read certificate: {e}"))?,
                None => listable(object, "certificate")
                    .ok_or_else(|| anyhow::anyhow!("{at}: tls: missing certificate"))?,
            };
            let key_pem = match object.get("key_path").and_then(Value::as_str) {
                Some(path) => std::fs::read_to_string(path)
                    .map_err(|e| anyhow::anyhow!("{at}: tls: read key: {e}"))?,
                None => listable(object, "key")
                    .ok_or_else(|| anyhow::anyhow!("{at}: tls: missing key"))?,
            };

            let mut chain = Vec::new();
            for cert in rustls_pemfile::certs(&mut certificate.as_bytes()) {
                let der = cert.map_err(|e| anyhow::anyhow!("{at}: tls: certificate: {e}"))?;
                chain.push(der.to_vec());
            }
            if chain.is_empty() {
                anyhow::bail!("{at}: tls: the certificate holds no certificate");
            }
            let key = rustls_pemfile::private_key(&mut key_pem.as_bytes())
                .map_err(|e| anyhow::anyhow!("{at}: tls: key: {e}"))?
                .ok_or_else(|| anyhow::anyhow!("{at}: tls: the key file holds no key"))?;
            let signing = core_crypto::sign::any_supported_type(&key)
                .map_err(|e| anyhow::anyhow!("{at}: tls: parse x509 key pair: {e}"))?;
            (chain, Some(signing), None)
        };

        // `alpn` is a Listable[string]: one name or a list of them
        let alpn = match object.get("alpn") {
            None => Vec::new(),
            Some(Value::String(one)) => vec![one.as_bytes().to_vec()],
            Some(Value::Array(list)) => list
                .iter()
                .filter_map(Value::as_str)
                .map(|name| name.as_bytes().to_vec())
                .collect(),
            Some(_) => anyhow::bail!("{at}: tls: alpn: must be a string or a list"),
        };

        let cipher_suites = match object.get("cipher_suites") {
            Some(Value::Array(list)) => list
                .iter()
                .filter_map(Value::as_str)
                .filter_map(core_crypto::resolve_cipher_suite_id)
                .collect(),
            _ => Vec::new(),
        };

        Ok(ServerTls {
            chain,
            key,
            alpn,
            cipher_suites,
            reality,
        })
    }

    /// Build a quinn ServerConfig for QUIC server inbounds (hysteria2, tuic).
    pub fn build_quic_server_config(
        tls: &Value,
        default_alpn: &[&[u8]],
        at: &str,
    ) -> anyhow::Result<quinn::ServerConfig> {
        let object = tls
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("{at}: tls: must be a JSON object"))?;

        let certificate = match object.get("certificate_path").and_then(Value::as_str) {
            Some(path) => std::fs::read_to_string(path)
                .map_err(|e| anyhow::anyhow!("{at}: tls: read certificate: {e}"))?,
            None => listable(object, "certificate")
                .ok_or_else(|| anyhow::anyhow!("{at}: tls: missing certificate"))?,
        };
        let key_pem = match object.get("key_path").and_then(Value::as_str) {
            Some(path) => std::fs::read_to_string(path)
                .map_err(|e| anyhow::anyhow!("{at}: tls: read key: {e}"))?,
            None => {
                listable(object, "key").ok_or_else(|| anyhow::anyhow!("{at}: tls: missing key"))?
            }
        };

        let certs: Vec<_> = rustls_pemfile::certs(&mut certificate.as_bytes())
            .collect::<Result<_, _>>()
            .map_err(|e| anyhow::anyhow!("{at}: tls: parse certificate: {e}"))?;
        if certs.is_empty() {
            anyhow::bail!("{at}: tls: the certificate holds no certificate");
        }
        let key = rustls_pemfile::private_key(&mut key_pem.as_bytes())
            .map_err(|e| anyhow::anyhow!("{at}: tls: parse key: {e}"))?
            .ok_or_else(|| anyhow::anyhow!("{at}: tls: the key file holds no key"))?;

        core_tls::install_default_provider();
        let provider = match object.get("cipher_suites") {
            Some(Value::Array(list)) => {
                let suites: Vec<_> = list
                    .iter()
                    .filter_map(Value::as_str)
                    .filter_map(core_crypto::resolve_cipher_suite)
                    .collect();
                if !suites.is_empty() {
                    Arc::new(core_crypto::provider_with_suites(suites))
                } else {
                    core_tls::quic::configured_provider()
                }
            }
            _ => core_tls::quic::configured_provider(),
        };
        let mut cfg = core_tls::rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&core_tls::rustls::version::TLS13])
            .map_err(|e| anyhow::anyhow!("{at}: tls: {e}"))?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| anyhow::anyhow!("{at}: tls: {e}"))?;

        let alpn: Vec<Vec<u8>> = match object.get("alpn") {
            None => default_alpn.iter().map(|p| p.to_vec()).collect(),
            Some(Value::String(one)) => vec![one.as_bytes().to_vec()],
            Some(Value::Array(list)) => list
                .iter()
                .filter_map(Value::as_str)
                .map(|name| name.as_bytes().to_vec())
                .collect(),
            Some(_) => anyhow::bail!("{at}: tls: alpn: must be a string or a list"),
        };
        if !alpn.is_empty() {
            cfg.alpn_protocols = alpn;
        }

        let crypto = core_tls::quic::QuicServerConfig::try_from(cfg)
            .map_err(|e| anyhow::anyhow!("{at}: quic tls: {e:?}"))?;

        let mut server_config = quinn::ServerConfig::new(
            Arc::new(crypto),
            Arc::new(core_tls::quic::HandshakeTokenKeyRustCrypto::new([7u8; 64])),
        );
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(Some(
            quinn::IdleTimeout::try_from(Duration::from_secs(30)).unwrap(),
        ));
        server_config.transport_config(Arc::new(transport));
        Ok(server_config)
    }

    /// Run the handshake over `stream` and hand back a stream that carries
    /// application data.
    pub async fn accept<S>(&self, mut stream: S) -> io::Result<TlsStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let mut handshake = Handshake::new(Config {
            chain: self.chain.clone(),
            key: self.key.clone(),
            alpn: self.alpn.clone(),
            cipher_suites: self.cipher_suites.clone(),
            reality: self.reality.clone(),
        })?;
        match tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake.run(&mut stream)).await {
            Ok(result) => result?,
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "tls handshake timed out",
                ));
            }
        }
        let alpn = handshake.alpn.clone();
        let (sealer, opener) = handshake
            .application
            .take()
            .ok_or_else(|| io::Error::other("the handshake left no application keys"))?;
        Ok(TlsStream::new(stream, sealer, opener, alpn))
    }
}

/// A `Listable[string]`: one PEM block or a list of them, which the reference
/// joins with newlines before it hands the text to the parser. `None` for an
/// absent or empty value -- an empty `certificate` is no certificate, the same
/// way an empty path is no path.
fn listable(object: &serde_json::Map<String, Value>, key: &str) -> Option<String> {
    let joined = match object.get(key)? {
        Value::String(one) => one.clone(),
        Value::Array(list) => list
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<&str>>()
            .join("\n"),
        _ => return None,
    };
    (!joined.is_empty()).then_some(joined)
}

/// Does the block name a certificate by either of the two ways it can?
fn has_material(object: &serde_json::Map<String, Value>, inline: &str, path: &str) -> bool {
    listable(object, inline).is_some()
        || object
            .get(path)
            .and_then(Value::as_str)
            .is_some_and(|value| !value.is_empty())
}

/// A stream carrying application data through our own TLS 1.3 record layer.
pub struct TlsStream<S> {
    inner: S,
    sealer: Sealer,
    opener: Opener,
    /// Transport bytes. Whole records are opened right where they lie, so the
    /// plaintext being handed over is `raw[pend_at..pend_end]` and nothing is
    /// allocated or copied per record on the way in.
    raw: Vec<u8>,
    /// where the first record that has not been opened yet starts
    rd: usize,
    pend_at: usize,
    pend_end: usize,
    /// sealed records waiting to go out, in order, and how much of them has
    /// been written: the sequence number is the record's position, so they
    /// cannot be reordered or interleaved
    wbuf: Vec<u8>,
    wpos: usize,
    eof: bool,
    write_state: WriteState,
    /// The ALPN protocol chosen by the server handshake, if any.
    pub alpn: Option<Vec<u8>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WriteState {
    Open,
    Closing,
    NotifyQueued,
    Flushed,
    Shutdown,
    Failed,
}

impl<S> TlsStream<S> {
    fn new(inner: S, sealer: Sealer, opener: Opener, alpn: Option<Vec<u8>>) -> Self {
        Self {
            inner,
            sealer,
            opener,
            raw: Vec::new(),
            rd: 0,
            pend_at: 0,
            pend_end: 0,
            wbuf: Vec::new(),
            wpos: 0,
            eof: false,
            write_state: WriteState::Open,
            alpn,
        }
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    pub fn into_inner(self) -> S {
        self.inner
    }

    fn fail_write(&mut self, error: io::Error) -> io::Error {
        // A truncated record cannot be followed by another TLS record.
        self.write_state = WriteState::Failed;
        self.wbuf.clear();
        self.wpos = 0;
        error
    }

    /// Push whatever is left of the sealed records into the transport.
    fn drain_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        // The loop stops on the length itself, not on what the write returns:
        // an empty slice reads as `Ok(0)`, which is the one thing a socket does
        // answer with without having written anything.
        while self.wpos < self.wbuf.len() {
            let n = match ready!(Pin::new(&mut self.inner).poll_write(cx, &self.wbuf[self.wpos..]))
            {
                Ok(0) => {
                    return Poll::Ready(Err(self.fail_write(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "the transport took no bytes of a sealed record",
                    ))));
                }
                Ok(n) => n,
                Err(error) => return Poll::Ready(Err(self.fail_write(error))),
            };
            self.wpos += n;
        }
        self.wbuf.clear();
        self.wpos = 0;
        Poll::Ready(Ok(()))
    }

    fn flush_transport(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        match ready!(Pin::new(&mut self.inner).poll_flush(cx)) {
            Ok(()) => Poll::Ready(Ok(())),
            Err(error) => Poll::Ready(Err(self.fail_write(error))),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for TlsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        loop {
            if me.pend_at < me.pend_end {
                let take = (me.pend_end - me.pend_at).min(buf.remaining());
                buf.put_slice(&me.raw[me.pend_at..me.pend_at + take]);
                me.pend_at += take;
                return Poll::Ready(Ok(()));
            }
            if me.eof {
                return Poll::Ready(Ok(()));
            }
            // Whatever we already hold comes first and only then the socket: a
            // socket hands us half a record all the time, so asking it only when
            // the buffer was short spins over the same bytes forever.
            let avail = me.raw.len() - me.rd;
            if avail >= 5 {
                let len = u16::from_be_bytes([me.raw[me.rd + 3], me.raw[me.rd + 4]]) as usize;
                // RFC 8446 §5.2: more than 2^14 + 256 is a record_overflow
                if len > core_tls::record::MAX_FRAGMENT + 256 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "tls record over the length limit",
                    )));
                }
                if avail >= 5 + len {
                    let start = me.rd;
                    me.rd += 5 + len;
                    let (kind, plain) = me
                        .opener
                        .open_in_place(&mut me.raw[start..start + 5 + len])?;
                    match kind {
                        ContentType::ApplicationData if plain > 0 => {
                            me.pend_at = start + 5;
                            me.pend_end = start + 5 + plain;
                        }
                        // an alert ends the stream, close_notify or not: the
                        // reference has nothing left to say either way
                        ContentType::Alert => me.eof = true,
                        // a post-handshake message we do not keep, which is what
                        // the reference does with NewSessionTicket as well
                        _ => {}
                    }
                    continue;
                }
            }
            // Nothing is being handed over here, so what has been opened can go.
            if me.rd > 0 {
                me.raw.drain(..me.rd);
                me.rd = 0;
                me.pend_at = 0;
                me.pend_end = 0;
            }
            // Read straight into the buffer's spare room: no zeroed scratch
            // array and no second copy.
            me.raw.reserve(CHUNK);
            let have = me.raw.len();
            let mut read = ReadBuf::uninit(me.raw.spare_capacity_mut());
            match Pin::new(&mut me.inner).poll_read(cx, &mut read) {
                Poll::Ready(Ok(())) => {
                    let got = read.filled().len();
                    if got == 0 {
                        me.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    // SAFETY: the reader initialised exactly `got` bytes of the
                    // spare capacity, starting at `have`.
                    unsafe { me.raw.set_len(have + got) };
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

/// Records sealed into one write at most: a few of them leave in one syscall.
const WRITE_RECORDS: usize = 4;

impl<S: AsyncWrite + Unpin> AsyncWrite for TlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        // Nothing to seal is nothing written: reporting zero keeps a caller from
        // sealing an empty record.
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if me.write_state != WriteState::Open {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(me.drain_out(cx))?;

        let take = buf
            .len()
            .min(WRITE_RECORDS * core_tls::record::MAX_FRAGMENT);
        for piece in buf[..take].chunks(core_tls::record::MAX_FRAGMENT) {
            if let Err(error) =
                me.sealer
                    .seal_into(ContentType::ApplicationData, piece, &mut me.wbuf)
            {
                return Poll::Ready(Err(me.fail_write(error)));
            }
        }
        // This call owns the accepted plaintext even if the socket stalls.
        // Only draining an earlier batch may make a new write pending.
        if let Poll::Ready(Err(error)) = me.drain_out(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        match me.write_state {
            WriteState::Failed => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            WriteState::Flushed | WriteState::Shutdown => return Poll::Ready(Ok(())),
            _ => {}
        }
        ready!(me.drain_out(cx))?;
        me.flush_transport(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        match me.write_state {
            WriteState::Open => me.write_state = WriteState::Closing,
            WriteState::Failed => return Pin::new(&mut me.inner).poll_shutdown(cx),
            WriteState::Shutdown => return Poll::Ready(Ok(())),
            _ => {}
        }
        if me.write_state != WriteState::Flushed {
            ready!(me.drain_out(cx))?;
            if me.write_state == WriteState::Closing {
                if let Err(error) =
                    me.sealer
                        .seal_into(ContentType::Alert, &CLOSE_NOTIFY, &mut me.wbuf)
                {
                    return Poll::Ready(Err(me.fail_write(error)));
                }
                me.write_state = WriteState::NotifyQueued;
                ready!(me.drain_out(cx))?;
            }
            ready!(me.flush_transport(cx))?;
            me.write_state = WriteState::Flushed;
        }
        match ready!(Pin::new(&mut me.inner).poll_shutdown(cx)) {
            Ok(()) => {
                me.write_state = WriteState::Shutdown;
                Poll::Ready(Ok(()))
            }
            Err(error) => Poll::Ready(Err(me.fail_write(error))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_tls::rustls::CipherSuite;
    use core_tls::tls13::TrafficKeys;
    use std::task::Waker;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

    fn test_stream(inner: DuplexStream) -> (TlsStream<DuplexStream>, Opener) {
        let suite = CipherSuite::TLS13_AES_128_GCM_SHA256;
        let keys = TrafficKeys {
            key: vec![0x31; 16],
            iv: [0x42; 12],
        };
        (
            TlsStream::new(
                inner,
                Sealer::new(suite, keys.clone()),
                Opener::new(suite, keys.clone()),
                None,
            ),
            Opener::new(suite, keys),
        )
    }

    async fn read_record(peer: &mut DuplexStream, opener: &mut Opener) -> (ContentType, Vec<u8>) {
        let mut header = [0; 5];
        peer.read_exact(&mut header).await.unwrap();
        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
        let mut record = header.to_vec();
        record.resize(5 + len, 0);
        peer.read_exact(&mut record[5..]).await.unwrap();
        let (kind, plain) = opener.open_in_place(&mut record).unwrap();
        (kind, record[5..5 + plain].to_vec())
    }

    #[tokio::test]
    async fn bounded_server_tls_write_cancellation_uses_current_buffer() {
        let (raw, mut peer) = duplex(8);
        let (mut stream, mut opener) = test_stream(raw);
        let first = b"first body";
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, first),
            Poll::Ready(Ok(n)) if n == first.len()
        ));
        assert!(
            Pin::new(&mut stream)
                .poll_write(&mut cx, b"discard this pending write")
                .is_pending()
        );
        assert!(Pin::new(&mut stream).poll_flush(&mut cx).is_pending());
        assert_eq!(stream.sealer.seq(), 1);

        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                async {
                    assert_eq!(stream.write(b"x").await.unwrap(), 1);
                    stream.flush().await.unwrap();
                },
                async {
                    assert_eq!(
                        read_record(&mut peer, &mut opener).await,
                        (ContentType::ApplicationData, first.to_vec())
                    );
                    assert_eq!(
                        read_record(&mut peer, &mut opener).await,
                        (ContentType::ApplicationData, b"x".to_vec())
                    );
                }
            );
        })
        .await
        .expect("drain both accepted writes");
        assert_eq!(stream.sealer.seq(), 2);
    }

    #[tokio::test]
    async fn bounded_server_tls_shutdown_drains_and_sends_one_alert() {
        let (raw, mut peer) = duplex(257);
        let (mut stream, mut opener) = test_stream(raw);
        let max_fragment = core_tls::record::MAX_FRAGMENT;
        let accepted = WRITE_RECORDS * max_fragment;
        let data = vec![0x5a; accepted + 3];
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, &data),
            Poll::Ready(Ok(n)) if n == accepted
        ));
        assert!(Pin::new(&mut stream).poll_shutdown(&mut cx).is_pending());
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, b"late"),
            Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::BrokenPipe
        ));

        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                async {
                    stream.shutdown().await.unwrap();
                    stream.shutdown().await.unwrap();
                    assert_eq!(
                        stream.write(b"closed").await.unwrap_err().kind(),
                        io::ErrorKind::BrokenPipe
                    );
                },
                async {
                    for expected in data[..accepted].chunks(max_fragment) {
                        let (kind, plain) = read_record(&mut peer, &mut opener).await;
                        assert_eq!(kind, ContentType::ApplicationData);
                        assert_eq!(plain.as_slice(), expected);
                    }
                    assert_eq!(
                        read_record(&mut peer, &mut opener).await,
                        (ContentType::Alert, CLOSE_NOTIFY.to_vec())
                    );
                    assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
                }
            );
        })
        .await
        .expect("drain the accepted batch and close_notify");
        assert_eq!(stream.sealer.seq(), WRITE_RECORDS as u64 + 1);
    }

    #[tokio::test]
    async fn server_tls_transport_error_does_not_send_new_records() {
        let (raw, peer) = duplex(8);
        let (mut stream, _) = test_stream(raw);
        assert_eq!(stream.write(b"first").await.unwrap(), 5);
        drop(peer);
        assert!(stream.flush().await.is_err());
        assert_eq!(
            stream.write(b"next").await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        let _ = stream.shutdown().await;
        assert_eq!(stream.sealer.seq(), 1);
    }
}
