//! The Vision download through the kernel: our own client stack (VLESS,
//! Vision, our TLS over TCP) against a scripted server that speaks Vision
//! inside TLS 1.3 and goes Direct the way Xray does. The server reads the
//! outer TLS one record at a time, so it knows exactly where TLS ends and
//! the raw bytes begin, in both directions.

use std::io::{self, Read, Write};
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use core_tls::rustls;
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::clash_state;
use crate::inbound::{AnyStream, Conn, Target};

const UUID_TEXT: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const UUID: [u8; 16] = [
    0xb8, 0x31, 0x38, 0x1d, 0x63, 0x24, 0x4d, 0x53, 0xad, 0x4f, 0x8c, 0xda, 0x48, 0xb3, 0x08, 0x11,
];
const CONTINUE: u8 = 0;
const END: u8 = 1;
const DIRECT: u8 = 2;
/// `[0][uuid][18][flow addon][command][port][atyp][v4]`
const HEAD: usize = 1 + 16 + 1 + 18 + 1 + 2 + 1 + 4;
const LIMIT: Duration = Duration::from_secs(30);

const CERT: &str = include_str!("../../../../../tests/golden/certs/localhost.crt");
const KEY: &str = include_str!("../../../../../tests/golden/certs/localhost.key");

fn server_config() -> Arc<rustls::ServerConfig> {
    core_tls::install_default_provider();
    let certs = rustls_pemfile::certs(&mut CERT.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .expect("cert");
    let key = rustls_pemfile::private_key(&mut KEY.as_bytes())
        .expect("key")
        .expect("a key");
    Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("server config"),
    )
}

/// Deterministic, non-repeating bytes, so a lost, reordered or duplicated
/// chunk cannot hide behind a constant fill.
fn pattern(len: usize, seed: u32) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2_654_435_761).wrapping_add(1);
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 11) as u8
        })
        .collect()
}

fn record(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind, 3, 3];
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// The inner client's first flight, as Vision sees it: a handshake record.
fn client_hello() -> Vec<u8> {
    let mut body = vec![1, 0, 0, 60];
    body.extend_from_slice(&[0x33; 60]);
    record(0x16, &body)
}

/// The inner ServerHello, TLS 1.3 (`[3, 4]`) or TLS 1.2 (`[3, 3]`).
fn server_hello(version: [u8; 2]) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend_from_slice(&[0x42; 32]);
    body.push(0);
    body.extend_from_slice(&0x1301u16.to_be_bytes());
    body.extend_from_slice(&[0, 0, 6, 0, 43, 0, 2]);
    body.extend_from_slice(&version);
    let mut handshake = vec![2, 0, 0, body.len() as u8];
    handshake.extend_from_slice(&body);
    record(0x16, &handshake)
}

fn server_app_data() -> Vec<u8> {
    record(0x17, &[0xa5; 32])
}

fn client_app_data() -> Vec<u8> {
    record(0x17, &[0x5c; 48])
}

/// What the server sends right behind its last outer record.
fn tail() -> Vec<u8> {
    pattern(3000, 9)
}

/// How the scripted server ends the connection.
#[derive(Clone)]
enum Close {
    /// the transport's FIN, with nothing in front of it
    Fin,
    /// the outer TLS says close_notify first, as Go's `crypto/tls` does on
    /// `Close`: what every Xray and sing-box server sends
    OuterCloseNotify,
    /// one more record of the server's own behind the Direct stream, which is
    /// what a server missing Xray's `SuppressOuterCloseNotify` leaks
    Extra(Vec<u8>),
}

fn frame(command: u8, content: &[u8], padding: usize) -> Vec<u8> {
    let mut out = vec![command];
    out.extend_from_slice(&(content.len() as u16).to_be_bytes());
    out.extend_from_slice(&(padding as u16).to_be_bytes());
    out.extend_from_slice(content);
    out.resize(out.len() + padding, 0);
    out
}

async fn read_record<R: AsyncRead + Unpin>(from: &mut R) -> Option<Vec<u8>> {
    let mut record = vec![0u8; 5];
    from.read_exact(&mut record).await.ok()?;
    let len = usize::from(u16::from_be_bytes([record[3], record[4]]));
    record.resize(5 + len, 0);
    from.read_exact(&mut record[5..])
        .await
        .expect("record body");
    Some(record)
}

fn feed(conn: &mut rustls::ServerConnection, record: &[u8], plain: &mut Vec<u8>) {
    let mut input = record;
    while !input.is_empty() {
        conn.read_tls(&mut input).expect("read_tls");
    }
    conn.process_new_packets().expect("outer records");
    let mut chunk = [0u8; 16 * 1024];
    loop {
        match conn.reader().read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => plain.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) => panic!("outer plaintext: {e}"),
        }
    }
}

fn sealed(conn: &mut rustls::ServerConnection) -> Vec<u8> {
    let mut out = Vec::new();
    while conn.wants_write() {
        conn.write_tls(&mut out).expect("write_tls");
    }
    out
}

/// The server's outer TLS and the plaintext it has opened but not parsed.
struct Outer {
    conn: rustls::ServerConnection,
    plain: Vec<u8>,
}

impl Outer {
    async fn accept(tcp: &mut TcpStream) -> Self {
        let mut conn = rustls::ServerConnection::new(server_config()).expect("server");
        let mut plain = Vec::new();
        while conn.is_handshaking() {
            tcp.write_all(&sealed(&mut conn))
                .await
                .expect("handshake write");
            let record = read_record(tcp).await.expect("handshake record");
            feed(&mut conn, &record, &mut plain);
        }
        tcp.write_all(&sealed(&mut conn)).await.expect("tickets");
        assert!(plain.is_empty());
        Self { conn, plain }
    }

    async fn fill(&mut self, tcp: &mut TcpStream, len: usize) {
        while self.plain.len() < len {
            let record = read_record(tcp).await.expect("record");
            feed(&mut self.conn, &record, &mut self.plain);
        }
    }

    async fn frame(&mut self, tcp: &mut TcpStream) -> (u8, Vec<u8>) {
        self.fill(tcp, 5).await;
        let content = usize::from(u16::from_be_bytes([self.plain[1], self.plain[2]]));
        let padding = usize::from(u16::from_be_bytes([self.plain[3], self.plain[4]]));
        self.fill(tcp, 5 + content + padding).await;
        let command = self.plain[0];
        let body = self.plain[5..5 + content].to_vec();
        self.plain.drain(..5 + content + padding);
        (command, body)
    }
}

/// Up to the server's answer: the request head, the inner client hello, then
/// the response head, the inner server hello and the first inner app record,
/// which ends the padding with Direct (or End), and the tail behind it.
async fn serve_start(listener: TcpListener, version: [u8; 2], direct: bool) -> (TcpStream, Outer) {
    let (mut tcp, _) = listener.accept().await.expect("accept");
    let mut outer = Outer::accept(&mut tcp).await;
    outer.fill(&mut tcp, HEAD + 16).await;
    assert_eq!(outer.plain[0], 0, "vless version");
    assert_eq!(&outer.plain[1..17], &UUID[..]);
    assert_eq!(&outer.plain[20..36], b"xtls-rprx-vision");
    assert_eq!(outer.plain[36], 1, "tcp command");
    assert_eq!(&outer.plain[HEAD..HEAD + 16], &UUID[..], "vision uuid");
    outer.plain.drain(..HEAD + 16);
    let mut content = Vec::new();
    while content.len() < client_hello().len() {
        let (command, body) = outer.frame(&mut tcp).await;
        assert_eq!(command, CONTINUE);
        content.extend(body);
    }
    assert_eq!(content, client_hello());

    let mut answer = vec![0, 0];
    answer.extend_from_slice(&UUID);
    answer.extend(frame(CONTINUE, &server_hello(version), 7));
    answer.extend(frame(
        if direct { DIRECT } else { END },
        &server_app_data(),
        3,
    ));
    if !direct {
        answer.extend(tail());
    }
    outer.conn.writer().write_all(&answer).expect("answer");
    let mut wire = sealed(&mut outer.conn);
    if direct {
        // raw bytes in the same segment as the last outer record: the client
        // reads them into its TLS buffer before it knows they are raw
        wire.extend(tail());
    }
    tcp.write_all(&wire).await.expect("answer write");
    (tcp, outer)
}

/// The rest: the client's inner app record ends its padding, then `down`
/// goes out raw (or inside TLS) while the upload is read to its end. Returns
/// the client's ending command and everything it sent after its hello: the
/// last frame may carry more than the app record when the relay read it
/// together with the first upload bytes.
async fn serve_rest(
    mut tcp: TcpStream,
    mut outer: Outer,
    down_direct: bool,
    down: Vec<u8>,
    close: Close,
) -> (u8, Vec<u8>) {
    let mut content = Vec::new();
    let command = loop {
        let (command, body) = outer.frame(&mut tcp).await;
        content.extend(body);
        if command != CONTINUE {
            break command;
        }
    };
    let up_direct = command == DIRECT;
    if up_direct {
        assert!(outer.plain.is_empty(), "no TLS payload after Direct");
    }
    content.append(&mut outer.plain);
    let conn = Arc::new(Mutex::new(outer.conn));
    let (mut rd, mut wr) = tcp.into_split();
    let read = {
        let conn = Arc::clone(&conn);
        async move {
            let mut got = content;
            if up_direct {
                rd.read_to_end(&mut got).await.expect("raw upload");
            } else {
                while let Some(record) = read_record(&mut rd).await {
                    feed(&mut conn.lock().expect("conn"), &record, &mut got);
                }
            }
            got
        }
    };
    let write = async move {
        if down_direct {
            wr.write_all(&down).await.expect("raw download");
        } else {
            for chunk in down.chunks(16 * 1024) {
                let out = {
                    let mut conn = conn.lock().expect("conn");
                    conn.writer().write_all(chunk).expect("seal");
                    sealed(&mut conn)
                };
                wr.write_all(&out).await.expect("tls download");
            }
        }
        match &close {
            Close::Fin => {}
            Close::OuterCloseNotify => {
                let out = {
                    let mut conn = conn.lock().expect("conn");
                    conn.send_close_notify();
                    sealed(&mut conn)
                };
                wr.write_all(&out).await.expect("close_notify");
            }
            Close::Extra(extra) => wr.write_all(extra).await.expect("extra record"),
        }
        wr.shutdown().await.expect("server shutdown");
    };
    let (got, ()) = tokio::join!(read, write);
    (command, got)
}

async fn vision_upstream(port: u16) -> AnyStream {
    let outbound = json!({
        "type": "vless",
        "tag": "out",
        "server": "127.0.0.1",
        "server_port": port,
        "uuid": UUID_TEXT,
        "flow": "xtls-rprx-vision",
        "tls": {"enabled": true, "server_name": "localhost", "certificate": CERT}
    });
    let vless = crate::outbound::secure::Vless::build(
        outbound.as_object().expect("object"),
        "outbounds[0]",
    )
    .expect("build");
    vless
        .connect(&Target::Ip("127.0.0.1:443".parse().expect("addr")))
        .await
        .expect("connect")
}

/// A connected loopback pair: `(accepted, connected)`.
async fn pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (connected, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
    (accepted.expect("accept").0, connected.expect("connect"))
}

fn meta() -> clash_state::ConnMeta {
    clash_state::ConnMeta {
        network: "tcp",
        inbound: "redirect-in".into(),
        source: "192.168.1.10:5000".into(),
        host: "example.com".into(),
        destination: "example.com:443".into(),
        chains: vec!["out".into()],
        rule: "final".into(),
        rule_payload: String::new(),
    }
}

/// One whole connection: inner hello both ways, the inner app records that
/// end the padding, then `up` and `down` at once, every byte and both
/// counters checked. Returns the client's ending command and whether the
/// download was spliced.
async fn run(
    version: [u8; 2],
    direct: bool,
    up: Vec<u8>,
    down: Vec<u8>,
    close: Close,
) -> (u8, bool) {
    run_with_flight(
        version,
        direct,
        up,
        down,
        close,
        (client_app_data(), usize::MAX),
        super::splice,
    )
    .await
}

async fn run_with_flight(
    version: [u8; 2],
    direct: bool,
    up: Vec<u8>,
    down: Vec<u8>,
    close: Close,
    (flight, fragment): (Vec<u8>, usize),
    splice_io: impl FnMut(RawFd, RawFd, usize) -> io::Result<usize> + Send + 'static,
) -> (u8, bool) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = tokio::spawn({
        let down = down.clone();
        let close = close.clone();
        async move {
            let (tcp, outer) = serve_start(listener, version, direct).await;
            serve_rest(tcp, outer, direct, down, close).await
        }
    });
    let mut upstream = vision_upstream(port).await;
    assert!(crate::inbound::vision_splice_candidate(&mut upstream));

    let (relay_client, lan) = pair().await;
    let tracker = clash_state::ConnHandle::open(meta());
    let id = tracker.id().to_string();
    let relay = tokio::spawn(async move {
        let mut relay_client = relay_client;
        let result = super::relay_vision_with_splice(
            &mut relay_client,
            &mut upstream,
            Some(&tracker),
            &super::HalfOpen::default(),
            splice_io,
        )
        .await;
        let counted = clash_state::snapshot()
            .0
            .into_iter()
            .find(|view| view.id == id)
            .map(|view| (view.upload, view.download))
            .expect("entry");
        (result, counted)
    });

    let (mut lan_r, mut lan_w) = lan.into_split();
    lan_w.write_all(&client_hello()).await.expect("hello");
    let mut want_first = server_hello(version);
    want_first.extend(server_app_data());
    let mut first = vec![0u8; want_first.len()];
    tokio::time::timeout(LIMIT, lan_r.read_exact(&mut first))
        .await
        .expect("first answer in time")
        .expect("first answer");
    assert_eq!(first, want_first);
    for part in flight.chunks(fragment) {
        lan_w.write_all(part).await.expect("app data");
        tokio::task::yield_now().await;
    }

    // The upload half-closes as soon as it is sent, in both modes: the
    // download, through outer TLS or Direct, must still arrive in full.
    let write = {
        let up = up.clone();
        async move {
            lan_w.write_all(&up).await.expect("upload");
            lan_w.shutdown().await.expect("lan shutdown");
            lan_w
        }
    };
    let read = async move {
        let mut got = Vec::new();
        lan_r.read_to_end(&mut got).await.expect("download");
        got
    };
    let (_lan_w, got_down) = tokio::time::timeout(LIMIT, async { tokio::join!(write, read) })
        .await
        .expect("lan side in time");
    let (command, got_up) = tokio::time::timeout(LIMIT, server)
        .await
        .expect("server in time")
        .expect("server task");
    let mut want_up = flight;
    want_up.extend_from_slice(&up);
    let mut want_down = tail();
    want_down.extend_from_slice(&down);
    if let Close::Extra(extra) = &close {
        // the relay is a pipe from the switch on: whatever the peer put behind
        // the payload arrives as it is
        want_down.extend_from_slice(extra);
    }
    assert_eq!(got_up.len(), want_up.len());
    assert!(got_up == want_up, "upload corrupted");
    assert_eq!(got_down.len(), want_down.len());
    assert!(got_down == want_down, "download corrupted");

    let (result, counted) = tokio::time::timeout(LIMIT, relay)
        .await
        .expect("relay in time")
        .expect("relay task");
    let spliced = result.expect("relay result");
    let want_up = client_hello().len() + want_up.len();
    let want_down = want_first.len() + want_down.len();
    assert_eq!(counted, (want_up as u64, want_down as u64), "counters");
    (command, spliced)
}

#[tokio::test]
async fn large_fragmented_inner_record_switches_only_after_the_final_outer_frame() {
    for fragment in [3, 8192, usize::MAX] {
        let mut flight = record(0x14, &[1]);
        flight.extend(record(0x17, &pattern(16384, 17)));
        let (command, spliced) = run_with_flight(
            [3, 4],
            true,
            pattern(1024 * 1024 + 7, 18),
            pattern(1024 * 1024 + 9, 19),
            Close::Fin,
            (flight, fragment),
            super::splice,
        )
        .await;
        assert_eq!(command, DIRECT, "inner fragment size {fragment}");
        assert!(spliced);
    }
}

#[tokio::test]
async fn a_direct_download_moves_to_the_kernel_with_every_byte_in_order() {
    let (command, spliced) = run(
        [3, 4],
        true,
        pattern(4 * 1024 * 1024 + 3, 1),
        pattern(8 * 1024 * 1024 + 5, 2),
        Close::Fin,
    )
    .await;
    assert_eq!(
        command, DIRECT,
        "the client goes Direct on its own side too"
    );
    assert!(spliced, "the Direct download must leave userspace");
}

#[tokio::test]
async fn direct_download_falls_back_when_splice_rejects_the_source() {
    let injected = Arc::new(AtomicBool::new(false));
    let failed = Arc::clone(&injected);
    let (command, _) = run_with_flight(
        [3, 4],
        true,
        pattern(128 * 1024 + 3, 21),
        pattern(512 * 1024 + 5, 22),
        Close::Fin,
        (client_app_data(), usize::MAX),
        move |_, _, _| {
            failed.store(true, Ordering::Relaxed);
            Err(io::Error::from_raw_os_error(libc::EINVAL))
        },
    )
    .await;
    assert_eq!(command, DIRECT);
    assert!(injected.load(Ordering::Relaxed));
}

#[tokio::test]
async fn direct_download_drains_the_pipe_when_splice_rejects_a_short_write_retry() {
    let injected = Arc::new(AtomicBool::new(false));
    let failed = Arc::clone(&injected);
    let mut source = None;
    let mut wrote_partial = false;
    let (command, _) = run_with_flight(
        [3, 4],
        true,
        pattern(128 * 1024 + 3, 23),
        pattern(512 * 1024 + 5, 24),
        Close::Fin,
        (client_app_data(), usize::MAX),
        move |from, to, len| {
            if from == *source.get_or_insert(from) {
                return super::splice(from, to, len);
            }
            if wrote_partial {
                failed.store(true, Ordering::Relaxed);
                return Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP));
            }
            if len <= 1 {
                return super::splice(from, to, len);
            }
            let moved = super::splice(from, to, len.min(257).min(len - 1))?;
            wrote_partial = moved > 0;
            Ok(moved)
        },
    )
    .await;
    assert_eq!(command, DIRECT);
    assert!(injected.load(Ordering::Relaxed));
}

#[tokio::test]
async fn upload_failure_drains_queued_vision_download_without_reading_more() {
    use std::pin::Pin;
    use std::sync::atomic::AtomicUsize;
    use std::task::{Context, Poll, Waker};
    use tokio::io::{AsyncWrite, DuplexStream, ReadBuf};

    struct BrokenUpload {
        io: DuplexStream,
        read_polls: Arc<AtomicUsize>,
    }

    impl AsyncRead for BrokenUpload {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.read_polls.fetch_add(1, Ordering::Relaxed);
            Pin::new(&mut self.io).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for BrokenUpload {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "upload write",
            )))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let payload = pattern(96, 27);
    let (mut client, mut app) = tokio::io::duplex(64);
    let (io, mut peer) = tokio::io::duplex(256);
    let read_polls = Arc::new(AtomicUsize::new(0));
    let mut upstream: AnyStream = Box::new(BrokenUpload {
        io,
        read_polls: Arc::clone(&read_polls),
    });
    peer.write_all(&payload).await.unwrap();

    let mut received = vec![0; 64];
    {
        let half = super::HalfOpen::default();
        let mut relay =
            std::pin::pin!(super::relay_vision(&mut client, &mut upstream, None, &half,));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(relay.as_mut().poll(&mut cx).is_pending());
        let reads_before_abort = read_polls.load(Ordering::Relaxed);
        assert!(reads_before_abort > 0);

        app.read_exact(&mut received).await.unwrap();
        app.write_all(b"upload").await.unwrap();
        peer.write_all(b"not yet accepted by the relay")
            .await
            .unwrap();
        let error = tokio::time::timeout(LIMIT, relay)
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(error.to_string(), "upload write");
        assert_eq!(read_polls.load(Ordering::Relaxed), reads_before_abort);
    }
    drop(client);
    app.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, payload);
}

#[tokio::test]
async fn terminal_drain_moves_the_pending_splice_pipe_to_the_client() {
    let pipe = super::Pipe::new().unwrap();
    let payload = b"staged Direct download";
    // SAFETY: the pipe owns its live write descriptor and payload has the stated length.
    let written = unsafe { libc::write(pipe.write, payload.as_ptr().cast(), payload.len()) };
    assert_eq!(written, payload.len() as isize);
    let mut down = super::Down::Splice(Some(pipe), payload.len());
    let (mut client, mut app) = tokio::io::duplex(8);
    tokio::time::timeout(LIMIT, async {
        let (result, got) = tokio::join!(
            std::future::poll_fn(|cx| down.poll_drain(cx, &mut client, None)),
            async {
                let mut got = vec![0; payload.len()];
                app.read_exact(&mut got).await.unwrap();
                got
            }
        );
        result.unwrap();
        assert_eq!(got.as_slice(), payload);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn without_direct_the_relay_stays_in_userspace() {
    let (command, spliced) = run(
        [3, 3],
        false,
        pattern(1024 * 1024 + 3, 3),
        pattern(1024 * 1024 + 5, 4),
        Close::Fin,
    )
    .await;
    assert_eq!(command, END, "TLS 1.2 inside keeps the outer TLS");
    assert!(!spliced, "End must keep the download in userspace");
}

#[tokio::test]
async fn the_api_still_closes_a_spliced_download() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = tokio::spawn(async move {
        let (mut tcp, _outer) = serve_start(listener, [3, 4], true).await;
        // hold the connection open until the relay drops it
        let mut sink = Vec::new();
        let _ = tcp.read_to_end(&mut sink).await;
    });
    let upstream = vision_upstream(port).await;
    let (relay_client, lan) = pair().await;
    let tracker = clash_state::ConnHandle::open(meta());
    let id = tracker.id();
    let relay = tokio::spawn(async move {
        crate::inbound::pump_conn_tracked(relay_client, Conn::Plain(upstream), &[], Some(&tracker))
            .await
    });

    let (mut lan_r, mut lan_w) = lan.into_split();
    lan_w.write_all(&client_hello()).await.expect("hello");
    let mut want = server_hello([3, 4]);
    want.extend(server_app_data());
    want.extend(tail());
    let mut got = vec![0u8; want.len()];
    tokio::time::timeout(LIMIT, lan_r.read_exact(&mut got))
        .await
        .expect("answer in time")
        .expect("answer");
    assert_eq!(got, want);
    tokio::time::sleep(Duration::from_millis(50)).await;

    assert!(clash_state::close(id));
    let result = tokio::time::timeout(LIMIT, relay)
        .await
        .expect("relay ends after the close")
        .expect("relay task");
    assert!(result.is_err(), "a closed connection reports it");
    tokio::time::timeout(LIMIT, server)
        .await
        .expect("server sees the close")
        .expect("server task");
    let mut rest = Vec::new();
    let _ = lan_r.read_to_end(&mut rest).await;
    assert!(
        rest.is_empty(),
        "nothing after the close: {} bytes",
        rest.len()
    );
}

/// A server that ends its outer TLS the way Go's `crypto/tls` does -- an
/// encrypted close_notify, then the socket -- must end the download as an end
/// of stream. Our own TLS stack used to hand that record back as an error, so
/// every TLS-wrapped Vision download died with an aborted relay just as the
/// last bytes were due; the whole payload has to arrive and the relay has to
/// come back `Ok`. The alert is consumed here and never reaches the LAN
/// client: it belongs to the tunnel, not to the session inside it.
#[tokio::test]
async fn an_outer_close_notify_ends_a_userspace_download_cleanly() {
    let (command, spliced) = run(
        [3, 3],
        false,
        pattern(96 * 1024 + 3, 11),
        pattern(512 * 1024 + 5, 12),
        Close::OuterCloseNotify,
    )
    .await;
    assert_eq!(command, END, "TLS 1.2 inside keeps the outer TLS");
    assert!(!spliced, "End keeps the download in userspace");
}

/// What a peer that is missing Xray's `SuppressOuterCloseNotify` leaks: once
/// Vision is Direct the socket carries the inner session as it is, and a
/// close_notify of the *outer* TLS written behind it is just more bytes on
/// that socket. The relay is a pipe from the switch on -- Xray's
/// `CopyRawConnIfExist` is too -- so those bytes reach the client unchanged,
/// where they are a record that cannot be decrypted: `bad record mac`, which
/// OpenSSL 3.2 and later report as `record layer failure`, right after a
/// complete response body.
///
/// The test pins our side of it: nothing is added, dropped or reordered, so a
/// tail like this can only have come from the peer. There is no fix on this
/// end -- the bytes are forwarded before the stream ends, and holding them
/// back would cost every chunk its last 24 bytes of latency.
#[tokio::test]
async fn a_peers_extra_record_after_direct_reaches_the_client_unchanged() {
    let mut leak = vec![0x17, 0x03, 0x03, 0x00, 0x13];
    leak.extend_from_slice(&[0xab; 19]);
    let (command, spliced) = run(
        [3, 4],
        true,
        pattern(8 * 1024 + 1, 13),
        pattern(512 * 1024 + 7, 14),
        Close::Extra(leak),
    )
    .await;
    assert_eq!(command, DIRECT, "the client goes Direct on its side too");
    assert!(spliced, "the Direct download leaves userspace");
}
