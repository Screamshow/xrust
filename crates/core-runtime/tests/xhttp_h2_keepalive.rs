//! XHTTP over HTTP/2: liveness of pooled connections, end to end. Our own
//! client box (mixed inbound -> vless over xhttp, TLS + h2) talks to our own
//! server box through a TCP relay in this process. The relay can go silent
//! on a connection (stops forwarding both ways, keeps the sockets open), the
//! way a NAT timeout or a server reboot without RST looks to the client, or
//! reset it.
//!
//! The keep-alive period is shortened through `xmux.h_keep_alive_period`;
//! the PING timeout is the production one.
//! The gRPC regression test uses the same relay in front of stock Xray.

use portable_atomic::AtomicU64;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

// The embedded runtimes share a process-wide DNS resolver and log settings.
static STAND_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

/// Keep-alive period the tests run with, seconds.
const PERIOD_SECS: u64 = 1;

/// PING timeout of the client (same as Xray's HTTP/2 default).
const PING_TIMEOUT: Duration = Duration::from_secs(15);

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("port")
        .local_addr()
        .expect("addr")
        .port()
}

fn inbound_addr(instance: &core_runtime::BoxInstance, tag: &str) -> SocketAddr {
    instance
        .inbound_addrs()
        .iter()
        .find(|(t, _)| t == tag)
        .map(|(_, a)| *a)
        .unwrap_or_else(|| panic!("no inbound {tag}"))
}

fn cert_file(name: &str) -> String {
    format!(
        "{}/../../tests/golden/certs/{name}",
        env!("CARGO_MANIFEST_DIR")
    )
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Link {
    Run,
    Silent,
    Reset,
}

/// A TCP relay in front of the server box. Every accepted connection gets
/// its own control, so silencing the current ones leaves new ones working.
#[derive(Clone, Default)]
struct Relay {
    links: Arc<Mutex<Vec<watch::Sender<Link>>>>,
    accepted: Arc<AtomicUsize>,
    /// bytes forwarded client -> server
    up_bytes: Arc<AtomicU64>,
}

impl Relay {
    async fn spawn(target: SocketAddr) -> (Self, SocketAddr) {
        Self::spawn_at(target, ([127, 0, 0, 1], 0).into()).await
    }

    async fn spawn_at(target: SocketAddr, listen: SocketAddr) -> (Self, SocketAddr) {
        let listener = TcpListener::bind(listen).await.expect("bind relay");
        let addr = listener.local_addr().expect("relay addr");
        let relay = Self::default();
        let this = relay.clone();
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let Ok(server) = TcpStream::connect(target).await else {
                    continue;
                };
                this.accepted.fetch_add(1, Ordering::SeqCst);
                let (tx, rx) = watch::channel(Link::Run);
                this.links.lock().unwrap().push(tx);
                tokio::spawn(pump(client, server, rx, this.up_bytes.clone()));
            }
        });
        (relay, addr)
    }

    fn set_all(&self, state: Link) {
        for link in self.links.lock().unwrap().iter() {
            let _ = link.send(state);
        }
    }

    fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }

    fn up_bytes(&self) -> u64 {
        self.up_bytes.load(Ordering::SeqCst)
    }
}

async fn pump(
    mut client: TcpStream,
    mut server: TcpStream,
    mut rx: watch::Receiver<Link>,
    up_bytes: Arc<AtomicU64>,
) {
    let mut up = vec![0u8; 16 * 1024];
    let mut down = vec![0u8; 16 * 1024];
    loop {
        let state = *rx.borrow_and_update();
        match state {
            Link::Run => {}
            Link::Silent => {
                // hold both sockets and read nothing, until told otherwise
                if rx.changed().await.is_err() {
                    std::future::pending::<()>().await;
                }
                continue;
            }
            Link::Reset => {
                // drop with SO_LINGER 0: an RST both ways
                let _ = socket2::SockRef::from(&client).set_linger(Some(Duration::ZERO));
                let _ = socket2::SockRef::from(&server).set_linger(Some(Duration::ZERO));
                return;
            }
        }
        tokio::select! {
            changed = rx.changed() => {
                if changed.is_err() {
                    return;
                }
            }
            read = client.read(&mut up) => match read {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    up_bytes.fetch_add(n as u64, Ordering::SeqCst);
                    if server.write_all(&up[..n]).await.is_err() {
                        return;
                    }
                }
            },
            read = server.read(&mut down) => match read {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    if client.write_all(&down[..n]).await.is_err() {
                        return;
                    }
                }
            },
        }
    }
}

struct Stand {
    client: core_runtime::BoxInstance,
    client_config: Value,
    _server: core_runtime::BoxInstance,
    socks: SocketAddr,
    relay: Relay,
}

/// Server box <- relay <- client box, vless over xhttp `mode`, TLS + h2.
async fn stand(mode: &str, xmux: Value) -> Stand {
    static ENV: std::sync::Once = std::sync::Once::new();
    ENV.call_once(|| {
        // closed packet-up sessions end quickly, so idle means idle
        // SAFETY: set once, before any box of this binary is started
        unsafe {
            std::env::set_var("XRUST_XHTTP_HALF_CLOSE_IDLE_MS", "500");
        }
    });
    let server_in = json!({
        "type": "vless",
        "tag": "vless-in",
        "listen": "127.0.0.1",
        "listen_port": free_port(),
        "users": [{"name": "alice", "uuid": UUID}],
        "transport": {"type": "xhttp", "path": "/ka"},
        "tls": {
            "enabled": true,
            "certificate_path": cert_file("localhost.crt"),
            "key_path": cert_file("localhost.key"),
            "alpn": ["h2"]
        }
    });
    let server = core_runtime::start(&json!({
        "log": {"level": "error"},
        "inbounds": [server_in],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"final": "direct"}
    }))
    .await
    .expect("start server");
    let (relay, relay_addr) = Relay::spawn(inbound_addr(&server, "vless-in")).await;
    let client_out = json!({
        "type": "vless",
        "tag": "out",
        "uuid": UUID,
        "server": "127.0.0.1",
        "server_port": relay_addr.port(),
        "transport": {"type": "xhttp", "path": "/ka", "mode": mode, "xmux": xmux},
        "tls": {
            "enabled": true,
            "server_name": "localhost",
            "insecure": true,
            "alpn": ["h2"]
        }
    });
    let client_config = json!({
        "log": {"level": "error"},
        "inbounds": [{
            "type": "mixed",
            "tag": "mixed-in",
            "listen": "127.0.0.1",
            "listen_port": free_port()
        }],
        "outbounds": [client_out, {"type": "direct", "tag": "direct"}],
        "route": {"final": "out"}
    });
    let client = core_runtime::start(&client_config)
        .await
        .expect("start client");
    let socks = inbound_addr(&client, "mixed-in");
    Stand {
        client,
        client_config,
        _server: server,
        socks,
        relay,
    }
}

fn keepalive_xmux() -> Value {
    json!({"max_connections": 1, "h_keep_alive_period": PERIOD_SECS})
}

async fn socks_connect(socks: SocketAddr, target: SocketAddr) -> std::io::Result<TcpStream> {
    let mut stream = TcpStream::connect(socks).await?;
    stream.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await?;
    let mut request = vec![0x05, 0x01, 0x00, 1];
    match target.ip() {
        IpAddr::V4(ip) => request.extend_from_slice(&ip.octets()),
        IpAddr::V6(_) => panic!("v4 target"),
    }
    request.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request).await?;
    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).await?;
    if reply[1] != 0 {
        return Err(std::io::Error::other(format!("socks reply {}", reply[1])));
    }
    Ok(stream)
}

async fn spawn_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let addr = listener.local_addr().expect("echo addr");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

async fn echo_on(stream: &mut TcpStream, data: &[u8]) -> Result<(), String> {
    stream
        .write_all(data)
        .await
        .map_err(|e| format!("write: {e}"))?;
    let mut got = vec![0; data.len()];
    stream
        .read_exact(&mut got)
        .await
        .map_err(|e| format!("read: {e}"))?;
    if got.as_slice() != data {
        return Err("echo mismatch".to_string());
    }
    Ok(())
}

/// One echo round trip through the client box within `within`.
async fn echo_once(socks: SocketAddr, echo: SocketAddr, within: Duration) -> Result<(), String> {
    let run = async {
        let mut s = socks_connect(socks, echo)
            .await
            .map_err(|e| format!("connect: {e}"))?;
        echo_on(&mut s, b"ping-through").await
    };
    match tokio::time::timeout(within, run).await {
        Ok(result) => result,
        Err(_) => Err(format!("timed out after {within:?}")),
    }
}

#[tokio::test]
async fn hot_reload_reuses_only_an_unchanged_xhttp_pool() {
    let _stand_guard = STAND_LOCK.lock().await;
    tokio::time::timeout(Duration::from_secs(15), async {
        let echo = spawn_echo().await;
        let mut stand = stand("stream-one", keepalive_xmux()).await;
        let mut original = socks_connect(stand.socks, echo)
            .await
            .expect("first session");
        echo_on(&mut original, b"before reload")
            .await
            .expect("initial data on the old stream");
        assert_eq!(stand.relay.accepted(), 1);

        stand.client_config["outbounds"]
            .as_array_mut()
            .unwrap()
            .swap(0, 1);
        stand
            .client
            .reload_in_place(&stand.client_config)
            .await
            .expect("reload with outbounds reordered");
        echo_on(&mut original, b"after reorder")
            .await
            .expect("the original stream survives reordering");
        echo_once(stand.socks, echo, Duration::from_secs(4))
            .await
            .expect("new stream after reordering");
        assert_eq!(stand.relay.accepted(), 1, "reuse the original H2 socket");

        stand.client_config["outbounds"][1]["transport"]["xmux"]["h_keep_alive_period"] =
            json!(PERIOD_SECS + 1);
        stand
            .client
            .reload_in_place(&stand.client_config)
            .await
            .expect("reload with a different XMUX configuration");
        echo_once(stand.socks, echo, Duration::from_secs(4))
            .await
            .expect("new stream with changed XMUX settings");
        assert_eq!(
            stand.relay.accepted(),
            2,
            "changed settings use a new H2 socket"
        );
        echo_on(&mut original, b"after replacing the pool")
            .await
            .expect("changing the pool does not interrupt the original stream");
        assert_eq!(stand.relay.accepted(), 2);

        stand.client_config["dns"] = json!({
            "servers": [{"type": "local", "tag": "resolver"}],
            "final": "resolver"
        });
        stand
            .client
            .reload_in_place(&stand.client_config)
            .await
            .expect("reload with a different resolver policy");
        echo_once(stand.socks, echo, Duration::from_secs(4))
            .await
            .expect("new stream after resolver policy change");
        assert_eq!(stand.relay.accepted(), 3, "resolver changes use a new pool");
    })
    .await
    .expect("XHTTP hot reload round trips timed out");
}

#[tokio::test]
async fn hot_reload_reopens_xhttp_when_a_dns_rule_set_changes() {
    let _stand_guard = STAND_LOCK.lock().await;
    tokio::time::timeout(Duration::from_secs(15), async {
        let echo = spawn_echo().await;
        let mut stand = stand("stream-one", keepalive_xmux()).await;
        let port = stand.client_config["outbounds"][0]["server_port"]
            .as_u64()
            .unwrap() as u16;
        let (second_relay, _) = Relay::spawn_at(
            inbound_addr(&stand._server, "vless-in"),
            ([127, 0, 0, 2], port).into(),
        )
        .await;
        stand.client_config["outbounds"][0]["server"] = json!("proxy.test");
        stand.client_config["dns"] = json!({
            "servers": [
                {"type": "hosts", "tag": "first", "path": [], "predefined": {"proxy.test": ["127.0.0.1"]}},
                {"type": "hosts", "tag": "second", "path": [], "predefined": {"proxy.test": ["127.0.0.2"]}}
            ],
            "rules": [{
                "type": "logical", "mode": "and", "rules": [{"rule_set": "proxy-hosts"}],
                "action": "route", "server": "first"
            }],
            "strategy": "ipv4_only", "final": "second"
        });
        stand.client_config["route"]["rule_set"] = json!([{
            "type": "inline", "tag": "proxy-hosts", "rules": [{"domain": "proxy.test"}]
        }]);
        stand
            .client
            .reload_in_place(&stand.client_config)
            .await
            .unwrap();
        let mut original = socks_connect(stand.socks, echo).await.unwrap();
        echo_on(&mut original, b"first address").await.unwrap();
        assert_eq!((stand.relay.accepted(), second_relay.accepted()), (1, 0));

        stand.client_config["route"]["rule_set"]
            .as_array_mut()
            .unwrap()
            .push(
                json!({"type": "inline", "tag": "unrelated", "rules": [{"domain": "other.test"}]}),
            );
        stand
            .client
            .reload_in_place(&stand.client_config)
            .await
            .unwrap();
        echo_once(stand.socks, echo, Duration::from_secs(4))
            .await
            .expect("new stream after adding an unrelated rule set");
        assert_eq!((stand.relay.accepted(), second_relay.accepted()), (1, 0));

        stand.client_config["route"]["rule_set"][0]["rules"][0]["domain"] = json!("other.test");
        stand
            .client
            .reload_in_place(&stand.client_config)
            .await
            .unwrap();
        echo_once(stand.socks, echo, Duration::from_secs(4))
            .await
            .expect("new stream after changing the DNS rule set");
        assert_eq!((stand.relay.accepted(), second_relay.accepted()), (1, 1));
        let old_bytes = stand.relay.up_bytes();
        echo_on(&mut original, b"still on the first address")
            .await
            .unwrap();
        assert!(stand.relay.up_bytes() > old_bytes);
    })
    .await
    .expect("XHTTP DNS rule-set reload timed out");
}

#[tokio::test]
async fn hot_reload_reopens_xhttp_when_the_hosts_file_changes() {
    let _stand_guard = STAND_LOCK.lock().await;
    tokio::time::timeout(Duration::from_secs(15), async {
        let echo = spawn_echo().await;
        let mut stand = stand("stream-one", keepalive_xmux()).await;
        let port = stand.client_config["outbounds"][0]["server_port"]
            .as_u64()
            .unwrap() as u16;
        let (second_relay, _) = Relay::spawn_at(
            inbound_addr(&stand._server, "vless-in"),
            ([127, 0, 0, 2], port).into(),
        )
        .await;
        let path =
            std::env::temp_dir().join(format!("xrust-reload-hosts-{}-{port}", std::process::id()));
        std::fs::write(&path, "127.0.0.1 proxy.test\n").unwrap();
        stand.client_config["outbounds"][0]["server"] = json!("proxy.test");
        stand.client_config["dns"] = json!({
            "servers": [{"type": "hosts", "tag": "proxy-hosts", "path": path}],
            "strategy": "ipv4_only", "final": "proxy-hosts"
        });
        stand
            .client
            .reload_in_place(&stand.client_config)
            .await
            .unwrap();
        let mut original = socks_connect(stand.socks, echo).await.unwrap();
        echo_on(&mut original, b"first address").await.unwrap();
        assert_eq!((stand.relay.accepted(), second_relay.accepted()), (1, 0));

        stand
            .client
            .reload_in_place(&stand.client_config)
            .await
            .unwrap();
        echo_once(stand.socks, echo, Duration::from_secs(4))
            .await
            .unwrap();
        assert_eq!((stand.relay.accepted(), second_relay.accepted()), (1, 0));

        std::fs::write(&path, "127.0.0.2 proxy.test\n").unwrap();
        stand
            .client
            .reload_in_place(&stand.client_config)
            .await
            .unwrap();
        echo_once(stand.socks, echo, Duration::from_secs(4))
            .await
            .unwrap();
        assert_eq!((stand.relay.accepted(), second_relay.accepted()), (1, 1));
        let old_bytes = stand.relay.up_bytes();
        echo_on(&mut original, b"still on the first address")
            .await
            .unwrap();
        assert!(stand.relay.up_bytes() > old_bytes);
        std::fs::remove_file(path).unwrap();
    })
    .await
    .expect("XHTTP hosts-file reload timed out");
}

#[tokio::test]
async fn hot_reload_revalidates_dns_tls_before_opening_a_new_xhttp_stream() {
    let _stand_guard = STAND_LOCK.lock().await;
    struct CaFile(std::path::PathBuf);
    impl Drop for CaFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    tokio::time::timeout(Duration::from_secs(15), async {
        use core_runtime::dns::codec::{parse_query, synth_address};

        let echo = spawn_echo().await;
        let mut stand = stand("stream-one", keepalive_xmux()).await;
        let dns_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dns_port = dns_listener.local_addr().unwrap().port();
        let cert = std::fs::read(cert_file("urltest-valid.crt")).unwrap();
        let key = std::fs::read(cert_file("localhost.key")).unwrap();
        let certs = rustls_pemfile::certs(&mut cert.as_slice())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = rustls_pemfile::private_key(&mut key.as_slice())
            .unwrap()
            .unwrap();
        let config = core_tls::rustls::ServerConfig::builder_with_provider(Arc::new(
            core_crypto::provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let dns_connections = Arc::new(AtomicUsize::new(0));
        let accepted = Arc::clone(&dns_connections);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = dns_listener.accept().await {
                accepted.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let length = tls.read_u16().await.unwrap();
                    let mut wire = vec![0; usize::from(length)];
                    tls.read_exact(&mut wire).await.unwrap();
                    let (query, _) = parse_query(&wire).unwrap();
                    let answer = synth_address(&query, "127.0.0.1".parse().unwrap(), 60).unwrap();
                    tls.write_u16(answer.len().try_into().unwrap())
                        .await
                        .unwrap();
                    tls.write_all(&answer).await.unwrap();
                });
            }
        });

        let ca = CaFile(std::env::temp_dir().join(format!(
            "xrust-reload-dns-ca-{}-{dns_port}.pem",
            std::process::id()
        )));
        std::fs::copy(cert_file("urltest-ca.crt"), &ca.0).unwrap();
        stand.client_config["outbounds"][0]["server"] = json!("proxy.test");
        stand.client_config["dns"] = json!({
            "servers": [{
                "type": "tls", "tag": "dot", "server": "127.0.0.1", "server_port": dns_port,
                "tls": {"server_name": "localhost", "certificate_path": &ca.0},
            }],
            "strategy": "ipv4_only", "final": "dot", "disable_cache": true,
        });
        stand
            .client
            .reload_in_place(&stand.client_config)
            .await
            .unwrap();
        let mut original = socks_connect(stand.socks, echo).await.unwrap();
        echo_on(&mut original, b"before CA rotation").await.unwrap();
        assert_eq!(stand.relay.accepted(), 1);
        let before = dns_connections.load(Ordering::SeqCst);
        assert!(before > 0);

        std::fs::copy(cert_file("localhost.crt"), &ca.0).unwrap();
        stand
            .client
            .reload_in_place(&stand.client_config)
            .await
            .unwrap();
        assert!(
            echo_once(stand.socks, echo, Duration::from_secs(4))
                .await
                .is_err(),
            "opening a new stream must validate the DNS server against the new CA"
        );
        assert!(dns_connections.load(Ordering::SeqCst) > before);
        assert_eq!(stand.relay.accepted(), 1);
        echo_on(&mut original, b"after CA rotation").await.unwrap();
    })
    .await
    .expect("XHTTP DNS CA reload timed out");
}

/// Sessions after the link went silent: the first one is expected to wait
/// out at most one detection window, the rest must be prompt.
async fn recovers_after_silent_loss(mode: &str) {
    let echo = spawn_echo().await;
    let stand = stand(mode, keepalive_xmux()).await;
    echo_once(stand.socks, echo, Duration::from_secs(5))
        .await
        .expect("first session");
    assert_eq!(stand.relay.accepted(), 1);

    stand.relay.set_all(Link::Silent);
    let lost = Instant::now();
    // detection needs one idle period plus the PING timeout
    let window = Duration::from_secs(PERIOD_SECS) + PING_TIMEOUT + Duration::from_secs(3);
    let mut attempts = Vec::new();
    let mut recovered = None;
    while lost.elapsed() < window + Duration::from_secs(10) {
        let started = Instant::now();
        let result = echo_once(stand.socks, echo, Duration::from_secs(5)).await;
        attempts.push(format!(
            "t={:.1}s {:?} conns={}",
            lost.elapsed().as_secs_f64(),
            result,
            stand.relay.accepted()
        ));
        if result.is_ok() {
            recovered = Some(lost.elapsed());
            break;
        }
        if started.elapsed() < Duration::from_secs(1) {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
    let recovered = recovered
        .unwrap_or_else(|| panic!("no session succeeded after silent loss: {attempts:#?}"));
    assert!(
        recovered <= window,
        "recovered only after {recovered:?}: {attempts:#?}"
    );
    assert_eq!(
        stand.relay.accepted(),
        2,
        "the dead connection was replaced: {attempts:#?}"
    );
    // and the new connection keeps serving
    echo_once(stand.socks, echo, Duration::from_secs(5))
        .await
        .expect("session after recovery");
    eprintln!("{mode}: recovered after {recovered:?}; {attempts:#?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silent_pooled_connection_is_evicted_packet_up() {
    let _stand_guard = STAND_LOCK.lock().await;
    recovers_after_silent_loss("packet-up").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silent_pooled_connection_is_evicted_stream_one() {
    let _stand_guard = STAND_LOCK.lock().await;
    recovers_after_silent_loss("stream-one").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silent_pooled_connection_is_evicted_with_default_xmux() {
    let _stand_guard = STAND_LOCK.lock().await;
    // no h_keep_alive_period: the 45 s default applies, so only check that
    // the pool does not hand the dead connection out forever within the
    // default window (45 s + 15 s)
    let echo = spawn_echo().await;
    let stand = stand("packet-up", json!({"max_connections": 1})).await;
    echo_once(stand.socks, echo, Duration::from_secs(5))
        .await
        .expect("first session");
    stand.relay.set_all(Link::Silent);
    tokio::time::sleep(Duration::from_secs(45) + PING_TIMEOUT + Duration::from_secs(3)).await;
    echo_once(stand.socks, echo, Duration::from_secs(5))
        .await
        .expect("session after the default detection window");
    assert_eq!(stand.relay.accepted(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reset_pooled_connection_is_replaced() {
    let _stand_guard = STAND_LOCK.lock().await;
    let echo = spawn_echo().await;
    let stand = stand("packet-up", keepalive_xmux()).await;
    echo_once(stand.socks, echo, Duration::from_secs(5))
        .await
        .expect("first session");
    stand.relay.set_all(Link::Reset);
    tokio::time::sleep(Duration::from_millis(300)).await;
    echo_once(stand.socks, echo, Duration::from_secs(5))
        .await
        .expect("session after reset");
    assert_eq!(stand.relay.accepted(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn healthy_idle_connection_is_pinged_and_reused() {
    let _stand_guard = STAND_LOCK.lock().await;
    let echo = spawn_echo().await;
    let stand = stand("packet-up", keepalive_xmux()).await;
    echo_once(stand.socks, echo, Duration::from_secs(5))
        .await
        .expect("first session");
    // let the session wind down, then measure idle traffic
    tokio::time::sleep(Duration::from_secs(3)).await;
    let before = stand.relay.up_bytes();
    // longer than period + PING timeout: a broken liveness check would have
    // dropped the connection by now
    tokio::time::sleep(Duration::from_secs(PERIOD_SECS) + PING_TIMEOUT + Duration::from_secs(2))
        .await;
    let pinged = stand.relay.up_bytes() - before;
    assert!(pinged > 0, "no keep-alive traffic while idle");
    echo_once(stand.socks, echo, Duration::from_secs(5))
        .await
        .expect("session on the idle connection");
    assert_eq!(
        stand.relay.accepted(),
        1,
        "idle healthy connection was kept"
    );
}

/// A server that answers one byte every `gap`, `parts` times.
async fn spawn_trickle(parts: usize, gap: Duration) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut first = [0u8; 1];
                if stream.read_exact(&mut first).await.is_err() {
                    return;
                }
                for _ in 0..parts {
                    tokio::time::sleep(gap).await;
                    if stream.write_all(b"x").await.is_err() {
                        return;
                    }
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_transfer_outlives_the_ping_timeout() {
    let _stand_guard = STAND_LOCK.lock().await;
    // gaps longer than the keep-alive period, for longer than period + PING
    // timeout in total: PINGs go out in between and must not cut the session
    let parts = 8;
    let gap = Duration::from_millis(2500);
    let trickle = spawn_trickle(parts, gap).await;
    let stand = stand("packet-up", keepalive_xmux()).await;
    let mut s = socks_connect(stand.socks, trickle).await.expect("connect");
    s.write_all(b"go").await.unwrap();
    let mut got = Vec::new();
    let read = tokio::time::timeout(gap * (parts as u32 + 4), s.read_to_end(&mut got)).await;
    assert!(
        read.is_ok(),
        "slow transfer stalled after {} bytes",
        got.len()
    );
    assert_eq!(got.len(), parts, "slow transfer cut short");
    assert_eq!(stand.relay.accepted(), 1);
}

#[tokio::test]
async fn configured_grpc_keep_alive_reopens_a_silent_connection_to_xray() {
    let _stand_guard = STAND_LOCK.lock().await;
    let Some(xray) = std::env::var_os("XRAY_REF") else {
        return;
    };
    struct Server(std::process::Child, std::path::PathBuf);
    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
            let _ = std::fs::remove_file(&self.1);
        }
    }

    let port = free_port();
    let config = json!({
        "log": {"loglevel": "error"},
        "inbounds": [{"protocol": "vless", "listen": "127.0.0.1", "port": port,
            "settings": {"clients": [{"id": UUID}], "decryption": "none"},
            "streamSettings": {"network": "grpc", "security": "tls",
                "grpcSettings": {"serviceName": "keepalive-test"},
                "tlsSettings": {"alpn": ["h2"], "certificates": [{
                    "certificateFile": cert_file("localhost.crt"),
                    "keyFile": cert_file("localhost.key")
                }]}}}],
        "outbounds": [{"protocol": "freedom", "settings": {
            "finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]
        }}]
    });
    let path = std::env::temp_dir().join(format!("xrust-grpc-{}-{port}.json", std::process::id()));
    std::fs::write(&path, config.to_string()).unwrap();
    let _server = Server(
        std::process::Command::new(xray)
            .args(["run", "-c"])
            .arg(&path)
            .spawn()
            .unwrap(),
        path,
    );
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    tokio::time::timeout(Duration::from_secs(3), async {
        while TcpStream::connect(address).await.is_err() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Xray did not start");
    let (relay, dial) = Relay::spawn(address).await;
    let outbound = json!({"type": "vless", "tag": "up", "uuid": UUID,
        "server": "127.0.0.1", "server_port": dial.port(),
        "tls": {"enabled": true, "server_name": "localhost", "certificate_path": cert_file("localhost.crt")},
        "transport": {"type": "grpc", "service_name": "keepalive-test",
            "idle_timeout": "10s", "ping_timeout": "1s"}
    });
    let config = json!({"log": {"level": "error"}, "inbounds": [
        {"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": 0}],
        "outbounds": [outbound], "route": {"final": "up"}
    });
    core_config::check_str(&config.to_string()).unwrap();
    let client = core_runtime::start(&config).await.unwrap();
    let socks = inbound_addr(&client, "in");
    let echo = spawn_echo().await;
    let mut app = tokio::time::timeout(Duration::from_secs(4), socks_connect(socks, echo))
        .await
        .unwrap()
        .unwrap();
    app.write_all(b"live").await.unwrap();
    let mut buf = [0; 4];
    tokio::time::timeout(Duration::from_secs(4), app.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"live");
    assert_eq!(relay.accepted(), 1);

    relay.set_all(Link::Silent);
    let read = tokio::time::timeout(Duration::from_secs(14), app.read(&mut buf)).await;
    assert!(
        matches!(read, Ok(Ok(0) | Err(_))),
        "the gRPC connection should be closed by keepalive, got {read:?}"
    );
    echo_once(socks, echo, Duration::from_secs(4))
        .await
        .expect("fresh connection after a lost PING");
    assert_eq!(relay.accepted(), 2);
    client.shutdown();
}
