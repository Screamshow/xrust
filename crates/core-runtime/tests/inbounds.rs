//! Inbound integration: direct (override), redirect, tproxy, plain-http proxy,
//! UDP forward + UDP hijack-dns.

use std::net::SocketAddr;

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Mutex;

use core_runtime::dns::codec;

/// Serialize box instances: the dns service is process-global.
async fn test_guard() -> tokio::sync::MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::const_new(());
    LOCK.lock().await
}

async fn spawn_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let addr = listener.local_addr().expect("echo addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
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

/// Minimal origin server for plain-http forward tests: one request per
/// connection, replies with a fixed body echoing the path.
async fn spawn_http_origin(expected_body: &'static [u8]) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let addr = listener.local_addr().expect("origin addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                loop {
                    match stream.read(&mut byte).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) => {
                            head.push(byte[0]);
                            if head.ends_with(b"\r\n\r\n") {
                                break;
                            }
                            if head.len() > 16 * 1024 {
                                return;
                            }
                        }
                    }
                }
                let text = String::from_utf8_lossy(&head).into_owned();
                let mut lengths = text.lines().filter_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then_some(value.trim())
                });
                let length = lengths.next().map(|value| value.parse::<usize>().unwrap());
                assert!(lengths.next().is_none(), "multiple Content-Length fields");
                assert_eq!(length.unwrap_or_default(), expected_body.len());
                let mut body = vec![0u8; expected_body.len()];
                if stream.read_exact(&mut body).await.is_err() {
                    return;
                }
                assert_eq!(body, expected_body);
                let request_line = text.lines().next().unwrap_or_default().to_string();
                let path = request_line.split_whitespace().nth(1).unwrap_or("?");
                let body = format!("hello from origin path={path}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.flush().await;
                // Leave the connection open briefly; client reads then drops.
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            });
        }
    });
    addr
}

fn base_cfg(inbounds: Value, outbounds: Value, route: Value) -> Value {
    json!({
        "log": {"level": "error"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": route
    })
}

async fn start_box(cfg: Value) -> core_runtime::BoxInstance {
    core_runtime::start(&cfg).await.expect("start box")
}

fn inbound_addr(instance: &core_runtime::BoxInstance, tag: &str) -> SocketAddr {
    instance
        .inbound_addrs()
        .iter()
        .find(|(t, _)| t == tag)
        .map(|(_, a)| *a)
        .unwrap_or_else(|| panic!("no inbound {tag}"))
}

async fn read_response(stream: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        match tokio::time::timeout(std::time::Duration::from_secs(2), stream.read(&mut tmp)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    // Head is complete; keep reading until Content-Length body
                    // arrives or the peer closes (tests use Connection: close).
                    if let Some(text) = std::str::from_utf8(&buf).ok()
                        && (text.contains("Connection: close") || !text.contains("Content-Length"))
                    {
                        // fall through to keep reading until EOF
                    }
                }
            }
            Ok(Err(_)) => break,
        }
        if buf.len() > 64 * 1024 {
            break;
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

#[tokio::test]
async fn direct_inbound_override_to_echo() {
    let _g = test_guard().await;
    let echo = spawn_echo().await;
    let cfg = base_cfg(
        json!([
            {
                "type": "direct",
                "tag": "direct-in",
                "listen": "127.0.0.1",
                "listen_port": 0,
                "override_address": "127.0.0.1",
                "override_port": echo.port()
            }
        ]),
        json!([{"type": "direct", "tag": "out"}]),
        json!({"final": "out"}),
    );
    let instance = start_box(cfg).await;
    let addr = inbound_addr(&instance, "direct-in");

    let mut stream = TcpStream::connect(addr).await.expect("connect direct");
    stream.write_all(b"hello-direct").await.expect("write");
    let mut buf = [0u8; 64];
    let n = stream.read(&mut buf).await.expect("read echo");
    assert_eq!(&buf[..n], b"hello-direct");
    instance.shutdown();
}

#[tokio::test]
async fn direct_inbound_override_port_only() {
    let _g = test_guard().await;
    let echo = spawn_echo().await;
    // Destination without override_port would be the inbound's own address
    // (127.0.0.1:0 → whatever port we got); override_port only keeps the
    // original address (127.0.0.1) and swaps the port to the echo.
    let cfg = base_cfg(
        json!([
            {
                "type": "direct",
                "tag": "direct-in",
                "listen": "127.0.0.1",
                "listen_port": 0,
                "override_port": echo.port()
            }
        ]),
        json!([{"type": "direct", "tag": "out"}]),
        json!({"final": "out"}),
    );
    let instance = start_box(cfg).await;
    let addr = inbound_addr(&instance, "direct-in");

    let mut stream = TcpStream::connect(addr).await.expect("connect direct");
    stream.write_all(b"port-only").await.expect("write");
    let mut buf = [0u8; 64];
    let n = stream.read(&mut buf).await.expect("read echo");
    assert_eq!(&buf[..n], b"port-only");
    instance.shutdown();
}

/// The kernel timer on the inbound's end of a loopback connection, as
/// `/proc/net/tcp` shows it: `(kind, clock ticks left)`, where kind `2` is the
/// keep-alive timer and `0` means no timer at all.
#[cfg(target_os = "linux")]
fn server_side_timer(server: SocketAddr, client: SocketAddr) -> Option<(u8, u64)> {
    fn hex(addr: SocketAddr) -> String {
        let SocketAddr::V4(v4) = addr else {
            panic!("ipv4 only: {addr}");
        };
        format!(
            "{:08X}:{:04X}",
            u32::from_ne_bytes(v4.ip().octets()),
            v4.port()
        )
    }
    let (local, remote) = (hex(server), hex(client));
    let table = std::fs::read_to_string("/proc/net/tcp").ok()?;
    table.lines().skip(1).find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.get(1) != Some(&local.as_str()) || fields.get(2) != Some(&remote.as_str()) {
            return None;
        }
        let (kind, when) = fields.get(5)?.split_once(':')?;
        Some((
            u8::from_str_radix(kind, 16).ok()?,
            u64::from_str_radix(when, 16).ok()?,
        ))
    })
}

/// An accepted transparent connection is probed: a LAN client that vanishes
/// must not leave its relay waiting forever on a socket that never errors.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn accepted_transparent_socket_has_keep_alive() {
    let _g = test_guard().await;
    let echo = spawn_echo().await;
    let cfg = base_cfg(
        json!([
            {
                "type": "direct",
                "tag": "direct-in",
                "listen": "127.0.0.1",
                "listen_port": 0,
                "override_address": "127.0.0.1",
                "override_port": echo.port()
            }
        ]),
        json!([{"type": "direct", "tag": "out"}]),
        json!({"final": "out"}),
    );
    let instance = start_box(cfg).await;
    let addr = inbound_addr(&instance, "direct-in");

    let mut stream = TcpStream::connect(addr).await.expect("connect direct");
    stream.write_all(b"keep-alive").await.expect("write");
    let mut buf = [0u8; 64];
    let n = stream.read(&mut buf).await.expect("read echo");
    assert_eq!(&buf[..n], b"keep-alive");
    let client = stream.local_addr().expect("client addr");

    // the echo's own retransmit timer can show for a moment before the ACK
    let mut timer = None;
    for _ in 0..100 {
        timer = server_side_timer(addr, client);
        if matches!(timer, Some((2, _))) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let (kind, ticks) = timer.expect("accepted socket in /proc/net/tcp");
    assert_eq!(kind, 2, "accepted socket has no keep-alive timer");
    // reference idle is 5 min: the first probe is minutes away, not seconds
    // (ticks are USER_HZ, 100 on Linux)
    assert!(ticks > 60 * 100, "keep-alive idle too short: {ticks} ticks");
    instance.shutdown();
}

/// A mixed (SOCKS/HTTP) client is probed as well: the same vanished-client
/// leak applies to the proxy port.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn accepted_mixed_socket_has_keep_alive() {
    let _g = test_guard().await;
    let cfg = base_cfg(
        json!([
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": 0
            }
        ]),
        json!([{"type": "direct", "tag": "out"}]),
        json!({"final": "out"}),
    );
    let instance = start_box(cfg).await;
    let addr = inbound_addr(&instance, "mixed-in");

    // nothing sent: the handshake is still pending, which is where an idle
    // client sits too
    let stream = TcpStream::connect(addr).await.expect("connect mixed");
    let client = stream.local_addr().expect("client addr");
    let mut timer = None;
    for _ in 0..100 {
        timer = server_side_timer(addr, client);
        if matches!(timer, Some((2, _))) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let (kind, _) = timer.expect("accepted socket in /proc/net/tcp");
    assert_eq!(kind, 2, "accepted mixed socket has no keep-alive timer");
    drop(stream);
    instance.shutdown();
}

/// CAP_NET_ADMIN, as the linux kernel reports it. The privileged docker gate
/// and the CI sudo step have it; plain GitHub runners do not.
fn has_net_admin() -> bool {
    if !cfg!(target_os = "linux") {
        return true;
    }
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))
        .and_then(|value| u64::from_str_radix(value.trim(), 16).ok())
        .is_some_and(|caps| caps & (1 << 12) != 0)
}

#[tokio::test]
async fn redirect_inbound_without_nat_closes_connection() {
    let _g = test_guard().await;
    if !has_net_admin() {
        eprintln!("SKIP redirect inbound: needs CAP_NET_ADMIN for the NAT table");
        return;
    }
    let echo = spawn_echo().await;
    let cfg = base_cfg(
        json!([
            {
                "type": "redirect",
                "tag": "redir-in",
                "listen": "127.0.0.1",
                "listen_port": 0
            }
        ]),
        json!([{"type": "direct", "tag": "out"}]),
        json!({
            "rules": [{
                "inbound": ["redir-in"],
                "action": "route",
                "outbound": "out",
                "override_address": "127.0.0.1",
                "override_port": echo.port()
            }],
            "final": "out"
        }),
    );
    let instance = start_box(cfg).await;
    let addr = inbound_addr(&instance, "redir-in");

    // Without REDIRECT, SO_ORIGINAL_DST can fail with ENOENT or return the
    // accepted socket's local address when conntrack tracks this connection.
    // Both cases must close before route instead of dialing the listener.
    // An override to echo exposes accidental routing without opening a
    // recursive chain of connections that can exhaust file descriptors.
    let mut stream = TcpStream::connect(addr).await.expect("connect redirect");
    let _ = stream.write_all(b"hello-redirect").await;
    let mut buf = [0u8; 16];
    let result = tokio::time::timeout(std::time::Duration::from_secs(2), stream.read(&mut buf))
        .await
        .expect("close timeout");
    match result {
        Ok(0) => {}
        Err(err) if err.kind() == std::io::ErrorKind::ConnectionReset => {}
        other => panic!("expected connection close without NAT entry, got {other:?}"),
    }
    instance.shutdown();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn tproxy_inbound_linux_refuses_connections_to_its_own_listener() {
    let _g = test_guard().await;
    let echo = spawn_echo().await;
    // IP_TRANSPARENT requires CAP_NET_ADMIN; without it bind fails with
    // EPERM — skip rather than fail so unprivileged CI still runs.
    let cfg = base_cfg(
        json!([
            {
                "type": "tproxy",
                "tag": "tproxy-in",
                "listen": "127.0.0.1",
                "listen_port": 0
            }
        ]),
        json!([{"type": "direct", "tag": "out"}]),
        json!({
            "rules": [{
                "inbound": ["tproxy-in"],
                "action": "route",
                "outbound": "out",
                "override_address": "127.0.0.1",
                "override_port": echo.port()
            }],
            "final": "out"
        }),
    );
    let instance = match core_runtime::start(&cfg).await {
        Ok(i) => i,
        Err(err) if format!("{err:#}").contains("Operation not permitted") => {
            eprintln!("tproxy test skipped: {err}");
            return;
        }
        Err(err) => panic!("tproxy start failed: {err}"),
    };
    let addr = inbound_addr(&instance, "tproxy-in");

    let mut stream = TcpStream::connect(addr).await.expect("connect tproxy");
    // This is a direct connection to the listener, not a packet intercepted
    // by a TPROXY rule. The loop-prevention guard must reject it before the
    // route override can forward it to the echo server.
    let _ = stream.write_all(b"hello-tproxy").await;
    let mut buf = [0u8; 64];
    let result = tokio::time::timeout(std::time::Duration::from_secs(2), stream.read(&mut buf))
        .await
        .expect("self-addressed tproxy connection was not closed");
    match result {
        Ok(0) => {}
        Err(err) if err.kind() == std::io::ErrorKind::ConnectionReset => {}
        other => panic!("expected EOF or reset, got {other:?}"),
    }
    instance.shutdown();
}

#[cfg(not(target_os = "linux"))]
#[tokio::test]
async fn tproxy_inbound_non_linux_bind_fails() {
    let _g = test_guard().await;
    let cfg = base_cfg(
        json!([
            {
                "type": "tproxy",
                "tag": "tproxy-in",
                "listen": "127.0.0.1",
                "listen_port": 0
            }
        ]),
        json!([{"type": "direct", "tag": "out"}]),
        json!({"final": "out"}),
    );
    let err = match core_runtime::start(&cfg).await {
        Ok(_) => panic!("tproxy must fail off Linux"),
        Err(err) => format!("{err:#}"),
    };
    assert!(
        err.to_lowercase().contains("linux") || err.to_lowercase().contains("unsupported"),
        "unexpected error: {err}"
    );
}

#[cfg(not(target_os = "linux"))]
#[tokio::test]
async fn tun_inbound_non_linux_bind_fails() {
    let _g = test_guard().await;
    let cfg = base_cfg(
        json!([
            {
                "type": "tun",
                "tag": "tun-in",
                "interface_name": "tun0",
                "inet4_address": "172.19.0.1/30"
            }
        ]),
        json!([{"type": "direct", "tag": "out"}]),
        json!({"final": "out"}),
    );
    let err = match core_runtime::start(&cfg).await {
        Ok(_) => panic!("tun must fail off Linux"),
        Err(err) => format!("{err:#}"),
    };
    assert!(
        err.to_lowercase().contains("linux"),
        "unexpected error: {err}"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn tun_inbound_linux_open_interface() {
    let _g = test_guard().await;
    if !has_net_admin() || !std::path::Path::new("/dev/net/tun").exists() {
        eprintln!("SKIP tun inbound: needs CAP_NET_ADMIN and /dev/net/tun");
        return;
    }
    let cfg = base_cfg(
        json!([
            {
                "type": "tun",
                "tag": "tun-in",
                "interface_name": "xrust-tst0",
                "inet4_address": "172.19.100.1/30",
                "mtu": 1500,
                "auto_route": false
            }
        ]),
        json!([{"type": "direct", "tag": "out"}]),
        json!({"final": "out"}),
    );
    let instance = match core_runtime::start(&cfg).await {
        Ok(i) => i,
        Err(err)
            if format!("{err:#}").contains("Operation not permitted")
                || format!("{err:#}").contains("Permission denied") =>
        {
            eprintln!("tun test skipped: {err}");
            return;
        }
        Err(err) => panic!("tun start failed: {err}"),
    };
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    instance.shutdown();
}

#[tokio::test]
async fn mixed_plain_http_get_forward() {
    let _g = test_guard().await;
    let origin = spawn_http_origin(b"").await;
    let cfg = base_cfg(
        json!([
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": 0
            }
        ]),
        json!([{"type": "direct", "tag": "out"}]),
        json!({"final": "out"}),
    );
    let instance = start_box(cfg).await;
    let addr = inbound_addr(&instance, "mixed-in");

    let mut stream = TcpStream::connect(addr).await.expect("connect mixed");
    let req = format!(
        "GET http://127.0.0.1:{}/hello HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        origin.port()
    );
    stream
        .write_all(req.as_bytes())
        .await
        .expect("write request");
    let resp = read_response(&mut stream).await;
    assert!(
        resp.starts_with("HTTP/1.1 200"),
        "expected 200, got: {resp:?}"
    );
    assert!(
        resp.contains("hello from origin path=/hello"),
        "body missing, got: {resp:?}"
    );
    instance.shutdown();
}

#[tokio::test]
async fn mixed_plain_http_post_forward() {
    let _g = test_guard().await;
    let body = "name=value&x=1";
    let origin = spawn_http_origin(body.as_bytes()).await;
    let cfg = base_cfg(
        json!([
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": 0
            }
        ]),
        json!([{"type": "direct", "tag": "out"}]),
        json!({"final": "out"}),
    );
    let instance = start_box(cfg).await;
    let addr = inbound_addr(&instance, "mixed-in");

    let mut stream = TcpStream::connect(addr).await.expect("connect mixed");
    let req = format!(
        "POST http://127.0.0.1:{}/submit HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        origin.port(),
        body.len(),
        body
    );
    stream
        .write_all(req.as_bytes())
        .await
        .expect("write request");
    let resp = read_response(&mut stream).await;
    assert!(
        resp.starts_with("HTTP/1.1 200"),
        "expected 200, got: {resp:?}"
    );
    assert!(
        resp.contains("hello from origin path=/submit"),
        "body missing, got: {resp:?}"
    );
    instance.shutdown();
}

#[tokio::test]
async fn mixed_plain_http_reuses_connection_after_chunked_and_bodyless_messages() {
    let _g = test_guard().await;
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = origin.local_addr().unwrap();
    let cfg = base_cfg(
        json!([{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":0}]),
        json!([{"type":"direct","tag":"out"}]),
        json!({"final":"out"}),
    );
    let instance = start_box(cfg).await;
    const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";
    const CHUNKS: &[u8] = b"3;note=part\r\nabc\r\n2\r\nde\r\n0\r\nX-Checksum: five\r\n\r\n";
    const CHUNKED_HEAD: &[u8] =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Checksum\r\n\r\n";
    const FOLLOWING: [(&str, &[u8]); 4] = [
        (
            "HEAD /head",
            b"HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\n",
        ),
        ("GET /empty", b"HTTP/1.1 204 No Content\r\n\r\n"),
        (
            "GET /cached",
            b"HTTP/1.1 304 Not Modified\r\nContent-Length: 42\r\n\r\n",
        ),
        (
            "GET /end",
            b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nclose-delimited",
        ),
    ];
    let server = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.unwrap();
        let head = read_test_head(&mut stream).await;
        assert!(head.starts_with("POST /upload HTTP/1.1\r\n"));
        assert!(head.contains("\r\nTransfer-Encoding: chunked\r\n"));
        assert!(head.contains("\r\nTrailer: X-Checksum\r\n"));
        assert!(!head.to_ascii_lowercase().contains("content-length"));
        stream.write_all(CONTINUE).await.unwrap();
        assert_wire(&mut stream, CHUNKS).await;
        stream.write_all(CHUNKED_HEAD).await.unwrap();
        stream.write_all(CHUNKS).await.unwrap();
        for (request, response) in FOLLOWING {
            let head = read_test_head(&mut stream).await;
            assert!(
                head.starts_with(&format!("{request} HTTP/1.1\r\n")),
                "{head}"
            );
            stream.write_all(response).await.unwrap();
        }
    });

    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut client = TcpStream::connect(inbound_addr(&instance, "mixed-in"))
            .await
            .unwrap();
        let request = format!(
            "POST http://{addr}/upload HTTP/1.1\r\nHost: {addr}\r\n\
             Transfer-Encoding: chunked\r\nTrailer: X-Checksum\r\nExpect: 100-continue\r\n\r\n"
        );
        client.write_all(request.as_bytes()).await.unwrap();
        assert_wire(&mut client, CONTINUE).await;
        let next = format!("HEAD http://{addr}/head HTTP/1.1\r\nHost: {addr}\r\n\r\n");
        client
            .write_all(&[CHUNKS, next.as_bytes()].concat())
            .await
            .unwrap();
        assert_wire(&mut client, CHUNKED_HEAD).await;
        assert_wire(&mut client, CHUNKS).await;
        assert_wire(&mut client, FOLLOWING[0].1).await;
        for (path, response) in ["empty", "cached", "end"].into_iter().zip(&FOLLOWING[1..]) {
            let request = format!("GET http://{addr}/{path} HTTP/1.1\r\nHost: {addr}\r\n\r\n");
            client.write_all(request.as_bytes()).await.unwrap();
            assert_wire(&mut client, response.1).await;
        }
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        server.await.unwrap();
    })
    .await
    .expect("all HTTP messages arrive on one connection");
    instance.shutdown();
}

#[tokio::test]
async fn mixed_plain_http_redials_after_idle_origin_eof() {
    let _g = test_guard().await;
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = origin.local_addr().unwrap();
    let instance = start_box(base_cfg(
        json!([{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":0}]),
        json!([{"type":"direct","tag":"out"}]),
        json!({"final":"out"}),
    ))
    .await;
    const FIRST: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst";
    const SECOND: &[u8] =
        b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 6\r\n\r\nsecond";
    let (begin_close, client_ready) = tokio::sync::oneshot::channel();
    let (retired, origin_ready) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.unwrap();
        assert!(
            read_test_head(&mut stream)
                .await
                .starts_with("GET /first HTTP/1.1\r\n")
        );
        stream.write_all(FIRST).await.unwrap();
        client_ready.await.unwrap();
        stream.shutdown().await.unwrap();
        assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        retired.send(()).unwrap();

        let (mut stream, _) = origin.accept().await.unwrap();
        assert!(
            read_test_head(&mut stream)
                .await
                .starts_with("GET /second HTTP/1.1\r\n")
        );
        stream.write_all(SECOND).await.unwrap();
    });

    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut client = TcpStream::connect(inbound_addr(&instance, "mixed-in"))
            .await
            .unwrap();
        let first = format!("GET http://{addr}/first HTTP/1.1\r\nHost: {addr}\r\n\r\n");
        client.write_all(first.as_bytes()).await.unwrap();
        assert_wire(&mut client, FIRST).await;

        let second = format!("GET http://{addr}/second HTTP/1.1\r\nHost: {addr}\r\n");
        client.write_all(second.as_bytes()).await.unwrap();
        begin_close.send(()).unwrap();
        origin_ready.await.unwrap();
        client.write_all(b"\r\n").await.unwrap();
        assert_wire(&mut client, SECOND).await;
        server.await.unwrap();
    })
    .await
    .expect("second request reaches a new upstream without losing its header");
    instance.shutdown();
}

#[tokio::test]
async fn mixed_plain_http_accepts_connect_after_forwarding() {
    let _g = test_guard().await;
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = origin.local_addr().unwrap();
    let echo = spawn_echo().await;
    let instance = start_box(base_cfg(
        json!([{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":0}]),
        json!([{"type":"direct","tag":"out"}]),
        json!({"final":"out"}),
    ))
    .await;
    const FIRST: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst";
    let server = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.unwrap();
        assert!(
            read_test_head(&mut stream)
                .await
                .starts_with("GET /first HTTP/1.1\r\n")
        );
        stream.write_all(FIRST).await.unwrap();
        assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
    });

    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut client = TcpStream::connect(inbound_addr(&instance, "mixed-in"))
            .await
            .unwrap();
        let first = format!("GET http://{addr}/first HTTP/1.1\r\nHost: {addr}\r\n\r\n");
        client.write_all(first.as_bytes()).await.unwrap();
        assert_wire(&mut client, FIRST).await;

        let connect = format!("CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\n\r\ntunnel");
        client.write_all(connect.as_bytes()).await.unwrap();
        assert_wire(&mut client, b"HTTP/1.1 200 Connection established\r\n\r\n").await;
        assert_wire(&mut client, b"tunnel").await;
        client.write_all(b"continued").await.unwrap();
        assert_wire(&mut client, b"continued").await;
        server.await.unwrap();
    })
    .await
    .expect("CONNECT and buffered tunnel payload use the existing client socket");
    instance.shutdown();
}

async fn read_test_head(stream: &mut TcpStream) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.unwrap());
        assert!(head.len() < 4096);
    }
    String::from_utf8(head).unwrap()
}

async fn assert_wire(stream: &mut TcpStream, expected: &[u8]) {
    let mut wire = vec![0; expected.len()];
    stream.read_exact(&mut wire).await.unwrap();
    assert_eq!(wire, expected);
}

#[tokio::test]
async fn mixed_http_ipv6_literals_match_ip_routes() {
    let _g = test_guard().await;
    let origin = spawn_http_origin(b"").await;
    let echo = spawn_echo().await;
    let cfg = base_cfg(
        json!([{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":0}]),
        json!([{"type":"direct","tag":"out"}, {"type":"block","tag":"block"}]),
        json!({"final":"block","rules":[
            {"ip_cidr":"2001:db8::7/128","port":80,"outbound":"out",
             "override_address":"127.0.0.1","override_port":origin.port()},
            {"ip_cidr":"2001:db8::7/128","port":443,"outbound":"out",
             "override_address":"127.0.0.1","override_port":echo.port()}
        ]}),
    );
    let instance = start_box(cfg).await;
    let addr = inbound_addr(&instance, "mixed-in");
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(
                b"GET http://[2001:db8::7]/ipv6 HTTP/1.1\r\n\
                         Host: [2001:db8::7]\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        assert!(
            read_response(&mut client)
                .await
                .contains("hello from origin path=/ipv6")
        );

        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(
                b"CONNECT [2001:db8::7]:443 HTTP/1.1\r\n\
                         Host: [2001:db8::7]:443\r\n\r\ntunnel",
            )
            .await
            .unwrap();
        assert!(
            read_test_head(&mut client)
                .await
                .starts_with("HTTP/1.1 200")
        );
        assert_wire(&mut client, b"tunnel").await;
    })
    .await
    .expect("IPv6 routes to local fixtures");
    instance.shutdown();
}

#[tokio::test]
async fn mixed_plain_http_relative_uri_rejected() {
    let _g = test_guard().await;
    let cfg = base_cfg(
        json!([
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": 0
            }
        ]),
        json!([{"type": "direct", "tag": "out"}]),
        json!({"final": "out"}),
    );
    let instance = start_box(cfg).await;
    let addr = inbound_addr(&instance, "mixed-in");

    let mut stream = TcpStream::connect(addr).await.expect("connect mixed");
    stream
        .write_all(b"GET /path HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .expect("write request");
    let resp = read_response(&mut stream).await;
    assert!(
        resp.starts_with("HTTP/1.1 400"),
        "expected 400 for origin-form URI, got: {resp:?}"
    );
    instance.shutdown();
}

#[tokio::test]
async fn mixed_http_proxy_auth_when_users_configured() {
    let _g = test_guard().await;
    let cfg = base_cfg(
        json!([
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": 0,
                "users": [{"username": "u", "password": "p"}]
            }
        ]),
        json!([{"type": "direct", "tag": "out"}]),
        json!({"final": "out"}),
    );
    let instance = start_box(cfg).await;
    let addr = inbound_addr(&instance, "mixed-in");

    let mut stream = TcpStream::connect(addr).await.expect("connect mixed");
    stream
        .write_all(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .expect("write request");
    let resp = read_response(&mut stream).await;
    assert!(
        resp.starts_with("HTTP/1.1 407"),
        "expected 407 without Proxy-Authorization, got: {resp:?}"
    );
    instance.shutdown();
}

// ---------------------------------------------------------------------------
// UDP paths: direct inbound forward through direct outbound; hijack-dns
// ---------------------------------------------------------------------------

async fn spawn_udp_echo() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp echo");
    let addr = sock.local_addr().expect("udp echo addr");
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                return;
            };
            if sock.send_to(&buf[..n], from).await.is_err() {
                return;
            }
        }
    });
    addr
}

async fn spawn_udp_dns(answer: std::net::Ipv4Addr) -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp dns");
    let addr = sock.local_addr().expect("udp dns addr");
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                return;
            };
            let Ok(query) = hickory_proto::op::Message::from_vec(&buf[..n]) else {
                continue;
            };
            let resp = codec::synth_address(&query, answer.into(), 60).expect("answer");
            if sock.send_to(&resp, from).await.is_err() {
                return;
            }
        }
    });
    addr
}

#[tokio::test]
async fn direct_inbound_udp_forwards_to_echo() {
    let _g = test_guard().await;
    let echo = spawn_udp_echo().await;
    let cfg = base_cfg(
        json!([
            {
                "type": "direct",
                "tag": "direct-in",
                "listen": "127.0.0.1",
                "listen_port": 0,
                "network": "udp",
                "override_address": "127.0.0.1",
                "override_port": echo.port()
            }
        ]),
        json!([{"type": "direct", "tag": "out"}]),
        json!({"final": "out"}),
    );
    let instance = start_box(cfg).await;
    let addr = inbound_addr(&instance, "direct-in");

    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");
    client.send_to(b"udp-hello", addr).await.expect("send");
    let mut buf = [0u8; 64];
    let (n, _) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        client.recv_from(&mut buf),
    )
    .await
    .expect("udp reply timeout")
    .expect("udp reply");
    assert_eq!(&buf[..n], b"udp-hello");
    instance.shutdown();
}

#[tokio::test]
async fn direct_inbound_udp_hijack_dns() {
    let _g = test_guard().await;
    let mock = spawn_udp_dns(std::net::Ipv4Addr::new(9, 9, 9, 9)).await;
    let cfg = json!({
        "log": {"level": "error"},
        "dns": {
            "servers": [{
                "type": "udp", "tag": "u",
                "server": "127.0.0.1", "server_port": mock.port()
            }],
            "final": "u"
        },
        "inbounds": [
            {
                "type": "direct", "tag": "dns-in",
                "listen": "127.0.0.1", "listen_port": 0,
                "network": "udp"
            }
        ],
        "outbounds": [{"type": "direct", "tag": "out"}],
        "route": {
            "rules": [{"action": "hijack-dns", "inbound": ["dns-in"]}],
            "final": "out"
        }
    });
    let instance = start_box(cfg).await;
    let addr = inbound_addr(&instance, "dns-in");

    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");
    let query = codec::build_query(0x4242, "udp-hijack.test", hickory_proto::rr::RecordType::A)
        .expect("query");
    client.send_to(&query, addr).await.expect("send query");
    let mut buf = [0u8; 512];
    let (n, _) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        client.recv_from(&mut buf),
    )
    .await
    .expect("dns reply timeout")
    .expect("dns reply");
    let ips = codec::answer_ips(&buf[..n]).expect("parse answer");
    assert!(
        ips.iter()
            .any(|ip| *ip == std::net::IpAddr::V4(std::net::Ipv4Addr::new(9, 9, 9, 9))),
        "expected mock answer, got {ips:?}"
    );
    instance.shutdown();
}

/// Issue #5: every listener lives in the instance's task guard, so shutdown
/// really reaps them and the same port binds again. Before that the accept
/// tasks were spawned untracked, `shutdown` freed nothing, and the next
/// `start` came back with `Address in use`.
#[tokio::test]
async fn shutdown_frees_the_listeners_for_the_next_start() {
    let _g = test_guard().await;

    let probe = TcpListener::bind("127.0.0.1:0").await.expect("probe");
    let port = probe.local_addr().expect("probe addr").port();
    drop(probe);

    let cfg = base_cfg(
        json!([{
            "type": "mixed",
            "tag": "mixed-in",
            "listen": "127.0.0.1",
            "listen_port": port
        }]),
        json!([{"type": "direct", "tag": "out"}]),
        json!({"final": "out"}),
    );

    let first = start_box(cfg.clone()).await;
    assert_eq!(inbound_addr(&first, "mixed-in").port(), port);
    first.shutdown_wait().await;

    let second = start_box(cfg).await;
    assert_eq!(
        inbound_addr(&second, "mixed-in").port(),
        port,
        "the port must be free for the second start"
    );
    second.shutdown_wait().await;
}
