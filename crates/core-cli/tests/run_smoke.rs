//! The built binary, started as a process.
//!
//! Everything else in this workspace calls `core_runtime::start` in-process, so
//! nothing here would notice the executable itself failing to come up: a missing
//! symbol, a panic on the first line, a config file the CLI reads differently than
//! the library does. A release is a file someone runs, and this is the only test
//! that runs the file.

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::json;

/// How long the daemon gets to bind. Generous, because a cold build of the test
/// on a loaded machine is slow -- but bounded, because a test that hangs costs
/// the whole run more than a test that fails.
const STARTUP: Duration = Duration::from_secs(30);

#[test]
fn tailscale_capabilities_match_the_edition() {
    for command in [
        "tailscale-native-capability",
        "tailscale-exit-capability",
        "tailscale-ssh-capability",
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_xrust"))
            .arg(command)
            .output()
            .expect("query Tailscale capability");
        if cfg!(feature = "forkop-client-lite") {
            assert!(!output.status.success(), "{command}");
        } else {
            assert!(output.status.success(), "{command}");
            assert_eq!(output.stdout, b"1\n", "{command}");
        }
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("a free port")
        .local_addr()
        .expect("its address")
        .port()
}

/// A config that does exactly one thing: listen.
fn config(port: u16) -> serde_json::Value {
    json!({
        "log": {"level": "error"},
        "inbounds": [{
            "type": "mixed",
            "tag": "mixed-in",
            "listen": "127.0.0.1",
            "listen_port": port
        }],
        "outbounds": [{"type": "direct", "tag": "direct"}]
    })
}

fn write_config(name: &str, value: &serde_json::Value) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("xrust-smoke-{name}.json"));
    std::fs::write(&path, serde_json::to_vec_pretty(value).expect("json")).expect("write config");
    path
}

/// The daemon, with its output discarded: this test is about the socket it opens,
/// not about what it says.
fn spawn(config: &std::path::Path) -> std::process::Child {
    Command::new(env!("CARGO_BIN_EXE_xrust"))
        .arg("run")
        .arg("-c")
        .arg(config)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn xrust run")
}

/// Wait for the port to answer, and say what happened instead if it never does.
fn wait_for_listener(port: u16, child: &mut std::process::Child) -> SocketAddr {
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().expect("address");
    let deadline = Instant::now() + STARTUP;
    while Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            panic!("xrust run exited before it listened: {status}");
        }
        if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok() {
            return addr;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    panic!("xrust run did not listen on {addr} within {STARTUP:?}");
}

/// The whole point: `run` takes the same configuration the library does, comes
/// up, and serves.
#[test]
fn run_starts_and_serves() {
    let port = free_port();
    let path = write_config("run", &config(port));
    let mut child = spawn(&path);
    let addr = wait_for_listener(port, &mut child);

    // A SOCKS5 greeting, so "it is listening" and "it is serving" are not the
    // same claim: a process can hold a port and answer nothing on it.
    let mut stream = std::net::TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("a read deadline");
    stream.write_all(&[0x05, 0x01, 0x00]).expect("greeting");
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).expect("greeting back");
    assert_eq!(
        greeting,
        [0x05, 0x00],
        "socks greeting over the real binary"
    );

    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_file(&path);
}

/// `check` on the same document has to pass: the file `run` is given is read by
/// the CLI before the runtime ever sees it, and a disagreement between the two
/// is a config that validates and then refuses to start.
#[test]
fn check_accepts_what_run_takes() {
    let port = free_port();
    let path = write_config("check", &config(port));
    let output = Command::new(env!("CARGO_BIN_EXE_xrust"))
        .arg("check")
        .arg("-c")
        .arg(&path)
        .output()
        .expect("run check");
    let _ = std::fs::remove_file(&path);
    assert!(
        output.status.success(),
        "check refused a config run accepts: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(all(feature = "forkop-client", not(feature = "full")))]
#[test]
fn forkop_client_rejects_remote_inbounds() {
    for kind in ["vless", "hysteria2", "hysteria", "cloudflared"] {
        let path = write_config(
            &format!("forkop-client-{}-{kind}", std::process::id()),
            &json!({"inbounds": [{"type": kind}]}),
        );
        for command in ["check", "run"] {
            let output = Command::new(env!("CARGO_BIN_EXE_xrust"))
                .args([command, "-c"])
                .arg(&path)
                .output()
                .expect("run xrust");
            assert!(!output.status.success(), "{command} accepted {kind}");
            let expected = format!(
                "inbounds[0]: inbound type {kind:?} is unavailable without server inbounds"
            );
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains(&expected), "{command}: {stderr}");
        }
        std::fs::remove_file(path).expect("remove test config");
    }
}

/// A config that does not exist is an error with a message, not a silent success
/// and not a panic.
#[test]
fn run_refuses_a_config_it_cannot_read() {
    let missing = std::env::temp_dir().join("xrust-smoke-absent.json");
    let _ = std::fs::remove_file(&missing);
    let output = Command::new(env!("CARGO_BIN_EXE_xrust"))
        .arg("run")
        .arg("-c")
        .arg(&missing)
        .stdin(Stdio::null())
        .output()
        .expect("run xrust");
    assert!(
        !output.status.success(),
        "run accepted a config that is not there"
    );
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(!said.trim().is_empty(), "the refusal said nothing");
}

/// The version string is what Forkop X reads to decide what it has
/// installed, so its shape is part of the interface.
#[test]
fn version_is_the_shape_forkop_parses() {
    let output = Command::new(env!("CARGO_BIN_EXE_xrust"))
        .arg("version")
        .output()
        .expect("run version");
    assert!(output.status.success());
    let said = String::from_utf8_lossy(&output.stdout);
    let version = env!("CARGO_PKG_VERSION");
    let lines: Vec<&str> = said.lines().collect();
    assert_eq!(lines[0], format!("xrust version {version}"), "{said}");
    if cfg!(feature = "forkop-client-lite") {
        assert!(lines.contains(&"Edition: lite"), "{said}");
        assert!(!said.contains("transport.xhttp.http3"), "{said}");
        assert!(!said.contains("with_tailscale"), "{said}");
        assert!(said.contains("transport.xhttp.http2"), "{said}");
        assert!(said.contains("routing.xray-balancer"), "{said}");
        return;
    }
    // Forkop X turns features on by these tokens: the order is kept and new
    // ones go at the end
    assert!(
        lines.contains(
            &"Features: transport.xhttp,transport.xhttp.http1,transport.xhttp.http2,transport.xhttp.http3,outbound.trojan,outbound.vless.encryption,sniff.bittorrent-extended,outbound.transport-mark,transport.xhttp.split,transport.grpc.multi,tls.xray-pins,tls.verify-name,transport.finalmask.tlshello,transport.finalmask.tlshello-chain,outbound.socks5,routing.xray-balancer"
        ),
        "{said}"
    );
    assert!(
        lines.contains(&"Tags: with_utls,with_clash_api,with_tailscale"),
        "{said}"
    );
}

#[cfg(feature = "forkop-client-lite")]
#[test]
fn lite_check_rejects_excluded_transports() {
    let configs = [
        json!({"endpoints": [{"type": "tailscale"}]}),
        json!({"outbounds": [{"type": "masque"}]}),
        json!({"dns": {"servers": [{"type": "quic"}]}}),
        json!({"dns": {"servers": [{"type": "h3"}]}}),
        json!({"dns": {"servers": [{"type": "tailscale"}]}}),
        json!({"outbounds": [{
            "type": "vless",
            "server": "127.0.0.1",
            "server_port": 443,
            "uuid": "00000000-0000-0000-0000-000000000001",
            "tls": {"enabled": true, "alpn": ["h3"]},
            "transport": {"type": "xhttp"}
        }]}),
    ];
    for (index, config) in configs.iter().enumerate() {
        let path = write_config(
            &format!("lite-check-{}-{index}", std::process::id()),
            config,
        );
        let output = Command::new(env!("CARGO_BIN_EXE_xrust"))
            .args(["check", "-c"])
            .arg(&path)
            .output()
            .expect("run check");
        let _ = std::fs::remove_file(path);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{config}");
        assert!(stderr.contains("excluded from Xrust Lite"), "{stderr}");
    }
}

#[cfg(feature = "forkop-client-lite")]
#[test]
fn lite_check_keeps_hysteria2_amneziawg_and_xhttp2() {
    let mut settings = config(free_port());
    settings["endpoints"] = json!([{
        "type": "wireguard",
        "tag": "awg",
        "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "address": ["192.0.2.2/32"],
        "jc": 4, "jmin": 40, "jmax": 70, "s1": 0, "s2": 0,
        "h1": 1, "h2": 2, "h3": 3, "h4": 4,
        "peers": [{
            "address": "192.0.2.3",
            "port": 51820,
            "public_key": "Q0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0M=",
            "allowed_ips": ["192.0.2.3/32"]
        }]
    }]);
    settings["outbounds"].as_array_mut().unwrap().extend([
        json!({
            "type": "hysteria2",
            "tag": "hy2",
            "server": "192.0.2.3",
            "server_port": 443,
            "password": "fixture",
            "tls": {"enabled": true, "server_name": "fixture.invalid"}
        }),
        json!({
            "type": "vless",
            "tag": "xhttp2",
            "server": "192.0.2.3",
            "server_port": 443,
            "uuid": "00000000-0000-0000-0000-000000000001",
            "tls": {"enabled": true, "alpn": ["h2"], "server_name": "fixture.invalid"},
            "transport": {"type": "xhttp"}
        }),
    ]);
    let path = write_config(&format!("lite-keeps-{}", std::process::id()), &settings);
    let output = Command::new(env!("CARGO_BIN_EXE_xrust"))
        .args(["check", "-c"])
        .arg(&path)
        .output()
        .expect("run check");
    let _ = std::fs::remove_file(path);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn openwrt_cli_invocations() {
    let port = free_port();
    let path = write_config("openwrt-check", &config(port));
    let temp_dir = std::env::temp_dir();

    // 1. Router watchdog style: sing-box -c <path> check
    let output = Command::new(env!("CARGO_BIN_EXE_xrust"))
        .arg("-c")
        .arg(&path)
        .arg("check")
        .output()
        .expect("run leading -c check");
    assert!(output.status.success(), "leading -c check failed");

    // 2. OpenWrt procd style: sing-box -D <dir> -c <path> check
    let output = Command::new(env!("CARGO_BIN_EXE_xrust"))
        .arg("-D")
        .arg(&temp_dir)
        .arg("-c")
        .arg(&path)
        .arg("check")
        .output()
        .expect("run -D check");
    assert!(output.status.success(), "-D check failed");

    // 3. Trailing options with --disable-color
    let output = Command::new(env!("CARGO_BIN_EXE_xrust"))
        .arg("check")
        .arg("-c")
        .arg(&path)
        .arg("-D")
        .arg(&temp_dir)
        .arg("--disable-color")
        .output()
        .expect("check with trailing flags");
    assert!(output.status.success(), "trailing flags check failed");

    // 4. Short -v version
    let output = Command::new(env!("CARGO_BIN_EXE_xrust"))
        .arg("-v")
        .output()
        .expect("run -v");
    assert!(output.status.success(), "-v failed");
    assert!(String::from_utf8_lossy(&output.stdout).contains(env!("CARGO_PKG_VERSION")));

    // 5. Config directory (-C / --config-directory) and multi-config merging
    let conf_dir = std::env::temp_dir().join(format!("xrust-conf-d-{}", free_port()));
    let _ = std::fs::create_dir_all(&conf_dir);
    let part1 = conf_dir.join("00-log.json");
    let part2 = conf_dir.join("10-inbound.json");
    std::fs::write(&part1, r#"{"log": {"level": "error"}}"#).unwrap();
    std::fs::write(
        &part2,
        serde_json::to_string(&json!({
            "inbounds": [{
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": port
            }],
            "outbounds": [{"type": "direct", "tag": "direct"}]
        }))
        .unwrap(),
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_xrust"))
        .arg("check")
        .arg("-C")
        .arg(&conf_dir)
        .output()
        .expect("check -C dir");
    assert!(
        output.status.success(),
        "check -C failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let output = Command::new(env!("CARGO_BIN_EXE_xrust"))
        .arg("check")
        .arg("-c")
        .arg(&part1)
        .arg("-c")
        .arg(&part2)
        .output()
        .expect("check multiple -c");
    assert!(
        output.status.success(),
        "check multi -c failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let _ = std::fs::remove_dir_all(&conf_dir);
    let _ = std::fs::remove_file(path);
}
