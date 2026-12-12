//! End-to-end Clash API coverage for the F4 data views: the controller is
//! bound on loopback and driven with raw HTTP requests.

use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use core_runtime::clash_state;
use std::sync::Arc;

use core_runtime::route::Router;

/// clash_state is process-global: serialize the end-to-end view test.
/// async-aware guard: clash_state is process-global
fn guard() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

fn api_config() -> Value {
    serde_json::json!({
        "log": {"level": "error", "disabled": true},
        "inbounds": [
            {"type": "direct", "tag": "dns-in", "listen": "127.0.0.1", "listen_port": 0}
        ],
        "outbounds": [
            {"type": "direct", "tag": "direct"},
            {"type": "block", "tag": "block"}
        ],
        "route": {
            "rules": [
                {"domain_suffix": ["ads.example"], "action": "reject"},
                {"port": [443], "outbound": "direct"}
            ],
            "final": "direct"
        },
        "experimental": {
            "clash_api": {"external_controller": "127.0.0.1:0"}
        }
    })
}

/// One request/response exchange; chunked replies are read until the terminal
/// chunk, everything else by content length.
async fn request(addr: std::net::SocketAddr, raw: &str) -> (String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream
        .write_all(raw.as_bytes())
        .await
        .expect("write request");
    let mut buf = Vec::new();
    let mut byte = [0u8; 1024];
    // read the head
    let head_end = loop {
        if let Some(index) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break index + 4;
        }
        let n = stream.read(&mut byte).await.expect("read head");
        assert!(n > 0, "connection closed before the head completed");
        buf.extend_from_slice(&byte[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let chunked = head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    if chunked {
        // read a couple of chunks (the streams keep producing)
        let deadline = tokio::time::Instant::now() + Duration::from_millis(1500);
        loop {
            let read = tokio::time::timeout_at(deadline, stream.read(&mut byte)).await;
            match read {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => buf.extend_from_slice(&byte[..n]),
                Ok(Err(_)) => break,
                Err(_) => break,
            }
        }
    } else {
        let length: usize = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.trim()
                    .eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse().ok())?
            })
            .unwrap_or(0);
        while buf.len() < head_end + length {
            let n = stream.read(&mut byte).await.expect("read body");
            assert!(n > 0, "connection closed mid-body");
            buf.extend_from_slice(&byte[..n]);
        }
    }
    let body = buf[head_end..].to_vec();
    (head, body)
}

fn get(path: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
}

fn patch(path: &str, body: &str) -> String {
    format!(
        "PATCH {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

#[tokio::test]
async fn plain_http_is_counted_and_closes_through_clash() {
    let _g = guard().lock().await;
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = origin.local_addr().unwrap();
    let forwarded =
        format!("GET /meter HTTP/1.1\r\nHost: {target}\r\nConnection: keep-alive\r\n\r\n");
    let upload = forwarded.len();
    const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let upstream = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.unwrap();
        let mut bytes = vec![0; upload];
        stream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(bytes, forwarded.as_bytes());
        stream.write_all(RESPONSE).await.unwrap();
        assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
    });

    let mut config = api_config();
    config["inbounds"] = serde_json::json!([
        {"type": "mixed", "tag": "plain-http", "listen": "127.0.0.1", "listen_port": 0}
    ]);
    let instance = core_runtime::start(&config).await.unwrap();
    let api = instance.clash_api_addr().unwrap();
    let (_, inbound) = instance.inbound_addrs().first().unwrap();
    let (upload_before, download_before) = clash_state::traffic_totals();
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut client = TcpStream::connect(inbound).await.unwrap();
        let through_proxy = format!("GET http://{target}/meter HTTP/1.1\r\nHost: {target}\r\n\r\n");
        client.write_all(through_proxy.as_bytes()).await.unwrap();
        let mut received = vec![0; RESPONSE.len()];
        client.read_exact(&mut received).await.unwrap();
        assert_eq!(received, RESPONSE);

        let (_, body) = request(api, &get("/connections")).await;
        let state: Value = serde_json::from_slice(&body).unwrap();
        let rows = state["connections"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["upload"].as_u64(), Some(upload as u64));
        assert_eq!(rows[0]["download"].as_u64(), Some(RESPONSE.len() as u64));
        assert_eq!(
            state["uploadTotal"].as_u64(),
            Some(upload_before + upload as u64)
        );
        assert_eq!(
            state["downloadTotal"].as_u64(),
            Some(download_before + RESPONSE.len() as u64)
        );
        let id = rows[0]["id"].as_str().unwrap();
        let (head, _) = request(
            api,
            &format!(
                "DELETE /connections/{id} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(head.starts_with("HTTP/1.1 204"), "{head}");
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        upstream.await.unwrap();
    })
    .await
    .expect("Clash registers, counts, and closes the HTTP relay");
    instance.shutdown();
}

#[tokio::test]
async fn data_views_answer_over_http() {
    let _g = guard().lock().await;
    let router: Arc<Router> = Router::new(&api_config()).expect("router");
    let api = core_runtime::clash_api::ClashApi::build(&api_config())
        .expect("api")
        .expect("clash api present");
    let (addr, handle) = api.bind_and_spawn(router).await.expect("bind controller");
    // keep the accept loop alive for the whole test
    let _controller = handle;

    // /rules mirrors the config conditions
    let (head, body) = request(addr, &get("/rules")).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let rules: Value = serde_json::from_slice(&body).expect("rules json");
    let list = rules["rules"].as_array().expect("rules array");
    assert_eq!(list.len(), 2, "{rules}");
    // reference shape: type/payload/proxy with the sing-box description
    assert_eq!(list[0]["type"], "default");
    assert_eq!(list[0]["payload"], "domain_suffix=ads.example");
    assert_eq!(list[0]["proxy"], "reject");
    assert_eq!(list[1]["payload"], "port=443");
    assert_eq!(list[1]["proxy"], "route(direct)");

    // /connections starts empty and reports the totals
    let (head, body) = request(addr, &get("/connections")).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let connections: Value = serde_json::from_slice(&body).expect("connections json");
    assert!(
        connections["connections"]
            .as_array()
            .expect("list")
            .is_empty()
    );
    assert!(connections["uploadTotal"].as_u64().is_some());

    // an entry appears while it is held, then DELETE drops it
    let handle_conn = clash_state::ConnHandle::open(clash_state::ConnMeta {
        network: "tcp",
        inbound: "dns-in".into(),
        source: "192.168.1.10:5000".into(),
        host: "example.com".into(),
        destination: "example.com:443".into(),
        chains: vec!["direct".into()],
        rule: "port".into(),
        rule_payload: "443".into(),
    });
    let id = handle_conn.id();
    let id_str = id.to_string();
    let (_, body) = request(addr, &get("/connections")).await;
    let connections: Value = serde_json::from_slice(&body).expect("connections json");
    let list = connections["connections"].as_array().expect("list");
    let entry = list
        .iter()
        .find(|entry| entry["id"].as_str() == Some(id_str.as_str()))
        .expect("our entry is listed");
    assert_eq!(entry["metadata"]["host"], "example.com");
    assert_eq!(entry["metadata"]["chains"][0], "direct");
    assert_eq!(entry["rule"], "port");

    let (head, _) = request(
        addr,
        &format!("DELETE /connections/{id} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 204"), "{head}");
    // the entry stays registered while the relay holds it; a released id 404s
    drop(handle_conn);
    let (head, _) = request(
        addr,
        &format!("DELETE /connections/{id} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 404"), "{head}");

    // /configs reports and patches the log level
    let (head, body) = request(addr, &get("/configs")).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let configs: Value = serde_json::from_slice(&body).expect("configs json");
    assert_eq!(configs["mode"], "rule");
    let (head, _) = request(addr, &patch("/configs", r#"{"log-level":"debug"}"#)).await;
    assert!(head.starts_with("HTTP/1.1 204"), "{head}");
    assert_eq!(
        core_runtime::logging::level().map(core_runtime::logging::Level::level_name),
        Some("debug")
    );
    let (head, _) = request(addr, &patch("/configs", r#"{"log-level":"nope"}"#)).await;
    assert!(head.starts_with("HTTP/1.1 400"), "{head}");
    // the reference answers a config upload with 204 and changes nothing
    let (head, _) = request(
        addr,
        "PUT /configs HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 204"), "{head}");

    // the reference has no provider runtime either: an empty list, not a 404
    let (head, body) = request(addr, &get("/providers/proxies")).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(String::from_utf8_lossy(&body), r#"{"providers":{}}"#);
    let (head, body) = request(addr, &get("/providers/rules")).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(String::from_utf8_lossy(&body), r#"{"providers":[]}"#);

    // the clash mode is switchable and reported back
    let (head, _) = request(addr, &patch("/configs", r#"{"mode":"global"}"#)).await;
    assert!(head.starts_with("HTTP/1.1 204"), "{head}");
    let (_, body) = request(addr, &get("/configs")).await;
    let body = String::from_utf8_lossy(&body).into_owned();
    assert!(
        body.contains(r#""mode":"global""#),
        "the mode did not take: {body}"
    );
    let (head, _) = request(addr, &patch("/configs", r#"{"mode":"script"}"#)).await;
    assert!(head.starts_with("HTTP/1.1 400"), "{head}");

    // /logs and /traffic stream chunked JSON
    let (head, body) = request(addr, &get("/logs")).await;
    assert!(
        head.to_ascii_lowercase()
            .contains("transfer-encoding: chunked"),
        "{head}"
    );
    assert!(
        String::from_utf8_lossy(&body).contains("\"payload\""),
        "{body:?}"
    );
    let (head, body) = request(addr, &get("/traffic")).await;
    assert!(
        head.to_ascii_lowercase()
            .contains("transfer-encoding: chunked"),
        "{head}"
    );
    let text = String::from_utf8_lossy(&body);
    assert!(text.contains("\"up\""), "{text}");
}

#[tokio::test]
async fn reloading_switches_log_output_timestamp_and_default_level() {
    let _guard = guard().lock().await;
    let dir = std::env::temp_dir().join(format!("xrust-log-reload-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let first = dir.join("first.log");
    let second = dir.join("second.log");
    let mut root = api_config();
    root["log"] = serde_json::json!({"output":first,"level":"warn"});
    let mut instance = core_runtime::start(&root).await.unwrap();
    core_runtime::logging::warn(format_args!("before-reload"));
    root["log"] = serde_json::json!({"output":second,"timestamp":true});
    instance.reload_in_place(&root).await.unwrap();
    core_runtime::logging::info(format_args!("after-reload"));
    let before = std::fs::read_to_string(&first).unwrap();
    assert!(
        before
            .lines()
            .any(|line| line.starts_with("WARN[") && line.ends_with("before-reload"))
    );
    assert!(!before.contains("after-reload"));
    let after = std::fs::read_to_string(&second).unwrap();
    assert!(
        after
            .lines()
            .any(|line| line.contains(" +0000 INFO[") && line.ends_with("after-reload"))
    );
    root.as_object_mut().unwrap().remove("log");
    instance.reload_in_place(&root).await.unwrap();
    instance.shutdown_wait().await;
    std::fs::remove_file(first).unwrap();
    std::fs::remove_file(second).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[tokio::test]
async fn applied_config_is_authenticated_and_acknowledges_complete_reload() {
    let _guard = guard().lock().await;
    let mut root = api_config();
    root["experimental"]["clash_api"]["secret"] = serde_json::json!("reload-test-secret");
    let mut instance = core_runtime::start(&root).await.unwrap();
    let addr = instance.clash_api_addr().unwrap();
    let (head, _) = request(addr, &get("/rust-x/applied-config")).await;
    assert!(head.contains("401"));
    let (head, _) = request(addr, "POST /rust-x/revalidate-connections HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
    assert!(head.contains("401"));
    let (head, body) = request(addr, "POST /rust-x/revalidate-connections HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer reload-test-secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
    assert!(head.contains("200"));
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["skipped"],
        0
    );
    let raw = "GET /rust-x/applied-config HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer reload-test-secret\r\nConnection: close\r\n\r\n";
    let (head, body) = request(addr, raw).await;
    assert!(head.contains("200"));
    let before: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(before["generation"], 1);
    assert_eq!(before["config_sha256"].as_str().unwrap().len(), 64);
    assert!(
        !String::from_utf8(body)
            .unwrap()
            .contains("reload-test-secret")
    );
    root["route"]["final"] = serde_json::json!("block");
    instance.reload_in_place(&root).await.unwrap();
    let (_, body) = request(addr, raw).await;
    let after: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(after["generation"], 2);
    assert_eq!(after["pid"], before["pid"]);
    assert_ne!(after["config_sha256"], before["config_sha256"]);
    instance.reload_in_place(&root).await.unwrap();
    assert_eq!(instance.router().applied_config()["generation"], 3);
    assert_eq!(
        instance.router().applied_config()["config_sha256"],
        after["config_sha256"]
    );
    instance.shutdown_wait().await;
}
