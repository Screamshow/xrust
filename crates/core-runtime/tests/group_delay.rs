use serde_json::{Value, json};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

async fn head(stream: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        let Ok(byte) = stream.read_u8().await else {
            return String::new();
        };
        bytes.push(byte);
    }
    String::from_utf8(bytes).unwrap()
}
async fn api(addr: std::net::SocketAddr, path: &str) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        bytes.push(stream.read_u8().await.unwrap());
    }
    let text = String::from_utf8(bytes).unwrap();
    let length: usize = text
        .lines()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .map(|v| v.trim().parse().unwrap())
        })
        .unwrap();
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await.unwrap();
    (
        text.split_whitespace().nth(1).unwrap().parse().unwrap(),
        serde_json::from_slice(&body).unwrap(),
    )
}
async fn proxy(delay: u64, hits: Arc<AtomicUsize>) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let hits = hits.clone();
            tokio::spawn(async move {
                if head(&mut stream).await.is_empty() {
                    return;
                }
                if stream
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                let request = head(&mut stream).await;
                if request.is_empty() {
                    return;
                }
                // Background URLTest may have started before its task was aborted.
                // Count only requests made by the manual group probe.
                if request.contains("Host: example.test") {
                    hits.fetch_add(1, Ordering::SeqCst);
                }
                tokio::time::sleep(Duration::from_millis(delay)).await;
                let response = if request.starts_with("GET /incomplete HTTP/1.1") {
                    "HTTP/1.1 204 No Content\r\n"
                } else if request.starts_with("GET / HTTP/1.1") {
                    "HTTP/1.1 204 No Content\r\n\r\n"
                } else {
                    "HTTP/1.1 503 Unavailable\r\n\r\n"
                };
                let _ = stream.write_all(response.as_bytes()).await;
            });
        }
    });
    (port, task)
}
async fn stop_background(instance: &core_runtime::BoxInstance) {
    for task in instance.router().take_probe_tasks() {
        task.abort();
        let _ = task.await;
    }
}

#[tokio::test]
async fn group_probes_all_leaves_deduplicates_and_preserves_selector() {
    let slow_hits = Arc::new(AtomicUsize::new(0));
    let fast_hits = Arc::new(AtomicUsize::new(0));
    let (slow, slow_task) = proxy(160, slow_hits.clone()).await;
    let (fast, fast_task) = proxy(20, fast_hits.clone()).await;
    let instance=core_runtime::start(&json!({
        "experimental":{"clash_api":{"external_controller":"127.0.0.1:0"}},
        "outbounds":[
            {"type":"http","tag":"slow","server":"127.0.0.1","server_port":slow},
            {"type":"http","tag":"fast","server":"127.0.0.1","server_port":fast},
            {"type":"selector","tag":"child","outbounds":["slow","fast"],"default":"slow"},
            {"type":"urltest","tag":"group","outbounds":["child","fast"],"tolerance":50,"url":"http://127.0.0.1:1/","interval":"1h"}
        ],"route":{"final":"group"}
    })).await.unwrap();
    stop_background(&instance).await;
    let addr = instance.clash_api_addr().unwrap();
    let (status, result) = api(
        addr,
        "/group/group/delay?timeout=2000&url=http://example.test/",
    )
    .await;
    // Reference `getGroupDelay`: member → delay; a nested group reports the
    // delay of its selected member.
    assert_eq!(status, 200, "{result}");
    let members = result.as_object().unwrap();
    assert_eq!(members.len(), 2, "{result}");
    let fast_ms = result["fast"].as_u64().unwrap();
    assert!(fast_ms < 120, "{result}");
    assert!(result["child"].as_u64().unwrap() > fast_ms, "{result}");
    assert_eq!(slow_hits.load(Ordering::SeqCst), 1);
    assert_eq!(fast_hits.load(Ordering::SeqCst), 1);
    assert_eq!(api(addr, "/proxies/group").await.1["now"], "child");
    assert_eq!(api(addr, "/proxies/child").await.1["now"], "slow");
    for tag in ["slow", "fast"] {
        assert!(
            !api(addr, &format!("/proxies/{tag}")).await.1["history"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }
    instance.shutdown_wait().await;
    slow_task.abort();
    fast_task.abort();
}

#[tokio::test]
async fn group_keeps_success_when_another_leaf_times_out() {
    let (fast, task) = proxy(20, Arc::new(AtomicUsize::new(0))).await;
    let (slow, slow_task) = proxy(5000, Arc::new(AtomicUsize::new(0))).await;
    let instance=core_runtime::start(&json!({
        "experimental":{"clash_api":{"external_controller":"127.0.0.1:0"}},
        "outbounds":[
            {"type":"http","tag":"slow","server":"127.0.0.1","server_port":slow},
            {"type":"http","tag":"fast","server":"127.0.0.1","server_port":fast},
            {"type":"urltest","tag":"group","outbounds":["slow","fast"],"url":"http://127.0.0.1:1/","interval":"1h"}
        ],"route":{"final":"group"}
    })).await.unwrap();
    stop_background(&instance).await;
    let addr = instance.clash_api_addr().unwrap();
    instance
        .router()
        .record_delay(instance.router().index_of("slow").unwrap(), 1);
    let (status, result) = api(
        addr,
        "/group/group/delay?timeout=250&url=http://example.test/",
    )
    .await;
    assert_eq!(status, 200, "{result}");
    // Only the members that answered in time are listed.
    assert_eq!(
        result.as_object().unwrap().keys().collect::<Vec<_>>(),
        ["fast"],
        "{result}"
    );
    assert!(result["fast"].as_u64().unwrap() > 0);
    assert_eq!(api(addr, "/proxies/group").await.1["now"], "slow");
    // `/group` serves groups only.
    assert_eq!(
        api(
            addr,
            "/group/fast/delay?timeout=250&url=http://example.test/"
        )
        .await
        .0,
        404
    );
    assert_eq!(api(addr, "/proxies/slow").await.1["history"], json!([]));
    instance.shutdown_wait().await;
    task.abort();
    slow_task.abort();
}

#[tokio::test]
async fn a_timed_out_selector_keeps_the_successful_sibling_history() {
    let (slow, slow_task) = proxy(5000, Arc::new(AtomicUsize::new(0))).await;
    let (fast, fast_task) = proxy(5, Arc::new(AtomicUsize::new(0))).await;
    let instance = core_runtime::start(&json!({
        "experimental":{"clash_api":{"external_controller":"127.0.0.1:0"}},
        "outbounds":[
            {"type":"http","tag":"slow","server":"127.0.0.1","server_port":slow},
            {"type":"http","tag":"fast","server":"127.0.0.1","server_port":fast},
            {"type":"selector","tag":"group","outbounds":["slow","fast"],"default":"slow"}
        ],"route":{"final":"group"}
    }))
    .await
    .unwrap();
    let addr = instance.clash_api_addr().unwrap();
    assert_eq!(
        api(
            addr,
            "/proxies/group/delay?timeout=500&url=http://example.test/"
        )
        .await
        .0,
        504
    );
    assert_eq!(api(addr, "/proxies/slow").await.1["history"], json!([]));
    assert!(
        !api(addr, "/proxies/fast").await.1["history"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    instance.shutdown_wait().await;
    slow_task.abort();
    fast_task.abort();
}

#[tokio::test]
async fn group_limits_parallel_probes_to_eight() {
    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let hits = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let (a, p, h) = (active.clone(), peak.clone(), hits.clone());
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let (a, p, h) = (a.clone(), p.clone(), h.clone());
            tokio::spawn(async move {
                head(&mut stream).await;
                h.fetch_add(1, Ordering::SeqCst);
                let n = a.fetch_add(1, Ordering::SeqCst) + 1;
                p.fetch_max(n, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(80)).await;
                a.fetch_sub(1, Ordering::SeqCst);
                let _=stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
            });
        }
    });
    let tags: Vec<_> = (0..12).map(|i| format!("node{i}")).collect();
    let mut outbounds: Vec<_> = tags
        .iter()
        .map(|tag| json!({"type":"direct","tag":tag}))
        .collect();
    outbounds.push(json!({"type":"selector","tag":"group","outbounds":tags}));
    let instance=core_runtime::start(&json!({"experimental":{"clash_api":{"external_controller":"127.0.0.1:0"}},"outbounds":outbounds,"route":{"final":"group"}})).await.unwrap();
    let (status, result) = api(
        instance.clash_api_addr().unwrap(),
        &format!("/group/group/delay?timeout=2000&url={url}"),
    )
    .await;
    assert_eq!(status, 200, "{result}");
    assert_eq!(result.as_object().unwrap().len(), 12, "{result}");
    assert_eq!(hits.load(Ordering::SeqCst), 12);
    assert!(peak.load(Ordering::SeqCst) <= 8);
    assert!(peak.load(Ordering::SeqCst) > 1);
    instance.shutdown_wait().await;
    task.abort();
}

/// A target that answers as fast as it can still answers, so the endpoint owes
/// a delay and not an error. How fast loopback actually is varies by machine,
/// so the floor that makes a sub-millisecond answer report 1 ms is pinned by
/// the unit test on `delay_ms`; what this one guards is the whole path: a
/// probe that was answered comes back 200 with a delay in it.
#[tokio::test]
async fn an_instant_answer_is_a_delay_and_not_an_error() {
    let hits = Arc::new(AtomicUsize::new(0));
    let (instant, task) = proxy(0, hits.clone()).await;
    let instance = core_runtime::start(&json!({
        "experimental":{"clash_api":{"external_controller":"127.0.0.1:0"}},
        "outbounds":[{"type":"http","tag":"instant","server":"127.0.0.1","server_port":instant}],
        "route":{"final":"instant"}
    }))
    .await
    .unwrap();
    stop_background(&instance).await;
    let addr = instance.clash_api_addr().unwrap();
    let (status, result) = api(
        addr,
        "/proxies/instant/delay?timeout=2000&url=http://example.test/",
    )
    .await;
    assert_eq!(status, 200, "{result}");
    assert!(
        result["delay"].as_u64().is_some_and(|ms| ms >= 1),
        "an answered probe reports a delay: {result}"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    for timeout in [32767, 32768, 60000] {
        let (status, _) = api(
            addr,
            &format!("/proxies/instant/delay?timeout={timeout}&url=http://example.test/failed"),
        )
        .await;
        assert_eq!(status, 503);
    }
    assert_eq!(hits.load(Ordering::SeqCst), 4);
    assert_eq!(
        api(
            addr,
            "/proxies/instant/delay?timeout=1000&url=http://example.test/incomplete"
        )
        .await
        .0,
        503
    );
    assert_eq!(api(addr, "/proxies/instant").await.1["history"], json!([]));
    instance.shutdown_wait().await;
    task.abort();
}

#[tokio::test]
async fn xray_manual_delay_preserves_round_robin_traffic_selection() {
    let first_hits = Arc::new(AtomicUsize::new(0));
    let second_hits = Arc::new(AtomicUsize::new(0));
    let (first, first_task) = proxy(0, first_hits.clone()).await;
    let (second, second_task) = proxy(0, second_hits.clone()).await;
    let instance = core_runtime::start(&json!({
        "experimental":{"clash_api":{"external_controller":"127.0.0.1:0"}},
        "outbounds":[
            {"type":"http","tag":"first","server":"127.0.0.1","server_port":first},
            {"type":"http","tag":"second","server":"127.0.0.1","server_port":second},
            {"type":"xray_balancer","tag":"provider","outbounds":["second","first"],
             "strategy":{"type":"roundRobin"}}
        ],"route":{"final":"provider"}
    }))
    .await
    .unwrap();
    let addr = instance.clash_api_addr().unwrap();
    let query = "?timeout=2000&url=http://example.test/";
    for _ in 0..2 {
        let (status, body) = api(addr, &format!("/proxies/provider/delay{query}")).await;
        assert_eq!(status, 200, "{body}");
        assert!(body["delay"].as_u64().unwrap() > 0);
    }
    assert_eq!(first_hits.load(Ordering::SeqCst), 2);
    assert_eq!(second_hits.load(Ordering::SeqCst), 0);
    let (status, map) = api(addr, &format!("/group/provider/delay{query}")).await;
    assert_eq!(status, 200, "{map}");
    assert_eq!(map.as_object().unwrap().len(), 2);
    assert!(map["first"].as_u64().unwrap() > 0);
    assert!(map["second"].as_u64().unwrap() > 0);
    assert_eq!(api(addr, "/proxies/provider").await.1["now"], "");
    let target = core_runtime::inbound::Target::Domain("example.test".into(), 80);
    let router = instance.router();
    let _conn = router.connect(&target).await.unwrap();
    assert_eq!(api(addr, "/proxies/provider").await.1["now"], "first");

    let first_index = router.index_of("first").unwrap();
    router.record_delay(first_index, 99_999);
    let (status, body) = api(addr, &format!("/proxies/provider/delay{query}")).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(second_hits.load(Ordering::SeqCst), 2);
    assert_eq!(router.delay_history(first_index).unwrap().1, 99_999);
    assert_eq!(api(addr, "/proxies/provider").await.1["now"], "first");
    let _conn = router.connect(&target).await.unwrap();
    assert_eq!(api(addr, "/proxies/provider").await.1["now"], "second");
    instance.shutdown_wait().await;
    first_task.abort();
    second_task.abort();
}

#[tokio::test]
async fn xray_group_delay_reports_nested_fallback_under_the_member_tag() {
    let fallback_hits = Arc::new(AtomicUsize::new(0));
    let member_hits = Arc::new(AtomicUsize::new(0));
    let (fallback, fallback_task) = proxy(0, fallback_hits.clone()).await;
    let (member, member_task) = proxy(0, member_hits.clone()).await;
    let instance = core_runtime::start(&json!({
        "experimental":{"clash_api":{"external_controller":"127.0.0.1:0"}},
        "outbounds":[
            {"type":"http","tag":"backup","server":"127.0.0.1","server_port":fallback},
            {"type":"http","tag":"member","server":"127.0.0.1","server_port":member},
            {"type":"xray_balancer","tag":"least","outbounds":["member"],
             "strategy":{"type":"leastPing"},"fallback":"backup"},
            {"type":"xray_balancer","tag":"outer","outbounds":["least","member"],
             "strategy":{"type":"roundRobin"}}
        ],"route":{"final":"outer"}
    }))
    .await
    .unwrap();
    let addr = instance.clash_api_addr().unwrap();
    let query = "?timeout=2000&url=http://example.test/";
    let (status, delay) = api(addr, &format!("/proxies/outer/delay{query}")).await;
    assert_eq!(status, 200, "{delay}");
    assert!(delay["delay"].as_u64().unwrap() > 0);
    assert_eq!(fallback_hits.load(Ordering::SeqCst), 1);
    assert_eq!(member_hits.load(Ordering::SeqCst), 0);

    let (status, map) = api(addr, &format!("/group/outer/delay{query}")).await;
    assert_eq!(status, 200, "{map}");
    assert_eq!(map.as_object().unwrap().len(), 2);
    assert!(map["least"].as_u64().unwrap() > 0);
    assert!(map["member"].as_u64().unwrap() > 0);
    assert_eq!(fallback_hits.load(Ordering::SeqCst), 2);
    assert_eq!(member_hits.load(Ordering::SeqCst), 1);
    assert_eq!(api(addr, "/proxies/least").await.1["now"], "");
    instance.shutdown_wait().await;
    fallback_task.abort();
    member_task.abort();
}
