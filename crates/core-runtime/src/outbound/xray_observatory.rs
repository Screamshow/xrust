use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use core_config::xray_observatory::{Mode, ObservatoryConfig};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, sleep, sleep_until, timeout};

use crate::http_client::{self, XrayProbeUrl};
use crate::inbound::AnyStream;
use crate::outbound::dial::{self, DialOptions};
use crate::route::{Router, Target};

#[derive(Clone, Copy, Debug)]
pub(crate) struct HealthStats {
    pub(crate) all: u32,
    pub(crate) fail: u32,
    pub(crate) average_ns: i64,
    pub(crate) deviation_ns: i64,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Observation {
    pub(crate) index: usize,
    pub(crate) alive: bool,
    pub(crate) delay_ms: i64,
    pub(crate) health: Option<HealthStats>,
}

/// One observation source is shared by every balancer that names it.
pub(crate) struct Observatory {
    outbounds: Vec<usize>,
    url: XrayProbeUrl,
    mode: Mode,
    connectivity: Option<XrayProbeUrl>,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    simple: Vec<Observation>,
    burst: HashMap<usize, VecDeque<Sample>>,
    snapshot: Arc<[Observation]>,
    dirty: bool,
    next_expiry: Option<Instant>,
}

#[derive(Clone)]
struct Sample {
    at: Instant,
    rtt: Option<Duration>,
}

type ProbeTasks = JoinSet<(usize, ProbeResult)>;

enum ProbeResult {
    Success(Duration),
    Failure,
    Offline,
}

impl Observatory {
    pub(crate) fn build(
        config: ObservatoryConfig,
        tags: &HashMap<String, usize>,
    ) -> anyhow::Result<Self> {
        let outbounds = config.outbounds.iter().map(|tag| tags[tag]).collect();
        let connectivity = match &config.mode {
            Mode::Burst {
                connectivity: Some(url),
                ..
            } => Some(XrayProbeUrl::parse(url)?),
            _ => None,
        };
        Ok(Self {
            outbounds,
            url: XrayProbeUrl::parse(&config.url)?,
            mode: config.mode,
            connectivity,
            state: Mutex::new(State::default()),
        })
    }

    pub(crate) fn has_connectivity_check(&self) -> bool {
        self.connectivity.is_some()
    }

    pub(crate) fn subjects(&self) -> &[usize] {
        &self.outbounds
    }

    /// Keep observations for unchanged dial paths watched by both
    /// generations, including their original burst sample timestamps.
    pub(crate) fn inherit_results(&self, previous: &Self, indices: &HashMap<usize, usize>) {
        if self.mode != previous.mode
            || self.url != previous.url
            || self.connectivity != previous.connectivity
        {
            return;
        }
        let watched: HashSet<_> = self.outbounds.iter().copied().collect();
        let remap = |old| {
            indices
                .get(&old)
                .copied()
                .filter(|new| watched.contains(new))
        };
        let results = {
            let old = previous.state.lock().expect("Xray observatory state");
            State {
                simple: old
                    .simple
                    .iter()
                    .filter_map(|record| {
                        Some(Observation {
                            index: remap(record.index)?,
                            ..*record
                        })
                    })
                    .collect(),
                burst: old
                    .burst
                    .iter()
                    .filter_map(|(&index, samples)| Some((remap(index)?, samples.clone())))
                    .collect(),
                dirty: true,
                ..State::default()
            }
        };
        *self.state.lock().expect("Xray observatory state") = results;
    }

    pub(crate) fn snapshot(&self) -> Arc<[Observation]> {
        let mut state = self.state.lock().expect("Xray observatory state");
        let now = Instant::now();
        if state.dirty || state.next_expiry.is_some_and(|end| end <= now) {
            match self.mode {
                Mode::Simple { .. } => state.snapshot = state.simple.clone().into(),
                Mode::Burst { validity, .. } => {
                    let mut observations = Vec::with_capacity(state.burst.len());
                    let mut next_expiry = None;
                    for (&index, samples) in &mut state.burst {
                        prune(samples, now, validity);
                        if let Some(sample) = samples.front() {
                            let expiry = sample.at + validity;
                            next_expiry =
                                Some(next_expiry.map_or(expiry, |end: Instant| end.min(expiry)));
                        }
                        observations.push(burst_observation(index, samples));
                    }
                    state.snapshot = observations.into();
                    state.next_expiry = next_expiry;
                }
            }
            state.dirty = false;
        }
        Arc::clone(&state.snapshot)
    }

    pub(crate) fn spawn(self: &Arc<Self>, router: Arc<Router>) -> Option<JoinHandle<()>> {
        if self.outbounds.is_empty() {
            return None;
        }
        let observer = Arc::clone(self);
        Some(tokio::spawn(async move {
            match observer.mode {
                Mode::Simple {
                    interval,
                    concurrent,
                } => loop {
                    if concurrent {
                        observer.probe_all(&router).await;
                        sleep(interval).await;
                    } else {
                        for &index in &observer.outbounds {
                            observer.record(&router, index, observer.probe(&router, index).await);
                            sleep(interval).await;
                        }
                    }
                },
                Mode::Burst {
                    period, sampling, ..
                } => {
                    // The initial sample and the first scheduled window run
                    // concurrently, so startup does not wait a full period.
                    tokio::join!(
                        observer.probe_all(&router),
                        observer.run_burst(&router, period, sampling),
                    );
                }
            }
        }))
    }

    async fn probe_all(self: &Arc<Self>, router: &Arc<Router>) {
        let mut tasks = ProbeTasks::new();
        for &index in &self.outbounds {
            self.spawn_probe(router, index, &mut tasks);
        }
        while let Some(joined) = tasks.join_next().await {
            if let Ok((index, result)) = joined {
                self.record(router, index, result);
            }
        }
    }

    async fn run_burst(self: &Arc<Self>, router: &Arc<Router>, period: Duration, sampling: u32) {
        let mut start = Instant::now();
        loop {
            let end = start + period;
            let mut scheduled = BinaryHeap::with_capacity(self.outbounds.len());
            let window = period.as_nanos() as u64;
            for &index in &self.outbounds {
                scheduled.push(Reverse((
                    sample_offset(0, window, sampling),
                    index,
                    sampling,
                )));
            }
            let mut tasks = ProbeTasks::new();
            loop {
                let next = scheduled.peek().map_or(end, |Reverse((offset, _, _))| {
                    start + Duration::from_nanos(*offset)
                });
                tokio::select! {
                    // A completed probe contributes to this window even if
                    // its result and the epoch boundary become ready together.
                    biased;
                    joined = tasks.join_next(), if !tasks.is_empty() => {
                        if let Some(Ok((index, result))) = joined {
                            self.record(router, index, result);
                        }
                    }
                    _ = sleep_until(next) => {
                        if Instant::now() >= end {
                            break;
                        }
                        let Some(Reverse((offset, index, remaining))) = scheduled.pop() else {
                            break;
                        };
                        self.spawn_probe(router, index, &mut tasks);
                        if remaining > 1 {
                            let remaining = remaining - 1;
                            scheduled.push(Reverse((sample_offset(offset, window, remaining), index, remaining)));
                        }
                    }
                }
            }
            // Dropping the window cancels pending probes before the next one.
            start = end.max(Instant::now());
        }
    }

    fn spawn_probe(self: &Arc<Self>, router: &Arc<Router>, index: usize, tasks: &mut ProbeTasks) {
        let observer = Arc::clone(self);
        let router = Arc::clone(router);
        tasks.spawn(async move { (index, observer.probe(&router, index).await) });
    }

    async fn probe(&self, router: &Router, index: usize) -> ProbeResult {
        let (budget, method, drain) = match &self.mode {
            Mode::Simple { .. } => (Duration::from_secs(5), "GET", false),
            Mode::Burst {
                timeout, method, ..
            } => (*timeout, method.as_str(), method == "GET"),
        };
        let start = Instant::now();
        let measured = timeout(
            budget,
            request(router, Some(index), &self.url, method, drain),
        )
        .await;
        if matches!(measured, Ok(Ok(()))) {
            return ProbeResult::Success(start.elapsed());
        }
        if let Some(connectivity) = &self.connectivity
            && !matches!(
                timeout(budget, request(router, None, connectivity, method, drain)).await,
                Ok(Ok(()))
            )
        {
            return ProbeResult::Offline;
        }
        ProbeResult::Failure
    }

    fn record(&self, router: &Router, index: usize, result: ProbeResult) {
        let rtt = match result {
            ProbeResult::Success(rtt) => Some(rtt),
            ProbeResult::Failure => None,
            ProbeResult::Offline => return,
        };
        let obs = {
            let mut state = self.state.lock().expect("Xray observatory state");
            state.dirty = true;
            match self.mode {
                Mode::Simple { .. } => {
                    let obs = Observation {
                        index,
                        alive: rtt.is_some(),
                        delay_ms: rtt.map_or(99_999_999, |value| value.as_millis() as i64),
                        health: None,
                    };
                    if let Some(previous) = state.simple.iter_mut().find(|old| old.index == index) {
                        *previous = obs;
                    } else {
                        state.simple.push(obs);
                    }
                    obs
                }
                Mode::Burst {
                    sampling, validity, ..
                } => {
                    let samples = state.burst.entry(index).or_default();
                    let now = Instant::now();
                    prune(samples, now, validity);
                    if samples.len() == sampling as usize {
                        samples.pop_front();
                    }
                    samples.push_back(Sample { at: now, rtt });
                    burst_observation(index, samples)
                }
            }
        };
        if obs.alive {
            router.record_delay(index, obs.delay_ms.min(i64::from(u32::MAX)) as u32);
        } else {
            router.clear_delay(index);
        }
    }
}

/// Order statistics of independent uniform offsets. Tracking only the next
/// offset per outbound avoids storing one timer per sample in a whole window.
fn sample_offset(previous: u64, window: u64, remaining: u32) -> u64 {
    let random = getrandom::u64().unwrap_or(u64::MAX / 2);
    let unit = (random >> 11) as f64 / (1_u64 << 53) as f64;
    let fraction = -((-unit).ln_1p() / f64::from(remaining)).exp_m1();
    let offset = previous + ((window - previous) as f64 * fraction) as u64;
    offset.min(window - 1)
}

fn prune(samples: &mut VecDeque<Sample>, now: Instant, validity: Duration) {
    while samples
        .front()
        .is_some_and(|sample| now - sample.at >= validity)
    {
        samples.pop_front();
    }
}

fn burst_observation(index: usize, samples: &VecDeque<Sample>) -> Observation {
    let mut sum = 0u128;
    let mut successes = 0u32;
    for rtt in samples.iter().filter_map(|sample| sample.rtt) {
        sum += rtt.as_nanos();
        successes += 1;
    }
    let average = if successes == 0 {
        0
    } else {
        (sum / u128::from(successes)) as i64
    };
    let deviation = match successes {
        0 => 0,
        1 => average / 2,
        count => {
            let variance_sum: f64 = samples
                .iter()
                .filter_map(|sample| sample.rtt)
                .map(|rtt| {
                    let distance = rtt.as_nanos() as i128 - i128::from(average);
                    (distance as f64).powi(2)
                })
                .sum();
            (variance_sum / f64::from(count)).sqrt() as i64
        }
    };
    let all = samples.len() as u32;
    Observation {
        index,
        alive: successes != 0,
        delay_ms: average / 1_000_000,
        health: Some(HealthStats {
            all,
            fail: all - successes,
            average_ns: average,
            deviation_ns: deviation,
        }),
    }
}

async fn request(
    router: &Router,
    index: Option<usize>,
    url: &XrayProbeUrl,
    mut method: &str,
    drain: bool,
) -> io::Result<()> {
    let inner = router.inner();
    let mut url = url.clone();
    let direct = index.is_none();
    for _ in 0..10 {
        let destination = &url.destination;
        let mut stream: AnyStream = if let Some(index) = index {
            let target = match destination.host.parse::<IpAddr>() {
                Ok(ip) => Target::Ip(SocketAddr::new(ip, destination.port)),
                Err(_) => Target::Domain(destination.host.clone(), destination.port),
            };
            router.connect_index(index, &target).await?.into_plain()?
        } else {
            let options = DialOptions {
                routing_mark: inner.defaults.default_mark,
                bind_interface: inner.defaults.bind_interface(),
                parallel: true,
                ..DialOptions::default()
            };
            Box::new(dial::connect_tcp_system(&destination.host, destination.port, &options).await?)
        };
        let mut h2 = false;
        if destination.secure {
            let connector = if direct {
                inner
                    .xray_connectivity_tls
                    .as_ref()
                    .unwrap_or(&inner.probe_tls)
            } else {
                &inner.probe_tls
            };
            let tls =
                crate::tls_client::connect_probe_tls(stream, &destination.host, connector).await?;
            h2 = direct && tls.get_ref().1.alpn_protocol() == Some(b"h2");
            stream = Box::new(tls);
        }
        let response = if h2 {
            http_client::xray_connectivity_h2(stream, &url, method, drain).await?
        } else {
            http_client::xray_probe(stream, &url, method, drain, direct).await?
        };
        if !direct {
            return Ok(());
        }
        let Some(location) = http_client::redirect_location(&response) else {
            return Ok(());
        };
        url = url.join(location)?;
        if matches!(response.status, 301 | 302 | 303) && !matches!(method, "GET" | "HEAD") {
            method = "GET";
        }
    }
    Err(io::Error::other("too many connectivity probe redirects"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn direct_h2_connectivity_keeps_a_failed_proxy_failed() {
        let leaf = include_bytes!("../../../../tests/golden/certs/urltest-valid.crt");
        let key = include_bytes!("../../../../tests/golden/certs/localhost.key");
        let certs = rustls_pemfile::certs(&mut leaf.as_slice())
            .collect::<Result<_, _>>()
            .unwrap();
        let key = rustls_pemfile::private_key(&mut key.as_slice())
            .unwrap()
            .unwrap();
        let mut tls = core_tls::rustls::ServerConfig::builder_with_provider(Arc::new(
            core_crypto::provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
        tls.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = async move {
            let mut connections = JoinSet::new();
            for path in ["/check", "/online?q=1+2"] {
                let (socket, _) = listener.accept().await.unwrap();
                let acceptor = acceptor.clone();
                connections.spawn(async move {
                    use base64::Engine as _;

                    let tls = acceptor.accept(socket).await.unwrap();
                    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
                    let mut connection = h2::server::handshake(tls).await.unwrap();
                    let (request, mut respond) = connection.accept().await.unwrap().unwrap();
                    assert_eq!(request.method(), http::Method::GET);
                    assert_eq!(request.uri().path_and_query().unwrap().as_str(), path);
                    let auth = base64::engine::general_purpose::STANDARD.encode(b"test:pa%40");
                    assert_eq!(
                        request.headers()[http::header::AUTHORIZATION],
                        format!("Basic {auth}")
                    );
                    assert!(!request.headers().contains_key(http::header::CONNECTION));
                    if path == "/check" {
                        respond
                            .send_response(
                                http::Response::builder()
                                    .status(302)
                                    .header(http::header::LOCATION, "/online?q=1+2")
                                    .body(())
                                    .unwrap(),
                                true,
                            )
                            .unwrap();
                    } else {
                        // Larger than the default H2 receive window. The probe
                        // must release credit as it drains the GET body.
                        let body = bytes::Bytes::from(vec![b'x'; 96 * 1024]);
                        respond
                            .send_response(
                                http::Response::builder()
                                    .status(200)
                                    .header(http::header::CONTENT_LENGTH, body.len())
                                    .body(())
                                    .unwrap(),
                                false,
                            )
                            .unwrap()
                            .send_data(body, true)
                            .unwrap();
                    }
                    while connection.accept().await.is_some() {}
                });
            }
            while let Some(connection) = connections.join_next().await {
                connection.unwrap();
            }
        };
        let router = Router::new(&serde_json::json!({
            "certificate": {"certificate": include_str!("../../../../tests/golden/certs/urltest-ca.crt")},
            "outbounds": [{"type": "block", "tag": "fails"}],
            "xray_observatories": {"fixture": {
                "type": "burst",
                "pingConfig": {
                    "destination": "http://target.test/probe",
                    "connectivity": format!("https://test:pa%2540@{address}/check"),
                    "httpMethod": "GET",
                }
            }}
        }))
        .unwrap();
        let inner = router.inner();
        let observer = &inner.xray_observatories["fixture"];
        let (result, ()) = timeout(Duration::from_secs(8), async {
            tokio::join!(observer.probe(&router, inner.tags["fails"]), server)
        })
        .await
        .expect("H2 connectivity probe and server should finish");
        assert!(matches!(result, ProbeResult::Failure));
    }

    #[test]
    fn rolling_burst_uses_population_deviation_and_ignores_failed_rtts() {
        let now = Instant::now();
        let mut samples = VecDeque::from([
            Sample {
                at: now - Duration::from_secs(10),
                rtt: Some(Duration::from_millis(400)),
            },
            Sample {
                at: now,
                rtt: Some(Duration::from_millis(20)),
            },
            Sample { at: now, rtt: None },
            Sample {
                at: now,
                rtt: Some(Duration::from_millis(40)),
            },
        ]);
        prune(&mut samples, now, Duration::from_secs(5));
        let obs = burst_observation(1, &samples);
        let stats = obs.health.unwrap();
        assert!(obs.alive);
        assert_eq!((obs.delay_ms, stats.all, stats.fail), (30, 3, 1));
        assert_eq!(
            (stats.average_ns, stats.deviation_ns),
            (30_000_000, 10_000_000)
        );
        samples.pop_front();
        assert_eq!(
            burst_observation(1, &samples).health.unwrap().deviation_ns,
            20_000_000
        );
        samples.pop_back();
        assert!(!burst_observation(1, &samples).alive);
    }
}
