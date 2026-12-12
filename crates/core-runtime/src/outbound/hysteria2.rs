//! hysteria2 outbound: shared lazy QUIC dial, HTTP/3 password auth, eager TCP
//! request header with lazy-compatible response read, datagram UDP relay with
//! fragmentation and Salamander obfuscation.

use portable_atomic::AtomicU64;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use serde_json::Value;

use crate::inbound::{AnyStream, Target, network_includes_tcp, network_includes_udp};
use crate::logging;
use crate::outbound::dial::{DEFAULT_FALLBACK_DELAY, dial_quic_fallback, resolve};
use crate::outbound::packet::{CloseUdpFlowOnDrop, UdpBridgePolicy};
use crate::outbound::proxy::{server_endpoint, server_host};
use crate::outbound::quic::{
    CongestionKind, Defragger, HY2_MAX_UDP, MBPS_TO_BPS, POOL_MAX_CONNS, POOL_STREAMS_PER_CONN,
    PoolLease, QuicStream, QuicTunnelDefaults, QuicTunnelOptions, SalamanderRelay,
    SalamanderSocket, VarintReader, bind_udp, bind_udp_loopback, dest_string, io_from_datagram,
    io_from_quinn, pick_port_from_ranges, put_varint, quic_go_client_shape, random_padding,
    read_varint, spawn_hop_relay, udp_loopback_pair,
};
use crate::outbound::urltest::parse_duration;
use crate::tls_client::TlsOptions;

pub(crate) const AUTH_STATUS_OK: u16 = 233;
pub(crate) const FRAME_TCP_REQUEST: u64 = 0x401;
pub(crate) const MAX_ADDRESS: usize = 2048;
const MAX_MESSAGE: usize = 2048;
pub(crate) const MAX_PADDING: usize = 4096;
const DEFAULT_HANDSHAKE: Duration = Duration::from_secs(15);
const DEFAULT_CONNECT: Duration = Duration::from_secs(5);

type H3SendRequest = h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>;
#[derive(Default)]
struct Hy2Pool {
    sessions: tokio::sync::Mutex<Vec<Arc<Hy2Shared>>>,
    dial: tokio::sync::Mutex<()>,
}

fn least_loaded_session(sessions: &mut Vec<Arc<Hy2Shared>>) -> Option<Arc<Hy2Shared>> {
    // Port hopping happens inside a connection. Retire only closed sessions.
    sessions.retain(|session| session.conn.close_reason().is_none());
    sessions
        .iter()
        .min_by_key(|session| session.leases.load(Ordering::Relaxed))
        .cloned()
}

pub struct Hysteria2 {
    routing_mark: Option<u32>,
    server: String,
    server_is_name: bool,
    port: u16,
    server_port_ranges: Vec<(u16, u16)>,
    hop_interval: Duration,
    hop_interval_max: Option<Duration>,
    password: String,
    receive_bps: u64,
    /// `up_mbps` in bytes per second, 0 when the config names no rate: what
    /// Brutal sends at, and the reference only uses Brutal when it is set.
    send_bps: u64,
    want_tcp: bool,
    want_udp: bool,
    obfs_password: Option<Vec<u8>>,
    /// `obfs.type: gecko` adds a fragmentation layer on top of salamander
    gecko: Option<(usize, usize)>,
    quic: QuicTunnelOptions,
    tls: TlsOptions,
    connect_timeout: Duration,
    pool: OnceLock<Arc<Hy2Pool>>,
    // A hostname dial from a standalone router or a staged download can
    // use process DNS. Its sessions are ineligible for adoption on reload.
    unbound_pool: OnceLock<Box<Hy2Pool>>,
}

impl Hysteria2 {
    pub fn build(obj: &serde_json::Map<String, Value>, at: &str) -> anyhow::Result<Self> {
        // server_port is ignored when server_ports is set, as in the reference
        let mut server_port_ranges =
            core_config::validate::hysteria2_server_ports(obj.get("server_ports"));
        let (server, port) = match server_port_ranges.first() {
            Some(&(start, _)) => (server_host(obj, at)?, start),
            None => server_endpoint(obj, at)?,
        };

        if obj
            .get("realm")
            .is_some_and(|v| v.as_object().is_some_and(|m| !m.is_empty()))
        {
            anyhow::bail!("{at}: realm is not implemented yet");
        }

        let mut gecko_sizes = None;
        let obfs_password = match obj.get("obfs") {
            None | Some(Value::Null) => None,
            Some(Value::Object(m)) => {
                let ty = m.get("type").and_then(Value::as_str).unwrap_or("");
                match ty {
                    "salamander" => {
                        let pw = m.get("password").and_then(Value::as_str).unwrap_or("");
                        if pw.is_empty() {
                            anyhow::bail!("{at}: missing obfs password");
                        }
                        Some(pw.as_bytes().to_vec())
                    }
                    "gecko" => {
                        let pw = m.get("password").and_then(Value::as_str).unwrap_or("");
                        if pw.is_empty() {
                            anyhow::bail!("{at}: missing obfs password");
                        }
                        gecko_sizes = Some((
                            m.get("min_packet_size")
                                .and_then(Value::as_u64)
                                .unwrap_or(0) as usize,
                            m.get("max_packet_size")
                                .and_then(Value::as_u64)
                                .unwrap_or(0) as usize,
                        ));
                        // the reference rejects the range before dialling
                        let (min, max) = gecko_sizes.expect("gecko sizes");
                        let max = if max == 0 { 1200 } else { max };
                        let min = if min == 0 { 512 } else { min };
                        if min > max || max > 2048 {
                            anyhow::bail!("{at}: gecko packet size range {min}-{max} is invalid");
                        }
                        Some(pw.as_bytes().to_vec())
                    }
                    other => anyhow::bail!("{at}: unknown obfs type: {other}"),
                }
            }
            Some(_) => anyhow::bail!("{at}: obfs must be an object"),
        };

        // A singleton (including duplicate singleton entries) cannot hop.
        // Keep the native QUIC socket path and avoid retiring a usable connection.
        if server_port_ranges
            .iter()
            .all(|&(start, end)| start == port && end == port)
        {
            server_port_ranges.clear();
        }
        let hop_interval = if !server_port_ranges.is_empty() {
            parse_duration(
                obj.get("hop_interval"),
                Duration::from_secs(30),
                &format!("{at}.hop_interval"),
            )?
        } else {
            parse_duration(
                obj.get("hop_interval"),
                Duration::ZERO,
                &format!("{at}.hop_interval"),
            )?
        };

        let hop_interval_max = if let Some(v) = obj.get("hop_interval_max") {
            Some(parse_duration(
                Some(v),
                hop_interval,
                &format!("{at}.hop_interval_max"),
            )?)
        } else {
            None
        };

        let password = obj
            .get("password")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("{at}: missing password"))?
            .to_string();

        let down_mbps = obj.get("down_mbps").and_then(Value::as_u64).unwrap_or(0);
        let receive_bps = down_mbps.saturating_mul(MBPS_TO_BPS);
        let up_mbps = obj.get("up_mbps").and_then(Value::as_u64).unwrap_or(0);
        let send_bps = up_mbps.saturating_mul(MBPS_TO_BPS);
        if let Some(p) = obj.get("bbr_profile").and_then(Value::as_str)
            && !p.is_empty()
            && p != "standard"
        {
            logging::warn(format_args!(
                "{at}: bbr_profile {p:?} not implemented; using standard"
            ));
        }
        if obj.get("brutal_debug").and_then(Value::as_bool) == Some(true) {
            if send_bps > 0 {
                logging::info(format_args!(
                    "{at}: using hysteria brutal congestion control ({up_mbps} Mbps)"
                ));
            } else {
                logging::warn(format_args!(
                    "{at}: brutal_debug without up_mbps: brutal needs a send rate, using BBR"
                ));
            }
        }

        let tls = TlsOptions::from_outbound(obj, &server, at)?
            .ok_or_else(|| anyhow::anyhow!("{at}: TLS is required for hysteria2"))?;
        tls.require_quic_tls_version()
            .map_err(|error| anyhow::anyhow!("{at}.tls.max_version: {error}"))?;
        let quic =
            QuicTunnelOptions::parse(obj, at, QuicTunnelDefaults::hysteria2_chrome_client())?;
        let connect_timeout = parse_duration(
            obj.get("connect_timeout"),
            DEFAULT_CONNECT,
            &format!("{at}.connect_timeout"),
        )?;

        Ok(Self {
            routing_mark: crate::outbound::dial::transport_routing_mark(obj)?,
            server_is_name: crate::dns::transport::is_ip_literal(&server).is_none(),
            server,
            port,
            server_port_ranges,
            hop_interval,
            hop_interval_max,
            password,
            receive_bps,
            send_bps,
            want_tcp: network_includes_tcp(obj),
            want_udp: network_includes_udp(obj),
            obfs_password,
            gecko: gecko_sizes,
            quic,
            tls,
            connect_timeout,
            pool: OnceLock::new(),
            unbound_pool: OnceLock::new(),
        })
    }

    fn pick_port(&self) -> u16 {
        if self.server_port_ranges.is_empty() {
            self.port
        } else {
            pick_port_from_ranges(&self.server_port_ranges)
        }
    }

    fn transport_pool(&self) -> &Arc<Hy2Pool> {
        self.pool.get_or_init(Arc::default)
    }

    /// Only publish the shared pool for compatible transports. A candidate
    /// already used by a staged download keeps the pool its streams use.
    pub(crate) fn reuse_sessions_from(&self, previous: &Self) {
        if let Some(pool) = previous.pool.get() {
            let _ = self.pool.set(Arc::clone(pool));
        }
    }

    async fn shared(&self) -> io::Result<Arc<Hy2Shared>> {
        let pool = if self.server_is_name && !crate::route::has_bound_dns_scope() {
            self.unbound_pool.get_or_init(Box::default).as_ref()
        } else {
            self.transport_pool().as_ref()
        };
        let mut sessions = pool.sessions.lock().await;
        let best = least_loaded_session(&mut sessions);
        if let Some(session) = &best
            && (session.leases.load(Ordering::Relaxed) < POOL_STREAMS_PER_CONN
                || sessions.len() >= POOL_MAX_CONNS)
        {
            return Ok(Arc::clone(session));
        }

        // Only one caller expands the pool. Other callers can use a live
        // session while the new connection is dialing and authenticating.
        let _dial = match pool.dial.try_lock() {
            Ok(dial) => dial,
            Err(_) => {
                if let Some(session) = best {
                    return Ok(session);
                }
                drop(sessions);
                let dial = pool.dial.lock().await;
                sessions = pool.sessions.lock().await;
                if let Some(session) = least_loaded_session(&mut sessions) {
                    return Ok(session);
                }
                dial
            }
        };
        drop(sessions);

        let result = self.dial().await;
        let mut sessions = pool.sessions.lock().await;
        match result {
            Ok(session) => {
                session.start_demux();
                sessions.push(Arc::clone(&session));
                Ok(session)
            }
            Err(error) => least_loaded_session(&mut sessions).ok_or(error),
        }
    }

    /// The reference paces its upload at the rate the config names and
    /// leaves congestion control alone when it names none, so Brutal runs
    /// only with an `up_mbps`.
    ///
    /// `send_bps` is already bytes a second (`MBPS_TO_BPS` is 125_000) and so
    /// is what the controller takes. The port this came from divided it by
    /// eight here, which paced an upload at an eighth of the configured rate.
    fn congestion(&self) -> CongestionKind {
        if self.send_bps > 0 {
            CongestionKind::Brutal(self.send_bps.max(1))
        } else {
            CongestionKind::Bbr
        }
    }

    async fn dial(&self) -> io::Result<Arc<Hy2Shared>> {
        let port = self.pick_port();
        let addresses = resolve(&self.server, port).await?;
        match addresses.as_slice() {
            [] => Err(io::Error::other(format!("no address for {}", self.server))),
            [addr] => self.dial_address(*addr).await,
            _ => {
                dial_quic_fallback(addresses, DEFAULT_FALLBACK_DELAY, |addr| {
                    self.dial_address(addr)
                })
                .await
            }
        }
    }

    async fn dial_address(&self, addr: SocketAddr) -> io::Result<Arc<Hy2Shared>> {
        let (mut ep_config, mut transport) = self.quic.build_hy2_configs(self.congestion());
        let quic_tls = self.tls.quic_config(&[b"h3"])?.with_hy2_chrome()?;
        let mut client_config = quinn::ClientConfig::new(Arc::new(quic_tls));
        quic_go_client_shape(&mut ep_config, &mut client_config);
        let runtime = quinn::default_runtime()
            .ok_or_else(|| io::Error::other("hysteria2: no quinn runtime"))?;
        let hopping = !self.server_port_ranges.is_empty();
        let direct_obfs = if cfg!(target_os = "linux")
            && addr.is_ipv4()
            && !hopping
            && self.gecko.is_none()
        {
            self.obfs_password.as_ref().and_then(|password| {
                match SalamanderSocket::bind(&*runtime, addr, password.clone(), self.routing_mark) {
                    Ok(socket) => Some(socket),
                    Err(e) => {
                        logging::debug(format_args!("hysteria2: direct Salamander socket: {e}"));
                        None
                    }
                }
            })
        } else {
            None
        };
        // Only direct Salamander opts into payload-only GSO. Plain HY2,
        // port hopping, Gecko and all other QUIC callers keep their profile.
        if direct_obfs.is_some() {
            transport.gso_payload_only(true);
        }
        client_config.transport_config(Arc::new(transport));
        let need_relay = hopping || (self.obfs_password.is_some() && direct_obfs.is_none());
        let mut endpoint = if let Some(socket) = direct_obfs {
            quinn::Endpoint::new_with_abstract_socket(ep_config, None, Arc::new(socket), runtime)?
        } else {
            let sock = if need_relay {
                bind_udp_loopback(addr.is_ipv4())?
            } else {
                bind_udp(addr)?
            };
            if !need_relay {
                crate::outbound::dial::apply_transport_mark(
                    socket2::SockRef::from(&sock),
                    self.routing_mark,
                )?;
            }
            quinn::Endpoint::new(ep_config, None, sock, runtime)?
        };
        endpoint.set_default_client_config(client_config);

        let relay = if need_relay {
            let hop_interval = hopping.then_some(self.hop_interval);
            let relay = spawn_hop_relay(
                addr.ip(),
                self.server_port_ranges.clone(),
                addr.port(),
                hop_interval,
                self.hop_interval_max,
                self.obfs_password.clone(),
                self.gecko,
                endpoint.local_addr()?,
                self.routing_mark,
            )
            .await
            .map_err(|e| io::Error::other(format!("hysteria2: relay: {e}")))?;
            Some(relay)
        } else {
            None
        };
        let target = relay.as_ref().map(|r| r.local).unwrap_or(addr);

        let connecting = endpoint
            .connect(target, self.tls.server_name())
            .map_err(|e| io::Error::other(format!("hysteria2: {e}")))?;
        let conn = tokio::time::timeout(self.connect_timeout, connecting)
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "hysteria2: connect timeout after {:?}",
                        self.connect_timeout
                    ),
                )
            })?
            .map_err(|e| io::Error::other(format!("hysteria2: {e}")))?;

        let auth = tokio::time::timeout(
            DEFAULT_HANDSHAKE,
            h3_auth(&conn, &self.password, self.receive_bps),
        )
        .await;
        let (server_udp, send_request, driver) = match auth {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "hysteria2: auth timeout",
                ));
            }
        };

        let udp_enabled = server_udp && self.want_udp;

        Ok(Arc::new(Hy2Shared {
            endpoint,
            conn,
            _send_request: send_request,
            _h3_driver: driver,
            _relay: relay,
            udp_enabled,
            next_session: AtomicU32::new(0),
            sessions: std::sync::Mutex::new(HashMap::new()),
            demux: std::sync::Mutex::new(None),
            handles: std::sync::Mutex::new(HashMap::new()),
            leases: Arc::new(AtomicU32::new(0)),
        }))
    }

    pub async fn connect(&self, target: &Target) -> io::Result<AnyStream> {
        if !self.want_tcp {
            return Err(io::Error::other(
                "hysteria2: tcp not enabled in network field",
            ));
        }
        let shared = self.shared().await?;
        let lease = PoolLease::new(Arc::clone(&shared.leases));
        let (send, mut recv) = shared.conn.open_bi().await.map_err(io_from_quinn)?;

        let dest = dest_string(target);
        if dest.len() > MAX_ADDRESS {
            return Err(io::Error::other("hysteria2: destination too long"));
        }
        let padding = random_padding(64, 512);
        let mut head = Vec::with_capacity(16 + dest.len() + padding.len());
        put_varint(&mut head, FRAME_TCP_REQUEST);
        put_varint(&mut head, dest.len() as u64);
        head.extend_from_slice(dest.as_bytes());
        put_varint(&mut head, padding.len() as u64);
        head.extend_from_slice(padding.as_bytes());

        let mut send = send;
        send.write_all(&head).await?;
        read_tcp_response(&mut recv).await?;
        Ok(Box::new(QuicStream::with_lease(send, recv, lease)))
    }

    pub async fn connect_udp(&self, target: &Target) -> io::Result<tokio::net::UdpSocket> {
        if !self.want_udp {
            return Err(io::Error::other(
                "hysteria2: udp not enabled in network field",
            ));
        }
        let shared = self.shared().await?;
        let lease = PoolLease::new(Arc::clone(&shared.leases));
        if !shared.udp_enabled {
            return Err(io::Error::other("hysteria2: UDP disabled by server"));
        }
        let dest = dest_string(target);
        if dest.len() > MAX_ADDRESS {
            return Err(io::Error::other("hysteria2: destination too long"));
        }

        let (local, peer) = udp_loopback_pair().await?;
        let sid = shared.next_session.fetch_add(1, Ordering::Relaxed);
        let peer = Arc::new(peer);
        let session = Arc::new(UdpSession {
            sock: Arc::clone(&peer),
            defragger: std::sync::Mutex::new(Defragger::new()),
            packet_id: AtomicU32::new(0),
            last_activity: AtomicU64::new(crate::inbound::udp::now_ms()),
        });
        shared
            .sessions
            .lock()
            .expect("sessions")
            .insert(sid, Arc::clone(&session));

        // weak, so a live session does not keep a dropped outbound's connection
        let shared_f = Arc::downgrade(&shared);
        let conn_f = shared.conn.clone();
        let dest_f = dest.clone();
        let sess_f = Arc::clone(&session);
        let peer_f = Arc::clone(&peer);
        let policy = UdpBridgePolicy::current();
        let udp_timeout = policy.timeout;
        let close_flow = CloseUdpFlowOnDrop(policy.flow_close);
        // held across the spawn so the task's own removal comes after the insert
        let mut handles = shared.handles.lock().expect("handles");
        let handle = tokio::spawn(async move {
            let _close_flow = close_flow;
            let _lease = lease;
            let check_interval = udp_timeout.min(Duration::from_secs(5));
            let forward = async {
                loop {
                    // a shared per-thread buffer: an idle session keeps none
                    let sent = crate::inbound::udp::recv_with(&peer_f, |pkt| {
                        send_hy2_datagram(&conn_f, sid, &dest_f, pkt, &sess_f.packet_id)
                    });
                    match tokio::time::timeout(check_interval, sent).await {
                        Ok(Ok(sent)) => {
                            sess_f
                                .last_activity
                                .store(crate::inbound::udp::now_ms(), Ordering::Relaxed);
                            if let Err(e) = sent {
                                logging::debug(format_args!("hysteria2 udp send {sid}: {e}"));
                                // one bad packet is dropped; a dead connection ends the session
                                if conn_f.close_reason().is_some() {
                                    break;
                                }
                            }
                        }
                        Ok(Err(e)) => {
                            logging::debug(format_args!("hysteria2 udp recv {sid}: {e}"));
                            break;
                        }
                        Err(_) => {
                            let elapsed = crate::inbound::udp::now_ms()
                                .saturating_sub(sess_f.last_activity.load(Ordering::Relaxed));
                            if elapsed >= udp_timeout.as_millis() as u64 {
                                break;
                            }
                        }
                    }
                }
            };
            // A UDP socket has no EOF when its local peer disappears. End the
            // bridge on QUIC close so the hub can reopen the flow on demand.
            tokio::select! {
                biased;
                _ = conn_f.closed() => {}
                _ = forward => {}
            }
            if let Some(shared) = shared_f.upgrade() {
                shared.sessions.lock().expect("sessions").remove(&sid);
                shared.handles.lock().expect("handles").remove(&sid);
            }
            let mut out = Vec::with_capacity(4);
            out.push(5);
            out.push(3);
            out.extend_from_slice(&sid.to_be_bytes());
            let _ = conn_f.send_datagram(out.into());
        });
        handles.insert(sid, handle.abort_handle());
        drop(handles);
        Ok(local)
    }
}

struct Hy2Shared {
    endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    _send_request: H3SendRequest,
    _h3_driver: tokio::task::JoinHandle<()>,
    _relay: Option<SalamanderRelay>,
    udp_enabled: bool,
    next_session: AtomicU32,
    sessions: std::sync::Mutex<HashMap<u32, Arc<UdpSession>>>,
    demux: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// live UDP session tasks by session id; each task removes its own entry
    handles: std::sync::Mutex<HashMap<u32, tokio::task::AbortHandle>>,
    leases: Arc<AtomicU32>,
}

impl Hy2Shared {
    fn start_demux(self: &Arc<Self>) {
        if !self.udp_enabled {
            return;
        }
        // weak: the demux must not keep the connection alive (Drop closes it)
        let shared = Arc::downgrade(self);
        let conn = self.conn.clone();
        let handle = tokio::spawn(async move {
            loop {
                let Ok(data) = conn.read_datagram().await else {
                    break;
                };
                let Some((sid, pid, fid, ftot, _dest, payload)) = parse_hy2_packet(&data) else {
                    continue;
                };
                let Some(shared) = shared.upgrade() else {
                    break;
                };
                let session = shared.sessions.lock().expect("sessions").get(&sid).cloned();
                drop(shared);
                let Some(session) = session else {
                    continue;
                };
                session
                    .last_activity
                    .store(crate::inbound::udp::now_ms(), Ordering::Relaxed);
                // share the datagram instead of copying the payload out of it
                let payload = data.slice(payload.as_ptr() as usize - data.as_ptr() as usize..);
                let complete = {
                    let mut defrag = session.defragger.lock().expect("defrag");
                    defrag.feed(pid, fid, ftot, payload)
                };
                if let Some(pkt) = complete {
                    let _ = session.sock.send(&pkt).await;
                }
            }
        });
        *self.demux.lock().expect("demux") = Some(handle);
    }
}

impl Drop for Hy2Shared {
    fn drop(&mut self) {
        if let Some(h) = self.demux.lock().expect("demux").take() {
            h.abort();
        }
        for (_, h) in self.handles.lock().expect("handles").drain() {
            h.abort();
        }
        self._h3_driver.abort();
        self.conn.close(quinn::VarInt::from_u32(0), b"");
        self.endpoint.close(quinn::VarInt::from_u32(0), b"");
    }
}

struct UdpSession {
    sock: Arc<tokio::net::UdpSocket>,
    defragger: std::sync::Mutex<Defragger>,
    packet_id: AtomicU32,
    last_activity: AtomicU64,
}

fn go_parse_bool(s: &str) -> bool {
    matches!(s, "1" | "t" | "T" | "TRUE" | "true" | "True")
}

async fn h3_auth(
    conn: &quinn::Connection,
    password: &str,
    receive_bps: u64,
) -> io::Result<(bool, H3SendRequest, tokio::task::JoinHandle<()>)> {
    let h3 = h3_quinn::Connection::new(conn.clone());
    let (mut connection, mut send_request) = h3::client::new(h3)
        .await
        .map_err(|e| io::Error::other(format!("hysteria2: http/3 handshake: {e}")))?;
    let request = http::Request::builder()
        .method("POST")
        .uri("https://hysteria/auth")
        .header("Hysteria-Auth", password)
        .header("Hysteria-CC-RX", receive_bps.to_string())
        .header("Hysteria-Padding", random_padding(256, 2048))
        .body(())
        .map_err(|e| io::Error::other(format!("hysteria2: auth request: {e}")))?;

    let response = async {
        let mut stream = send_request
            .send_request(request)
            .await
            .map_err(|e| io::Error::other(format!("hysteria2: auth send: {e}")))?;
        stream
            .finish()
            .await
            .map_err(|e| io::Error::other(format!("hysteria2: auth finish: {e}")))?;
        let response = stream
            .recv_response()
            .await
            .map_err(|e| io::Error::other(format!("hysteria2: auth response: {e}")))?;
        while let Some(_chunk) = stream
            .recv_data()
            .await
            .map_err(|e| io::Error::other(format!("hysteria2: auth body: {e}")))?
        {}
        let _ = stream.recv_trailers().await;
        Ok::<_, io::Error>(response)
    };
    // Keep the HTTP/3 driver inside the dial until auth succeeds. Cancelling
    // a losing address or an expired dial then drops all its QUIC handles.
    let response = tokio::select! {
        result = response => result?,
        err = std::future::poll_fn(|cx| connection.poll_close(cx)) => {
            return Err(io::Error::other(format!("hysteria2: auth connection: {err}")));
        }
    };
    let status = response.status().as_u16();
    if status != AUTH_STATUS_OK {
        return Err(io::Error::other(format!(
            "hysteria2: authentication failed, status code: {status}"
        )));
    }
    let udp_enabled = response
        .headers()
        .get("Hysteria-UDP")
        .and_then(|v| v.to_str().ok())
        .map(go_parse_bool)
        .unwrap_or(false);
    let driver = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| connection.poll_close(cx)).await;
    });
    Ok((udp_enabled, send_request, driver))
}

pub(crate) async fn read_varint_stream(recv: &mut quinn::RecvStream) -> io::Result<u64> {
    let mut vr = VarintReader::default();
    let mut byte = [0u8; 1];
    loop {
        recv.read_exact(&mut byte)
            .await
            .map_err(|e| io::Error::other(format!("hysteria2: read varint: {e}")))?;
        if let Some(v) = vr.push(byte[0]) {
            return Ok(v);
        }
    }
}

pub(crate) async fn read_bounded_length(
    recv: &mut quinn::RecvStream,
    maximum: usize,
    field: &str,
) -> io::Result<usize> {
    usize::try_from(read_varint_stream(recv).await?)
        .ok()
        .filter(|&length| length <= maximum)
        .ok_or_else(|| io::Error::other(format!("hysteria2: invalid {field} length")))
}

pub(crate) async fn read_exact_vec(recv: &mut quinn::RecvStream, n: usize) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; n];
    let mut off = 0;
    while off < n {
        let read = recv
            .read(&mut buf[off..])
            .await
            .map_err(|e| io::Error::other(format!("hysteria2: read: {e}")))?;
        let Some(read) = read else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "hysteria2: stream closed mid-response",
            ));
        };
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "hysteria2: stream closed mid-response",
            ));
        }
        off += read;
    }
    Ok(buf)
}

async fn read_tcp_response(recv: &mut quinn::RecvStream) -> io::Result<()> {
    let mut status = [0u8; 1];
    recv.read_exact(&mut status)
        .await
        .map_err(|e| io::Error::other(format!("hysteria2: read status: {e}")))?;
    let msg_len = read_bounded_length(recv, MAX_MESSAGE, "message").await?;
    let msg = read_exact_vec(recv, msg_len).await?;
    let pad_len = read_bounded_length(recv, MAX_PADDING, "padding").await?;
    let _pad = read_exact_vec(recv, pad_len).await?;
    if status[0] != 0 {
        return Err(io::Error::other(format!(
            "hysteria2: remote error: {}",
            String::from_utf8_lossy(&msg)
        )));
    }
    Ok(())
}

fn varint_len(v: u64) -> usize {
    if v < 1 << 6 {
        1
    } else if v < 1 << 14 {
        2
    } else if v < 1 << 30 {
        4
    } else {
        8
    }
}

pub(crate) fn next_packet_id(counter: &AtomicU32) -> u16 {
    let n = counter.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    (n % 65_535) as u16
}

pub(crate) fn pack_hy2(
    sid: u32,
    pid: u16,
    frag_id: u8,
    frag_total: u8,
    dest: &str,
    data: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + varint_len(dest.len() as u64) + dest.len() + data.len());
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(&pid.to_be_bytes());
    out.push(frag_id);
    out.push(frag_total);
    put_varint(&mut out, dest.len() as u64);
    out.extend_from_slice(dest.as_bytes());
    out.extend_from_slice(data);
    out
}

pub(crate) fn parse_hy2_packet(data: &[u8]) -> Option<Hy2Packet<'_>> {
    if data.len() < 8 {
        return None;
    }
    let sid = u32::from_be_bytes(data[0..4].try_into().ok()?);
    let pid = u16::from_be_bytes(data[4..6].try_into().ok()?);
    let frag_id = data[6];
    let frag_total = data[7];
    let (dest_len, n) = read_varint(&data[8..])?;
    let dest_len = usize::try_from(dest_len).ok()?;
    if dest_len == 0 || dest_len > MAX_ADDRESS {
        return None;
    }
    let start = 8 + n;
    if data.len() < start + dest_len {
        return None;
    }
    let dest = std::str::from_utf8(&data[start..start + dest_len]).ok()?;
    Some((
        sid,
        pid,
        frag_id,
        frag_total,
        dest,
        &data[start + dest_len..],
    ))
}

pub(crate) type Hy2Packet<'a> = (u32, u16, u8, u8, &'a str, &'a [u8]);

pub(crate) fn send_hy2_datagram(
    conn: &quinn::Connection,
    sid: u32,
    dest: &str,
    payload: &[u8],
    packet_id: &AtomicU32,
) -> io::Result<()> {
    if payload.len() > HY2_MAX_UDP {
        return Err(io::Error::other(format!(
            "hysteria2: udp payload exceeds {HY2_MAX_UDP}"
        )));
    }
    let pid = next_packet_id(packet_id);
    let header_len = 8 + varint_len(dest.len() as u64) + dest.len();
    let mut budget = conn.max_datagram_size().unwrap_or(1197);
    if payload.len() + header_len <= budget {
        let pkt = pack_hy2(sid, pid, 0, 1, dest, payload);
        match conn.send_datagram(pkt.into()) {
            Ok(()) => return Ok(()),
            Err(quinn::SendDatagramError::TooLarge) => {
                budget = budget.saturating_sub(64).max(header_len + 1);
            }
            Err(e) => return Err(io_from_datagram(e)),
        }
    }
    let max_data = budget.saturating_sub(header_len).max(1);
    let chunks = payload.chunks(max_data);
    let count = u8::try_from(chunks.len())
        .map_err(|_| io::Error::other("hysteria2: udp packet needs too many fragments"))?;
    for (i, chunk) in chunks.enumerate() {
        let pkt = pack_hy2(sid, pid, i as u8, count, dest, chunk);
        conn.send_datagram(pkt.into()).map_err(io_from_datagram)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn singleton_ports_use_fixed_port_without_disabling_obfs() {
        for (ports, hopping) in [
            (serde_json::json!(["8443:8443"]), false),
            (serde_json::json!(["8443:8443", "8443:8443"]), false),
            (serde_json::json!(["8443:8444"]), true),
            (serde_json::json!(["8443:8443", "9443:9443"]), true),
        ] {
            let cfg = serde_json::json!({
                "server": "127.0.0.1", "server_port": 443,
                "server_ports": ports, "password": "test",
                "obfs": {"type": "salamander", "password": "obfs-test"},
                "tls": {"enabled": true, "insecure": true}
            });
            let outbound = Hysteria2::build(cfg.as_object().unwrap(), "test").unwrap();
            assert_eq!(outbound.port, 8443);
            assert_eq!(!outbound.server_port_ranges.is_empty(), hopping);
            assert_eq!(
                outbound.obfs_password.as_deref(),
                Some(b"obfs-test".as_slice())
            );
        }
    }

    /// Every Initial of the first flight follows the checked Xray Chrome
    /// profile: a 1250-byte datagram, an 8-byte DCID, a
    /// zero-length SCID and no token. The post-quantum hello spans two of
    /// them and both leave at the full size, as the reference sends them.
    #[tokio::test]
    async fn first_initial_has_chrome_profile_shape() {
        check_first_initial_chrome_profile(false).await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn salamander_first_initial_has_chrome_profile_shape() {
        check_first_initial_chrome_profile(true).await;
    }

    async fn check_first_initial_chrome_profile(salamander: bool) {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = serde_json::json!({
            "server": "127.0.0.1", "server_port": server.local_addr().unwrap().port(),
            "password": "test", "tls": {"enabled": true, "insecure": true}
        });
        if salamander {
            cfg["obfs"] = serde_json::json!({"type": "salamander", "password": "test"});
        }
        let outbound = Arc::new(Hysteria2::build(cfg.as_object().unwrap(), "test").unwrap());
        let dial = tokio::spawn({
            let outbound = Arc::clone(&outbound);
            async move {
                let _ = outbound.dial().await;
            }
        });
        let mut dcids = Vec::new();
        let mut buf = [0u8; 2048];
        for i in 0..2 {
            let n = tokio::time::timeout(Duration::from_secs(5), server.recv(&mut buf))
                .await
                .expect("Initial datagram")
                .unwrap();
            let plain;
            let dg = if salamander {
                assert_eq!(n, 1258, "salt plus the Initial datagram");
                plain = crate::outbound::quic::salamander_open(b"test", &buf[..n]).unwrap();
                &plain
            } else {
                &buf[..n]
            };
            assert_eq!(dg[0] & 0xf0, 0xc0, "long header Initial");
            assert_eq!(&dg[1..5], &[0, 0, 0, 1], "QUIC v1");
            let dcid_len = dg[5] as usize;
            assert_eq!(dcid_len, 8, "DCID length");
            dcids.push(dg[6..6 + dcid_len].to_vec());
            assert_eq!(dg[6 + dcid_len], 0, "zero-length SCID");
            assert_eq!(dg[7 + dcid_len], 0, "no token");
            assert_eq!(dg.len(), 1250, "Initial datagram {i} size");
        }
        assert_eq!(dcids[0], dcids[1], "one connection");
        dial.abort();
    }

    /// Brutal runs only when the config names an upload rate, as the
    /// reference does: `up_mbps` becomes its byte rate and nothing else
    /// changes the controller.
    #[test]
    fn brutal_follows_the_configured_upload_rate() {
        let build = |extra: Value| {
            let mut cfg = serde_json::json!({
                "server": "127.0.0.1", "server_port": 443, "password": "p",
                "tls": {"enabled": true, "insecure": true}
            });
            for (key, value) in extra.as_object().expect("an object") {
                cfg[key] = value.clone();
            }
            Hysteria2::build(cfg.as_object().unwrap(), "test").unwrap()
        };
        assert_eq!(
            build(serde_json::json!({})).congestion(),
            crate::outbound::quic::CongestionKind::Bbr,
            "no rate, no brutal"
        );
        assert_eq!(
            build(serde_json::json!({"down_mbps": 100})).congestion(),
            crate::outbound::quic::CongestionKind::Bbr,
            "a download rate is the server's business"
        );
        // 50 Mbps is 6_250_000 bytes a second, and the controller takes bytes
        assert_eq!(
            build(serde_json::json!({"up_mbps": 50})).congestion(),
            crate::outbound::quic::CongestionKind::Brutal(6_250_000)
        );
        // `Hysteria-CC-RX` carries the download rate the server paces by, in
        // bytes a second as the protocol asks: 8 Mbps is 1_000_000
        assert_eq!(
            build(serde_json::json!({"down_mbps": 8})).receive_bps,
            1_000_000
        );
    }

    #[test]
    fn server_ports_without_server_port() {
        let build = |ports: Value| {
            let cfg = serde_json::json!({
                "server": "127.0.0.1", "server_ports": ports, "password": "test",
                "tls": {"enabled": true, "insecure": true}
            });
            Hysteria2::build(cfg.as_object().unwrap(), "test")
        };
        let out = build(serde_json::json!("20000:30000")).unwrap();
        assert_eq!(out.port, 20000);
        assert_eq!(out.server_port_ranges, vec![(20000, 30000)]);
        let out = build(serde_json::json!(["20000:20010", "30000:30010"])).unwrap();
        assert_eq!(out.port, 20000);
        assert_eq!(out.server_port_ranges.len(), 2);
        // a single port needs no hopping
        let out = build(serde_json::json!(["8443:8443"])).unwrap();
        assert_eq!(out.port, 8443);
        assert!(out.server_port_ranges.is_empty());
        // nothing usable: the port is still required
        for ports in [serde_json::json!([]), serde_json::json!(["30000:20000"])] {
            let err = build(ports).err().expect("must fail").to_string();
            assert!(err.contains("missing server_port"), "{err}");
        }
    }

    #[test]
    fn hy2_packet_roundtrip() {
        let packed = pack_hy2(7, 9, 0, 1, "example.com:443", b"payload");
        let parsed = parse_hy2_packet(&packed).expect("parse");
        assert_eq!(parsed.0, 7);
        assert_eq!(parsed.1, 9);
        assert_eq!(parsed.2, 0);
        assert_eq!(parsed.3, 1);
        assert_eq!(parsed.4, "example.com:443");
        assert_eq!(parsed.5, b"payload");
    }

    #[test]
    fn hy2_packet_parse_rejects_short() {
        assert!(parse_hy2_packet(&[0, 0, 0]).is_none());
        assert!(parse_hy2_packet(b"").is_none());
    }

    #[test]
    fn go_bool_parse() {
        assert!(go_parse_bool("true"));
        assert!(go_parse_bool("1"));
        assert!(!go_parse_bool("false"));
        assert!(!go_parse_bool(""));
    }

    #[test]
    fn packet_id_cycles_like_reference() {
        let c = AtomicU32::new(0);
        assert_eq!(next_packet_id(&c), 1);
        assert_eq!(next_packet_id(&c), 2);
        c.store(65_534, Ordering::Relaxed);
        assert_eq!(next_packet_id(&c), 0);
    }

    const CERT_PEM: &str = include_str!("../../../../tests/golden/certs/localhost.crt");
    const KEY_PEM: &str = include_str!("../../../../tests/golden/certs/localhost.key");

    async fn test_client_config(listen: &str, salamander: bool) -> Value {
        let router = crate::route::Router::new(
            &serde_json::json!({"outbounds": [{"type": "direct", "tag": "direct"}]}),
        )
        .expect("router");
        let mut cfg = serde_json::json!({
            "type": "hysteria2", "tag": "hy2-in", "listen": listen, "listen_port": 0,
            "users": [{"name": "u", "password": "udp-pass"}],
            "tls": {"enabled": true, "certificate": CERT_PEM, "key": KEY_PEM}
        });
        if salamander {
            cfg["obfs"] = serde_json::json!({"type":"salamander","password":"obfs-fixture"});
        }
        let server = crate::inbound::hysteria2::Hysteria2::bind(&cfg, router)
            .await
            .expect("bind hy2 inbound");
        let port = server.local_addr().expect("server addr").port();
        tokio::spawn(server.serve());
        serde_json::json!({
            "type": "hysteria2", "tag": "hy2-out", "server": listen,
            "server_port": port, "password": "udp-pass",
            "obfs": cfg["obfs"],
            "tls": {"enabled": true, "insecure": true, "server_name": "localhost"}
        })
    }

    async fn start_test_client() -> Hysteria2 {
        let cfg = test_client_config("127.0.0.1", false).await;
        Hysteria2::build(cfg.as_object().unwrap(), "out").unwrap()
    }

    async fn udp_echo() -> std::net::SocketAddr {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind udp echo");
        let echo_addr = echo.local_addr().expect("echo addr");
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            while let Ok((n, from)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], from).await;
            }
        });
        echo_addr
    }

    async fn udp_test_pair() -> (Hysteria2, std::net::SocketAddr) {
        (start_test_client().await, udp_echo().await)
    }

    #[tokio::test]
    async fn dial_falls_back_to_the_second_dns_address() {
        check_fallback("::1").await;
    }

    #[tokio::test]
    async fn dial_falls_back_within_ipv4_probe_budget() {
        check_fallback("127.0.0.2").await;
    }

    async fn check_fallback(first: &str) {
        use serde_json::json;
        use tokio::net::UdpSocket;

        let mut config = test_client_config("127.0.0.1", false).await;
        let port = config["server_port"].as_u64().unwrap() as u16;
        // The preferred address receives UDP but never answers QUIC.
        let preferred = UdpSocket::bind((first, port)).await.unwrap();
        config["server"] = json!("hy2-fixture.test");
        config["tls"]["certificate"] = json!(CERT_PEM);
        config["tls"]["insecure"] = json!(false);
        let root = json!({
            "dns": {"strategy": "prefer_ipv6", "servers": [{
                "type": "hosts", "tag": "fixture", "path": [],
                "predefined": {"hy2-fixture.test": [first, "127.0.0.1"]}
            }]},
            "outbounds": [config],
            "route": {"final": "hy2-out"}
        });
        let instance = crate::start(&root).await.unwrap();
        let router = instance.router();
        let echo = Target::Ip(udp_echo().await);
        tokio::time::timeout(Duration::from_secs(2), async {
            let socket = router
                .connect_udp_index(router.default_index(), &echo)
                .await
                .unwrap();
            socket.send(b"dns address fallback").await.unwrap();
            let mut answer = [0; 64];
            let len = socket.recv(&mut answer).await.unwrap();
            assert_eq!(&answer[..len], b"dns address fallback");
            let mut initial = [0; 2048];
            assert!(preferred.recv(&mut initial).await.unwrap() >= 1200);
        })
        .await
        .expect("fallback via IPv4");
        instance.shutdown();
    }

    #[tokio::test]
    async fn hot_reload_keeps_compatible_hy2_tcp_and_udp_sessions() {
        use crate::route::{Outbound, Router};
        use serde_json::json;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, UdpSocket};

        async fn session(router: &Router) -> std::sync::Weak<Hy2Shared> {
            let inner = router.inner();
            let index = inner.index_of("hy2-out").unwrap();
            let Outbound::Hysteria2(outbound) = &inner.outbounds[index] else {
                panic!("expected HY2 outbound");
            };
            let pool = outbound.transport_pool().sessions.lock().await;
            assert_eq!(pool.len(), 1);
            Arc::downgrade(&pool[0])
        }

        async fn echo_tcp(stream: &mut AnyStream, payload: &[u8]) {
            stream.write_all(payload).await.unwrap();
            let mut answer = vec![0; payload.len()];
            stream.read_exact(&mut answer).await.unwrap();
            assert_eq!(&answer, payload);
        }

        async fn echo_udp(socket: &UdpSocket, payload: &[u8]) {
            socket.send(payload).await.unwrap();
            let mut answer = [0; 64];
            let len = socket.recv(&mut answer).await.unwrap();
            assert_eq!(&answer[..len], payload);
        }

        // IPv6 Salamander uses the relay even on Linux, where IPv4 can use
        // a native obfuscating socket.
        for (listen, salamander) in [("127.0.0.1", false), ("127.0.0.1", true), ("::1", true)] {
            tokio::time::timeout(Duration::from_secs(12), async {
                let mut config = test_client_config(listen, salamander).await;
                config["tls"]["certificate"] = json!(CERT_PEM);
                config["tls"]["insecure"] = json!(false);
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let tcp_target = Target::Ip(listener.local_addr().unwrap());
                let echo = tokio::spawn(async move {
                    while let Ok((stream, _)) = listener.accept().await {
                        tokio::spawn(async move {
                            let (mut read, mut write) = stream.into_split();
                            let _ = tokio::io::copy(&mut read, &mut write).await;
                        });
                    }
                });
                let udp_target = Target::Ip(udp_echo().await);
                let mut root = json!({"outbounds":[config],"route":{"final":"hy2-out"}});
                if !salamander {
                    root["outbounds"][0]["server"] = json!("hy2.loopback.test");
                    root["dns"] = json!({"servers":[{"type":"hosts","tag":"fixture","path":[],
                        "predefined":{"hy2.loopback.test":"127.0.0.1"}}]});
                }
                let mut instance = crate::start(&root).await.unwrap();
                let router = instance.router();
                let mut tcp = router
                    .connect(&tcp_target)
                    .await
                    .unwrap()
                    .into_plain()
                    .unwrap();
                let udp = router
                    .connect_udp_index(router.default_index(), &udp_target)
                    .await
                    .unwrap();
                echo_tcp(&mut tcp, b"before reload").await;
                echo_udp(&udp, b"before reload").await;
                let original = session(&router).await;

                if !salamander {
                    // The staged download uses the candidate HY2 transport,
                    // then fails, so the active pool must have stayed private.
                    let reject = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let address = reject.local_addr().unwrap();
                    let reject = tokio::spawn(async move {
                        let (mut stream, _) = reject.accept().await.unwrap();
                        stream
                            .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await
                            .unwrap();
                    });
                    let mut failed = root.clone();
                    failed["route"]["rule_set"] = json!([{"type":"remote","tag":"unavailable",
                        "format":"source","download_detour":"hy2-out","url":format!("http://{address}/rules")}]);
                    assert!(instance.reload_in_place(&failed).await.is_err());
                    reject.await.unwrap();
                    assert!(original.ptr_eq(&session(&router).await));
                    echo_udp(&udp, b"after rollback").await;
                }

                let mut next = root.clone();
                next["outbounds"]
                    .as_array_mut()
                    .unwrap()
                    .insert(0, json!({"type":"direct","tag":"unused"}));
                instance.reload_in_place(&next).await.unwrap();
                echo_tcp(&mut tcp, b"same stream").await;
                echo_udp(&udp, b"same datagram flow").await;
                assert!(original.ptr_eq(&session(&router).await));
                // TCP and UDP were both leasing the connection. Release one
                // before testing reuse below the pool expansion threshold.
                drop(tcp);
                let mut fresh = router
                    .connect(&tcp_target)
                    .await
                    .unwrap()
                    .into_plain()
                    .unwrap();
                echo_tcp(&mut fresh, b"new stream").await;
                assert!(original.ptr_eq(&session(&router).await), "reload redialled QUIC");

                next["outbounds"][1]["connect_timeout"] = json!("4s");
                instance.reload_in_place(&next).await.unwrap();
                let mut fresh = router
                    .connect(&tcp_target)
                    .await
                    .unwrap()
                    .into_plain()
                    .unwrap();
                echo_tcp(&mut fresh, b"replacement stream").await;
                assert!(
                    !original.ptr_eq(&session(&router).await),
                    "changed settings reused a pool"
                );
                drop(router);
                instance.shutdown_wait().await;
                echo.abort();
            })
            .await
            .unwrap_or_else(|_| panic!("HY2 hot reload timed out ({listen}, Salamander {salamander})"));
        }
    }

    #[tokio::test]
    async fn hot_reload_checks_hy2_resolver_and_dial_dependencies() {
        use crate::route::{Outbound, Router};
        use serde_json::json;

        fn pool(router: &Router) -> Arc<Hy2Pool> {
            let inner = router.inner();
            let index = inner.index_of("hy2-out").unwrap();
            let Outbound::Hysteria2(outbound) = &inner.outbounds[index] else {
                panic!("expected HY2 outbound");
            };
            Arc::clone(outbound.transport_pool())
        }

        let root = json!({
            "dns": {"servers":[{"type":"udp","tag":"dns","server":"192.0.2.53"},
                {"type":"udp","tag":"another-dns","server":"192.0.2.55"}]},
            "route": {"final":"direct","default_domain_resolver":"dns"},
            "outbounds": [
                {"type":"direct","tag":"direct"},
                {"type":"direct","tag":"other"},
                {"type":"hysteria2","tag":"hy2-out","server":"node.test","server_port":443,
                    "password":"fixture","tls":{"enabled":true,"server_name":"node.test"}}
            ]
        });
        let mut instance = crate::start(&root).await.unwrap();
        let router = instance.router();
        let same_policy = pool(&router);
        let mut next = root.clone();
        next["route"]["rules"] = json!([{"domain":["test.invalid"],"outbound":"other"}]);
        instance.reload_in_place(&next).await.unwrap();
        assert!(Arc::ptr_eq(&same_policy, &pool(&router)));
        instance.shutdown_wait().await;

        for (pointer, value) in [
            ("/dns/servers/0/server", json!("192.0.2.54")),
            ("/route/final", json!("other")),
            ("/route/default_domain_resolver", json!("another-dns")),
            ("/outbounds/2/password", json!("changed-fixture")),
        ] {
            let mut instance = crate::start(&root).await.unwrap();
            let router = instance.router();
            let before = pool(&router);
            let mut next = root.clone();
            *next.pointer_mut(pointer).unwrap() = value;
            instance.reload_in_place(&next).await.unwrap();
            assert!(
                !Arc::ptr_eq(&before, &pool(&router)),
                "did not invalidate {pointer}"
            );
            instance.shutdown_wait().await;
        }

        let mut instance = crate::start(&root).await.unwrap();
        let router = instance.router();
        let before = pool(&router);
        let mut next = root.clone();
        next["route"]["default_mark"] = json!(7);
        instance.reload_in_place(&next).await.unwrap();
        assert!(!Arc::ptr_eq(&before, &pool(&router)));
        instance.shutdown_wait().await;

        let mut explicit = root.clone();
        explicit["dns"]["servers"][0]["detour"] = json!("direct");
        let mut instance = crate::start(&explicit).await.unwrap();
        let router = instance.router();
        let before = pool(&router);
        explicit["outbounds"][0]["routing_mark"] = json!(13);
        instance.reload_in_place(&explicit).await.unwrap();
        assert!(
            !Arc::ptr_eq(&before, &pool(&router)),
            "changed DNS detour was reused"
        );
        instance.shutdown_wait().await;

        let mut detour = root.clone();
        detour["outbounds"][2]["detour"] = json!("direct");
        let mut trust = root.clone();
        trust["outbounds"][2]["tls"]["certificate_path"] = json!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/golden/certs/localhost.crt"
        ));
        assert!(crate::start(&detour).await.is_err());
        {
            let config = trust;
            let mut instance = crate::start(&config).await.unwrap();
            let router = instance.router();
            let before = pool(&router);
            instance.reload_in_place(&config).await.unwrap();
            assert!(!Arc::ptr_eq(&before, &pool(&router)));
            instance.shutdown_wait().await;
        }

        let standalone = Router::new(&root).unwrap();
        let before = pool(&standalone);
        standalone.reload(&root).await.unwrap();
        assert!(!Arc::ptr_eq(&before, &pool(&standalone)));
    }

    #[tokio::test]
    async fn udp_replies_stay_in_their_quic_sessions() {
        let (out, echo) = udp_test_pair().await;
        let target = Target::Ip(echo);
        let first = out.connect_udp(&target).await.expect("first UDP session");
        let second = out.connect_udp(&target).await.expect("second UDP session");
        let connection = {
            let pool = out.transport_pool().sessions.lock().await;
            assert_eq!(pool.len(), 1, "both sessions must share one connection");
            assert_eq!(pool[0].sessions.lock().unwrap().len(), 2);
            pool[0].conn.clone()
        };

        for (socket, payload) in [(&first, b"first"), (&second, b"other")] {
            socket.send(payload).await.expect("send datagram");
        }
        async fn expect_reply(socket: &tokio::net::UdpSocket, payload: &[u8]) {
            let mut buf = [0; 64];
            let size = tokio::time::timeout(Duration::from_secs(2), socket.recv(&mut buf))
                .await
                .expect("UDP session did not receive its reply")
                .expect("UDP receive");
            assert_eq!(&buf[..size], payload);
        }
        expect_reply(&first, b"first").await;
        expect_reply(&second, b"other").await;

        // Packet IDs are per session. Both sessions use the same ID while
        // the server has unfinished fragments for both.
        let dest = echo.to_string();
        for (session, fragment, payload) in [
            (0, 0, &b"first-"[..]),
            (1, 0, &b"other-"[..]),
            (0, 1, &b"payload"[..]),
            (1, 1, &b"message"[..]),
        ] {
            connection
                .send_datagram(pack_hy2(session, 7, fragment, 2, &dest, payload).into())
                .expect("send fragment");
        }
        expect_reply(&first, b"first-payload").await;
        expect_reply(&second, b"other-message").await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn failed_pool_expansion_does_not_block_tcp_or_udp() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut out = start_test_client().await;
        let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = Target::Ip(echo.local_addr().unwrap());
        let udp_target = Target::Ip(udp_echo().await);
        tokio::spawn(async move {
            while let Ok((socket, _)) = echo.accept().await {
                let (mut read, mut write) = socket.into_split();
                tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                });
            }
        });

        let mut buf = [0; 8];
        let mut streams = Vec::new();
        for payload in [b"first", b"other"] {
            let mut stream = tokio::time::timeout(Duration::from_secs(5), out.connect(&target))
                .await
                .expect("existing stream connect timeout")
                .expect("existing stream");
            stream.write_all(payload).await.expect("send");
            let received = &mut buf[..payload.len()];
            tokio::time::timeout(Duration::from_secs(5), stream.read_exact(received))
                .await
                .expect("existing stream echo timeout")
                .expect("read echo");
            assert_eq!(&buf[..payload.len()], payload);
            streams.push(stream);
        }
        {
            let pool = out.transport_pool().sessions.lock().await;
            assert_eq!(pool.len(), 1);
            assert_eq!(
                pool[0].leases.load(Ordering::Relaxed),
                POOL_STREAMS_PER_CONN
            );
        }

        // Reserve the port so only new dials fail. The established QUIC
        // connection still talks to the original server and can carry a new stream.
        let unanswered = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        out.port = unanswered.local_addr().unwrap().port();
        out.connect_timeout = Duration::from_secs(2);
        let expansion = out.connect(&target);
        tokio::pin!(expansion);
        tokio::select! {
            _ = &mut expansion => panic!("expansion returned before sending a fresh dial"),
            packet = tokio::time::timeout(Duration::from_secs(1), unanswered.recv_from(&mut buf)) => {
                packet.expect("pool expansion did not attempt a fresh dial")
                    .expect("receive fresh dial");
            }
        }

        // Keep both leases active. Even at the expansion threshold, a second
        // request can open a stream on the established connection immediately.
        let concurrent = async {
            let mut stream = out.connect(&target).await.expect("reuse busy connection");
            stream.write_all(b"parallel").await.expect("send");
            stream.read_exact(&mut buf).await.expect("read echo");
            assert_eq!(&buf, b"parallel");

            let socket = out.connect_udp(&udp_target).await.expect("reuse for UDP");
            socket.send(b"datagram").await.expect("send datagram");
            let received = socket.recv(&mut buf).await.expect("receive datagram");
            assert_eq!(&buf[..received], b"datagram");
        };
        tokio::select! {
            biased;
            _ = &mut expansion => panic!("pool expansion blocked a concurrent stream"),
            result = tokio::time::timeout(Duration::from_secs(1), concurrent) => {
                result.expect("concurrent stream waited for pool expansion");
            }
        }

        let mut stream = tokio::time::timeout(Duration::from_secs(5), expansion)
            .await
            .expect("fallback stream connect timeout")
            .expect("reuse open connection");
        stream.write_all(b"fallback").await.expect("send");
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut buf))
            .await
            .expect("fallback stream echo timeout")
            .expect("read echo");
        assert_eq!(&buf, b"fallback");
        drop(streams);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn udp_sessions_release_tasks_after_idle_timeout() {
        let (out, echo) = udp_test_pair().await;
        let mut socks = Vec::new();
        for _ in 0..32 {
            let sock = crate::outbound::packet::UDP_BRIDGE_POLICY
                .scope(
                    crate::outbound::packet::UdpBridgePolicy {
                        timeout: Duration::from_millis(300),
                        flow_close: None,
                    },
                    out.connect_udp(&Target::Ip(echo)),
                )
                .await
                .expect("udp session");
            sock.send(b"ping").await.expect("udp send");
            socks.push(sock);
        }
        // the flows close; their sessions must end after the flow's idle timeout
        drop(socks);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            let pool = out.transport_pool().sessions.lock().await.clone();
            let sessions: usize = pool.iter().map(|s| s.sessions.lock().unwrap().len()).sum();
            let handles: usize = pool.iter().map(|s| s.handles.lock().unwrap().len()).sum();
            if sessions == 0 && handles == 0 {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "{sessions} sessions and {handles} task handles left after the flows closed"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn udp_fragmented_datagram_does_not_end_session() {
        let (out, echo) = udp_test_pair().await;
        let sock = out.connect_udp(&Target::Ip(echo)).await.expect("udp");
        let mut buf = [0u8; 8192];
        sock.send(b"before").await.expect("send");
        let n = tokio::time::timeout(Duration::from_secs(5), sock.recv(&mut buf))
            .await
            .expect("echo before")
            .expect("recv");
        assert_eq!(&buf[..n], b"before");
        let fragmented = [7u8; 5000];
        sock.send(&fragmented).await.expect("send fragmented");
        let n = tokio::time::timeout(Duration::from_secs(5), sock.recv(&mut buf))
            .await
            .expect("echo fragmented")
            .expect("recv");
        assert_eq!(&buf[..n], &fragmented);
        sock.send(b"after").await.expect("send");
        let n = tokio::time::timeout(Duration::from_secs(5), sock.recv(&mut buf))
            .await
            .expect("the session must survive a fragmented datagram")
            .expect("recv");
        assert_eq!(&buf[..n], b"after");
    }
}
