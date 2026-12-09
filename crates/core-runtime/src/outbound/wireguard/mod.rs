//! WireGuard endpoint outbound — initiator-only datapath.
//!
//! One stack task per endpoint owns a `smoltcp` interface over a virtual
//! device; TCP goes through smoltcp, UDP is wrapped into IPv4 packets
//! directly. Handshake/crypto lives in [`noise`]; timers and the transport
//! session follow <https://www.wireguard.com/protocol/> (initiator side).

pub mod awg;
pub(crate) mod awg_masque;
pub(crate) mod awg_quic;
mod direct_upload;
mod handoff;
pub mod noise;
mod reserved;
mod rx_batch;
#[cfg(test)]
mod session_tests;
mod tcp_window;
mod tx_pipeline;

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use serde_json::{Map, Value};
use smoltcp::iface::{Config as IfaceConfig, Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::phy::{
    ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken as PhyRxToken,
    TxToken as PhyTxToken,
};
use smoltcp::socket::tcp::State as TcpState;
use smoltcp::socket::tcp::{
    RecvError as TcpRecvError, Socket as TcpSock, SocketBuffer as TcpBuffer,
};
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address, Ipv6Address};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot};

use crate::inbound::udp::DEFAULT_UDP_TIMEOUT;
use crate::inbound::{AnyStream, Target};
use crate::logging;
use crate::outbound::quic::udp_loopback_pair;
use crate::outbound::urltest::parse_duration;
use crate::util::decode_base64_std;

const REKEY_TIMEOUT: Duration = Duration::from_secs(5);
const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);
const REKEY_ATTEMPT_TIME: Duration = Duration::from_secs(90);
const REKEY_ATTEMPT_COUNT: u32 = 20;
const COOKIE_TTL: Duration = Duration::from_secs(120);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const RESOLVE_RETRY: Duration = Duration::from_secs(30);

const DEFAULT_MTU: usize = 1408;
const DEFAULT_PORT: u16 = 51820;
const EPHEMERAL_BASE: u16 = 49152;

const SCRATCH_BUF: usize = 16_384;
const CALLER_BUF: usize = 65_536;
const CMD_QUEUE: usize = 256;
const REPLY_QUEUE: usize = 64;
const PENDING_MAX: usize = 512;
const EGRESS_BUF_MAX: usize = 1 << 20;
const MAX_DATAGRAM: usize = 65_535;

/// Endpoint fields accepted by check but not honored by the runtime.
const IGNORED_FIELDS: &[&str] = &[
    "udp_mapping",
    "udp_filtering",
    "udp_nat_max",
    "workers",
    "network_strategy",
    "bind_interface",
    "inet4_bind_address",
    "inet6_bind_address",
    "netns",
    "protect_path",
];

fn jitter() -> Duration {
    let mut b = [0u8; 2];
    let _ = getrandom::fill(&mut b);
    Duration::from_millis(u16::from_le_bytes(b) as u64 % 333)
}

fn b64_key(value: &str, at: &str) -> anyhow::Result<[u8; 32]> {
    let raw = decode_base64_std(value).map_err(|e| anyhow::anyhow!("{at}: decode key: {e}"))?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|v: Vec<u8>| anyhow::anyhow!("{at}: key must be 32 bytes, got {}", v.len()))?;
    Ok(arr)
}

/// Persistent keepalive as an inclusive seconds range (`N`, `N-M`); AWG 3.x
/// re-picks from the range every time the timer arms.
fn parse_keepalive(value: Option<&Value>, at: &str) -> anyhow::Result<Option<(u32, u32)>> {
    let parse_part = |part: &str| -> anyhow::Result<u32> {
        part.trim()
            .parse::<u32>()
            .map_err(|_| anyhow::anyhow!("{at}: invalid persistent_keepalive_interval {part:?}"))
    };
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => {
            let secs = n.as_u64().unwrap_or(0);
            Ok((secs > 0).then_some((secs as u32, secs as u32)))
        }
        Some(Value::String(s)) => {
            let s = s.trim();
            if s.is_empty() {
                return Ok(None);
            }
            let (lo, hi) = match s.split_once('-') {
                Some((a, b)) => (parse_part(a)?, parse_part(b)?),
                None => match parse_part(s) {
                    Ok(v) => (v, v),
                    // Go duration string ("45s"), accepted by the lx.8 option
                    Err(_) => {
                        let d = parse_duration(value, Duration::ZERO, at)?;
                        let v = d.as_secs() as u32;
                        (v, v)
                    }
                },
            };
            let (lo, hi) = (lo.min(hi), lo.max(hi));
            Ok((lo > 0).then_some((lo, hi)))
        }
        Some(_) => anyhow::bail!("{at}: invalid persistent_keepalive_interval"),
    }
}

#[derive(Clone, Debug)]
struct PeerConfig {
    host: String,
    port: u16,
    public_key: [u8; 32],
    pre_shared_key: Option<[u8; 32]>,
    allowed_ips_v4: Vec<(u32, u8)>,
    allowed_ips_v6: Vec<(u128, u8)>,
    keepalive: Option<(u32, u32)>,
    reserved: [u8; 3],
}

#[derive(Clone, Debug)]
struct WgConfig {
    tag: String,
    routing_mark: Option<u32>,
    private_key: [u8; 32],
    public_key: [u8; 32],
    listen_port: u16,
    mtu: usize,
    local_cidrs: Vec<IpCidr>,
    local_addr_v4: Option<Ipv4Addr>,
    local_addr_v6: Option<Ipv6Addr>,
    peers: Vec<PeerConfig>,
    udp_timeout: Duration,
    /// AmneziaWG obfuscation; `None` for a plain WireGuard endpoint.
    awg: Option<awg::SharedParams>,
}

/// `UdpOpen` completion: local port + reply stream.
type UdpReply = oneshot::Sender<Result<(u16, mpsc::Receiver<Vec<u8>>), String>>;

enum Cmd {
    TcpConnect {
        id: u32,
        dst: SocketAddr,
        to_caller: mpsc::Sender<Vec<u8>>,
        stalled: Arc<AtomicBool>,
        resp: oneshot::Sender<Result<(), String>>,
    },
    TcpData {
        id: u32,
        bytes: Vec<u8>,
        consumed: oneshot::Sender<()>,
    },
    TcpClose {
        id: u32,
    },
    UdpOpen {
        target: SocketAddr,
        resp: UdpReply,
    },
    UdpSend {
        port: u16,
        bytes: Vec<u8>,
    },
    UdpClose {
        port: u16,
    },
}

#[derive(Debug)]
struct WgShared {
    threaded_upload: bool,
    cmd_tx: mpsc::Sender<Cmd>,
    receive_feedback: Option<Arc<AtomicBool>>,
    next_id: AtomicU32,
    /// wakes the stack task when a stalled connection's caller made room
    wake: Arc<tokio::sync::Notify>,
}

#[derive(Debug)]
struct WgTask {
    shared: Arc<WgShared>,
    stop: Option<oneshot::Sender<()>>,
    stopped: oneshot::Receiver<()>,
}

pub(crate) struct PreparedWireGuardSockets {
    ipv4: socket2::Socket,
    ipv6: Option<socket2::Socket>,
}

#[derive(Debug, Default)]
struct WgRuntime {
    task: Option<WgTask>,
    suspended: bool,
}

/// WireGuard endpoint outbound (see module docs).
#[derive(Debug)]
pub struct WireGuard {
    cfg: WgConfig,
    runtime: AsyncMutex<WgRuntime>,
}

impl WireGuard {
    pub fn build(obj: &Map<String, Value>, at: &str) -> anyhow::Result<Self> {
        if obj.get("system").and_then(Value::as_bool) == Some(true) {
            anyhow::bail!("{at}: system wireguard is not implemented yet");
        }
        let awg = awg::AwgParams::from_obj(obj, at)?.map(Arc::new);
        let routing_mark = match obj.get("routing_mark").filter(|v| !v.is_null()) {
            None => None,
            Some(value) => Some(
                core_config::validate::parse_outbound_routing_mark(value).ok_or_else(|| {
                    anyhow::anyhow!("{at}.routing_mark: expected an unsigned 32-bit integer")
                })?,
            ),
        };
        for f in IGNORED_FIELDS {
            if obj.get(*f).is_some_and(|v| !v.is_null()) {
                logging::warn(format_args!(
                    "wireguard endpoint {at}: {f} is not implemented yet (ignored)"
                ));
            }
        }

        let raw_priv = obj
            .get("private_key")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("{at}: missing private key"))?;
        let private_key = b64_key(raw_priv, at)?;
        let public_key =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(private_key))
                .to_bytes();

        let listen_port = obj
            .get("listen_port")
            .and_then(Value::as_u64)
            .map(|v| v as u16)
            .unwrap_or(0);
        let mtu = obj
            .get("mtu")
            .and_then(Value::as_u64)
            .map(|v| v as usize)
            .filter(|v| *v > 0)
            .unwrap_or(DEFAULT_MTU);

        let mut local_cidrs = Vec::new();
        if let Some(Value::Array(list)) = obj.get("address") {
            for (i, entry) in list.iter().enumerate() {
                let raw = entry
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("{at}.address[{i}]: must be a string"))?;
                if let Ok(cidr) = raw.parse::<IpCidr>() {
                    local_cidrs.push(cidr);
                } else if let Ok(ip) = raw.parse::<Ipv4Addr>() {
                    local_cidrs.push(IpCidr::new(IpAddress::from(ip), 32));
                } else if let Ok(ip) = raw.parse::<Ipv6Addr>() {
                    local_cidrs.push(IpCidr::new(IpAddress::from(ip), 128));
                } else {
                    anyhow::bail!("{at}.address[{i}]: invalid address {raw:?}");
                }
            }
        }
        let mut local_addr_v4 = None;
        let mut local_addr_v6 = None;
        for c in &local_cidrs {
            match c.address() {
                IpAddress::Ipv4(ip) => {
                    if local_addr_v4.is_none() {
                        local_addr_v4 = Some(ip);
                    }
                }
                IpAddress::Ipv6(ip) => {
                    if local_addr_v6.is_none() {
                        local_addr_v6 = Some(ip);
                    }
                }
            }
        }
        if local_addr_v4.is_none() && local_addr_v6.is_none() {
            anyhow::bail!("{at}: missing ip address");
        }

        let mut peers = Vec::new();
        if let Some(value) = obj.get("peers")
            && !matches!(value, Value::Null | Value::Object(_))
        {
            let list = value
                .as_array()
                .ok_or_else(|| anyhow::anyhow!("{at}.peers: must be an array"))?;
            for (j, entry) in list.iter().enumerate() {
                if entry.is_null()
                    || entry.as_str().is_some_and(str::is_empty)
                    || entry.as_f64() == Some(0.0)
                {
                    continue;
                }
                let peer_at = format!("{at}.peers[{j}]");
                let peer = entry
                    .as_object()
                    .ok_or_else(|| anyhow::anyhow!("{peer_at}: must be an object"))?;
                let host = peer
                    .get("address")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let port = peer
                    .get("port")
                    .and_then(Value::as_u64)
                    .map(|v| v as u16)
                    .unwrap_or(DEFAULT_PORT);
                let raw_pub = peer
                    .get("public_key")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| anyhow::anyhow!("{peer_at}: missing public key"))?;
                let public_key = b64_key(raw_pub, &peer_at)?;
                let pre_shared_key = match peer.get("pre_shared_key") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(s)) if s.is_empty() => None,
                    Some(Value::String(s)) => Some(b64_key(s, &peer_at)?),
                    Some(_) => anyhow::bail!("{peer_at}.pre_shared_key: must be a string"),
                };
                let mut allowed_ips_v4 = Vec::new();
                let mut allowed_ips_v6 = Vec::new();
                if let Some(Value::Array(list)) = peer.get("allowed_ips") {
                    for (k, entry) in list.iter().enumerate() {
                        let raw = entry.as_str().ok_or_else(|| {
                            anyhow::anyhow!("{peer_at}.allowed_ips[{k}]: must be a string")
                        })?;
                        if let Ok(cidr) = raw.parse::<IpCidr>() {
                            match cidr.address() {
                                IpAddress::Ipv4(ip) => {
                                    let net = u32::from(ip);
                                    let bits = cidr.prefix_len();
                                    let net = if bits == 0 {
                                        0
                                    } else {
                                        net & (u32::MAX << (32 - bits))
                                    };
                                    allowed_ips_v4.push((net, bits));
                                }
                                IpAddress::Ipv6(ip) => {
                                    let net = u128::from(ip);
                                    let bits = cidr.prefix_len();
                                    let net = if bits == 0 {
                                        0
                                    } else {
                                        net & (u128::MAX << (128 - bits))
                                    };
                                    allowed_ips_v6.push((net, bits));
                                }
                            }
                        } else if let Ok(ip) = raw.parse::<Ipv4Addr>() {
                            allowed_ips_v4.push((u32::from(ip), 32));
                        } else if let Ok(ip) = raw.parse::<Ipv6Addr>() {
                            allowed_ips_v6.push((u128::from(ip), 128));
                        } else {
                            anyhow::bail!("{peer_at}.allowed_ips[{k}]: invalid prefix {raw:?}");
                        }
                    }
                }
                if allowed_ips_v4.is_empty() && allowed_ips_v6.is_empty() {
                    anyhow::bail!("{peer_at}: missing allowed ips");
                }
                let keepalive = parse_keepalive(
                    peer.get("persistent_keepalive_interval"),
                    &format!("{peer_at}.persistent_keepalive_interval"),
                )?;
                let reserved = core_config::wireguard::parse_reserved(
                    peer.get("reserved").unwrap_or(&Value::Null),
                )
                .map_err(|e| anyhow::anyhow!("{peer_at}: {e}"))?;
                if awg.is_some() && reserved != [0; 3] {
                    anyhow::bail!(
                        "{peer_at}: nonzero reserved cannot be combined with AmneziaWG obfuscation"
                    );
                }
                peers.push(PeerConfig {
                    host,
                    port,
                    public_key,
                    pre_shared_key,
                    allowed_ips_v4,
                    allowed_ips_v6,
                    keepalive,
                    reserved,
                });
            }
        }

        let udp_timeout = parse_duration(obj.get("udp_timeout"), DEFAULT_UDP_TIMEOUT, at)?;

        Ok(Self {
            cfg: WgConfig {
                tag: at.to_string(),
                routing_mark,
                private_key,
                public_key,
                listen_port,
                mtu,
                local_cidrs,
                local_addr_v4,
                local_addr_v6,
                peers,
                udp_timeout,
                awg,
            },
            runtime: AsyncMutex::default(),
        })
    }

    async fn shared(&self) -> io::Result<Arc<WgShared>> {
        let mut runtime = self.runtime.lock().await;
        self.start_locked(&mut runtime, None)
    }

    /// Configure unbound sockets before handing over a fixed port.
    pub(crate) fn prepare_listener_sockets(&self) -> io::Result<PreparedWireGuardSockets> {
        let ipv4 = configure_network_udp(false, self.cfg.routing_mark)
            .map_err(|error| self.listen_error(error))?;
        let ipv6 = match configure_network_udp(true, self.cfg.routing_mark) {
            Ok(socket) => Some(socket),
            Err(error) if network_family_unavailable(&error) => None,
            Err(error) => return Err(error),
        };
        Ok(PreparedWireGuardSockets { ipv4, ipv6 })
    }

    fn listen_error(&self, error: io::Error) -> io::Error {
        io::Error::new(
            error.kind(),
            format!(
                "wireguard[{}]: bind udp port {}: {error}",
                self.cfg.tag, self.cfg.listen_port
            ),
        )
    }

    fn start_locked(
        &self,
        runtime: &mut WgRuntime,
        sockets: Option<PreparedWireGuardSockets>,
    ) -> io::Result<Arc<WgShared>> {
        if runtime.suspended {
            return Err(io::Error::other(
                "wireguard: endpoint was replaced during reload",
            ));
        }
        if let Some(task) = &runtime.task {
            return Ok(Arc::clone(&task.shared));
        }
        let sockets = match sockets {
            Some(sockets) => sockets,
            None => self.prepare_listener_sockets()?,
        };
        let sock = bind_network_udp(sockets.ipv4, false, self.cfg.listen_port)
            .map_err(|error| self.listen_error(error))?;
        crate::outbound::quic::size_network_udp_buffers(socket2::SockRef::from(&sock));
        let sock_v6 = match sockets
            .ipv6
            .map(|socket| bind_network_udp(socket, true, self.cfg.listen_port))
            .transpose()
        {
            Ok(Some(s)) => {
                crate::outbound::quic::size_network_udp_buffers(socket2::SockRef::from(&s));
                Some(Arc::new(s))
            }
            Ok(None) => None,
            Err(error) if network_family_unavailable(&error) => None,
            Err(error) => return Err(error),
        };
        if self.cfg.listen_port > 0 {
            logging::info(format_args!(
                "wireguard[{}]: server listening on udp 0.0.0.0:{}",
                self.cfg.tag, self.cfg.listen_port
            ));
        }
        let (tx, rx) = mpsc::channel(CMD_QUEUE);
        let (stop, stop_signal) = oneshot::channel();
        let (finished, stopped) = oneshot::channel();
        let wake = Arc::new(tokio::sync::Notify::new());
        let receive_feedback = (handoff::adaptive_enabled(
            self.cfg.awg.is_some(),
            crate::env_var("WG_HANDOFF").as_deref(),
        ) || (self.cfg.awg.is_none()
            && crate::env_var("WG_HANDOFF").as_deref() != Some("one")))
        .then(|| Arc::new(AtomicBool::new(false)));
        let handle = tokio::runtime::Handle::current();
        // Use the measured ARM path only when both the executor and OS have
        // the concurrency it needs. Other endpoints retain their upload pump.
        let threaded_upload = cfg!(all(target_os = "linux", target_arch = "aarch64"))
            && self.cfg.awg.is_none()
            && self.cfg.peers.len() == 1
            && receive_feedback.is_some()
            && handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread
            && handle.metrics().num_workers() >= 4
            && std::thread::available_parallelism().is_ok_and(|n| n.get() >= 4);
        let shared = Arc::new(WgShared {
            threaded_upload,
            cmd_tx: tx,
            receive_feedback: receive_feedback.clone(),
            next_id: AtomicU32::new(1),
            wake: Arc::clone(&wake),
        });
        let cfg = Arc::new(self.cfg.clone());
        let task = async move {
            // A dropped endpoint can still have live flows. Only an explicit
            // stop request interrupts those flows and releases the sockets.
            let stop_requested = async {
                if stop_signal.await.is_err() {
                    std::future::pending::<()>().await;
                }
            };
            let engine = run(
                cfg,
                Arc::new(sock),
                sock_v6,
                rx,
                wake,
                receive_feedback,
                threaded_upload,
            );
            let result = tokio::select! {
                biased;
                _ = stop_requested => Ok(()),
                result = engine => result,
            };
            if let Err(e) = result {
                logging::error(format_args!("wireguard stack exited: {e}"));
            }
            let _ = finished.send(());
        };
        if threaded_upload {
            std::thread::Builder::new()
                .name("xrust-wg".into())
                .spawn(move || handle.block_on(task))?;
        } else {
            tokio::spawn(task);
        }
        runtime.task = Some(WgTask {
            shared: Arc::clone(&shared),
            stop: Some(stop),
            stopped,
        });
        Ok(shared)
    }

    pub(crate) fn listen_port(&self) -> u16 {
        self.cfg.listen_port
    }

    pub(crate) async fn suspend_listener(&self) {
        let mut runtime = self.runtime.lock().await;
        runtime.suspended = true;
        Self::stop_locked(&mut runtime).await;
    }

    async fn stop_locked(runtime: &mut WgRuntime) {
        if let Some(task) = &mut runtime.task {
            if let Some(stop) = task.stop.take() {
                let _ = stop.send(());
            }
            let _ = (&mut task.stopped).await;
            runtime.task = None;
        }
    }

    pub(crate) async fn restore_listener(&self) -> io::Result<()> {
        let mut runtime = self.runtime.lock().await;
        if runtime.suspended {
            // The original stop may have been cancelled while awaiting exit.
            Self::stop_locked(&mut runtime).await;
            runtime.suspended = false;
            self.start_locked(&mut runtime, None)?;
        }
        Ok(())
    }

    pub async fn start_listen(&self) -> io::Result<()> {
        if self.cfg.listen_port > 0 {
            let _ = self.shared().await?;
        }
        Ok(())
    }

    pub(crate) async fn start_prepared_listener(
        &self,
        sockets: PreparedWireGuardSockets,
    ) -> io::Result<()> {
        let mut runtime = self.runtime.lock().await;
        self.start_locked(&mut runtime, Some(sockets)).map(|_| ())
    }

    pub async fn connect(&self, target: &Target) -> io::Result<AnyStream> {
        let dst = resolve_target(target).await?;
        let shared = self.shared().await?;
        let id = shared.next_id.fetch_add(1, Ordering::Relaxed);
        let (to_caller_tx, to_caller_rx) = mpsc::channel(REPLY_QUEUE);
        let (resp_tx, resp_rx) = oneshot::channel();
        let stalled = Arc::new(AtomicBool::new(false));

        shared
            .cmd_tx
            .send(Cmd::TcpConnect {
                id,
                dst,
                to_caller: to_caller_tx,
                stalled: Arc::clone(&stalled),
                resp: resp_tx,
            })
            .await
            .map_err(|_| io::Error::other("wireguard: stack task stopped"))?;

        // caller → stack: forward reads as TCP data chunks.
        let cmd_tx = Arc::clone(&shared).cmd_tx.clone();
        let reader = TcpReader {
            replies: to_caller_rx,
            pending: Vec::new(),
            offset: 0,
            read_burst: 0,
            stalled,
            wake: Arc::clone(&shared.wake),
        };

        if shared.threaded_upload
            && let Some(signal) = shared.receive_feedback.clone()
        {
            let writer = direct_upload::Writer::new(id, cmd_tx, signal);
            wait_for_tcp_connect(resp_rx).await?;
            return Ok(Box::new(tokio::io::join(reader, writer)));
        }
        if let Some(receive_feedback) = shared
            .receive_feedback
            .clone()
            .filter(|_| self.cfg.awg.is_some())
        {
            let (send, mut blocks) = mpsc::channel(CALLER_BUF / SCRATCH_BUF);
            tokio::spawn(async move {
                let mut in_flight = handoff::InFlight::new(receive_feedback);
                loop {
                    // Back-pressure persists while smoltcp has outstanding writes.
                    if in_flight.wait_for_room().await.is_err() {
                        return;
                    }
                    let Some(bytes) = blocks.recv().await else {
                        if in_flight.drain().await.is_ok() {
                            let _ = cmd_tx.send(Cmd::TcpClose { id }).await;
                        }
                        return;
                    };
                    // Both reads and channel permits can suspend the pump. Apply
                    // the latest feedback after both, dropping the permit before
                    // waiting for an ACK if downstream pressure has appeared.
                    loop {
                        if in_flight.wait_for_room().await.is_err() {
                            return;
                        }
                        let Ok(permit) = cmd_tx.reserve().await else {
                            return;
                        };
                        if !in_flight.has_room() {
                            drop(permit);
                            continue;
                        }
                        let (consumed, accepted) = oneshot::channel();
                        permit.send(Cmd::TcpData {
                            id,
                            bytes,
                            consumed,
                        });
                        in_flight.push(accepted);
                        break;
                    }
                }
            });
            let writer = BufferedUpload {
                send: Some(send),
                reserve: None,
            };
            wait_for_tcp_connect(resp_rx).await?;
            return Ok(Box::new(tokio::io::join(reader, writer)));
        }

        // Dropping caller_write must wake the upload pump with EOF,
        // including when the connect future is cancelled.
        let receive_feedback = shared.receive_feedback.clone();
        let (caller_read, caller_write) = tokio::io::duplex(CALLER_BUF);
        tokio::spawn(async move {
            let mut previous: Option<oneshot::Receiver<()>> = None;
            let mut read = caller_read;
            let mut buf = vec![0u8; SCRATCH_BUF];
            loop {
                let result = if let Some(ack) = previous.as_mut() {
                    tokio::select! {
                        biased;
                        done = ack => {
                            if done.is_err() { break; }
                            previous = None;
                            continue;
                        }
                        data = read.read(&mut buf) => data,
                    }
                } else {
                    read.read(&mut buf).await
                };
                let pipeline = receive_feedback
                    .as_ref()
                    .is_some_and(|busy| !busy.load(Ordering::Acquire));
                if (!pipeline || !matches!(result, Ok(n) if n > 0))
                    && let Some(older) = previous.take()
                    && older.await.is_err()
                {
                    break;
                }
                match result {
                    Ok(0) => {
                        let _ = cmd_tx.send(Cmd::TcpClose { id }).await;
                        break;
                    }
                    Ok(n) => {
                        let (consumed, accepted) = oneshot::channel();
                        if cmd_tx
                            .send(Cmd::TcpData {
                                id,
                                bytes: buf[..n].to_vec(),
                                consumed,
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                        // Do not keep draining the caller into an unbounded
                        // per-socket queue while smoltcp's send buffer is full.
                        if pipeline {
                            if let Some(older) = previous.replace(accepted)
                                && older.await.is_err()
                            {
                                break;
                            }
                        } else if accepted.await.is_err() {
                            break;
                        }
                    }
                    Err(_) => {
                        let _ = cmd_tx.send(Cmd::TcpClose { id }).await;
                        break;
                    }
                }
            }
        });

        wait_for_tcp_connect(resp_rx).await?;
        Ok(Box::new(tokio::io::join(reader, caller_write)))
    }

    pub async fn connect_udp(&self, target: &Target) -> io::Result<UdpSocket> {
        Ok(self.connect_udp_with_destination(target).await?.0)
    }

    pub(crate) async fn connect_udp_with_destination(
        &self,
        target: &Target,
    ) -> io::Result<(UdpSocket, SocketAddr)> {
        let dst = resolve_target(target).await?;
        let shared = self.shared().await?;
        let (local, peer) = udp_loopback_pair().await?;
        let (resp_tx, resp_rx) = oneshot::channel();
        shared
            .cmd_tx
            .send(Cmd::UdpOpen {
                target: dst,
                resp: resp_tx,
            })
            .await
            .map_err(|_| io::Error::other("wireguard: stack task stopped"))?;
        let (port, mut replies) = match tokio::time::timeout(Duration::from_secs(10), resp_rx).await
        {
            Ok(Ok(Ok(v))) => v,
            Ok(Ok(Err(e))) => return Err(io::Error::other(format!("wireguard: {e}"))),
            Ok(Err(_)) => return Err(io::Error::other("wireguard: stack task stopped")),
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "wireguard: udp session timeout",
                ));
            }
        };

        let cmd_tx = shared.cmd_tx.clone();
        let udp_timeout = self.cfg.udp_timeout;
        // A single bridge owns the idle timer: traffic in either direction
        // keeps the session alive, including a receive-only media stream.
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    reply = replies.recv() => {
                        let Some(bytes) = reply else { break; };
                        if peer.send(&bytes).await.is_err() { break; }
                    }
                    incoming = crate::inbound::udp::recv_with(&peer, <[u8]>::to_vec) => {
                        let Ok(bytes) = incoming else { break; };
                        if cmd_tx.send(Cmd::UdpSend { port, bytes }).await.is_err() { break; }
                    }
                    _ = tokio::time::sleep(udp_timeout) => break,
                }
            }
            let _ = cmd_tx.send(Cmd::UdpClose { port }).await;
        });

        Ok((local, dst))
    }
}

async fn wait_for_tcp_connect(resp: oneshot::Receiver<Result<(), String>>) -> io::Result<()> {
    match tokio::time::timeout(CONNECT_TIMEOUT, resp).await {
        Ok(Ok(Ok(()))) => Ok(()),
        Ok(Ok(Err(e))) => Err(io::Error::other(format!("wireguard: {e}"))),
        Ok(Err(_)) => Err(io::Error::other("wireguard: stack task stopped")),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "wireguard: connect timeout",
        )),
    }
}

type BlockPermit = Result<mpsc::OwnedPermit<Vec<u8>>, mpsc::error::SendError<()>>;

struct BufferedUpload {
    send: Option<mpsc::Sender<Vec<u8>>>,
    reserve: Option<Pin<Box<dyn Future<Output = BlockPermit> + Send>>>,
}

impl AsyncWrite for BufferedUpload {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Some(send) = &self.send else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let len = bytes.len().min(SCRATCH_BUF);
        if self.reserve.is_none() {
            match send.clone().try_reserve_owned() {
                Ok(permit) => {
                    permit.send(bytes[..len].to_vec());
                    return Poll::Ready(Ok(len));
                }
                Err(mpsc::error::TrySendError::Full(send)) => {
                    self.reserve = Some(Box::pin(send.reserve_owned()));
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                }
            }
        }
        let result = ready!(
            self.reserve
                .as_mut()
                .expect("block reservation")
                .as_mut()
                .poll(cx)
        );
        self.reserve = None;
        let permit = result.map_err(|_| io::ErrorKind::BrokenPipe)?;
        permit.send(bytes[..len].to_vec());
        Poll::Ready(Ok(len))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.reserve = None;
        self.send = None;
        Poll::Ready(Ok(()))
    }
}

const TCP_READ_BURST: usize = 64 * 1024;

struct TcpReader {
    replies: mpsc::Receiver<Vec<u8>>,
    pending: Vec<u8>,
    offset: usize,
    read_burst: usize,
    stalled: Arc<AtomicBool>,
    wake: Arc<tokio::sync::Notify>,
}

impl AsyncRead for TcpReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        // A continuously readable bulk stream must leave a turn for
        // other connections sharing the relay's Tokio worker.
        if self.read_burst >= TCP_READ_BURST {
            self.read_burst = 0;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }

        if self.offset == self.pending.len() {
            let Some(bytes) = ready!(self.replies.poll_recv(cx)) else {
                return Poll::Ready(Ok(()));
            };
            self.pending = bytes;
            self.offset = 0;
            // The stack can reopen a full receive window as soon as a slot
            // becomes free, without waiting for the peer's zero-window probe.
            if self.stalled.swap(false, Ordering::SeqCst) {
                self.wake.notify_one();
            }
        }

        let len = buf.remaining().min(self.pending.len() - self.offset);
        buf.put_slice(&self.pending[self.offset..self.offset + len]);
        self.offset += len;
        self.read_burst += len;
        Poll::Ready(Ok(()))
    }
}

// Apply before starting the stack or emitting a handshake/junk packet. An
// unsuccessful SO_MARK is fatal: silently using an unprotected socket would
// allow an external NFQUEUE processor to modify the transport.
fn network_family_unavailable(error: &io::Error) -> bool {
    #[cfg(unix)]
    if matches!(
        error.raw_os_error(),
        Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT | libc::EADDRNOTAVAIL)
    ) {
        return true;
    }
    #[cfg(windows)]
    if matches!(error.raw_os_error(), Some(10047 | 10043 | 10049)) {
        return true;
    }
    matches!(
        error.kind(),
        io::ErrorKind::Unsupported | io::ErrorKind::AddrNotAvailable
    )
}

fn configure_network_udp(ipv6: bool, mark: Option<u32>) -> io::Result<socket2::Socket> {
    let socket = socket2::Socket::new(
        if ipv6 {
            socket2::Domain::IPV6
        } else {
            socket2::Domain::IPV4
        },
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    if ipv6 {
        socket.set_only_v6(true)?;
    }
    crate::outbound::dial::apply_transport_mark(socket2::SockRef::from(&socket), mark)?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

fn bind_network_udp(socket: socket2::Socket, ipv6: bool, port: u16) -> io::Result<UdpSocket> {
    let address = if ipv6 {
        SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), port)
    } else {
        SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), port)
    };
    socket.bind(&address.into())?;
    UdpSocket::from_std(socket.into())
}

fn send_control(sock: &UdpSocket, bytes: &[u8], addr: SocketAddr, class: u8) -> io::Result<usize> {
    #[cfg(target_os = "linux")]
    {
        let socket = socket2::SockRef::from(sock);
        let original = if addr.is_ipv4() {
            socket.tos_v4()?
        } else {
            socket.tclass_v6()?
        };
        if addr.is_ipv4() {
            socket.set_tos_v4(class as u32)?;
        } else {
            socket.set_tclass_v6(class as u32)?;
        }
        let result = sock.try_send_to(bytes, addr);
        let restore = if addr.is_ipv4() {
            socket.set_tos_v4(original)
        } else {
            socket.set_tclass_v6(original)
        };
        restore?;
        result
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = class;
        sock.try_send_to(bytes, addr)
    }
}

struct TcpConn {
    receive_window: tcp_window::ReceiveWindow<'static>,
    send_window: tcp_window::SendWindow<'static>,
    handle: SocketHandle,
    #[allow(dead_code)]
    dst: SocketAddr,
    to_caller: Option<mpsc::Sender<Vec<u8>>>,
    /// set when data is held back because `to_caller` is full; the caller's
    /// pump clears it and wakes the stack once it has made room
    stalled: Arc<AtomicBool>,
    resp: Option<oneshot::Sender<Result<(), String>>>,
    from_caller: VecDeque<(Vec<u8>, oneshot::Sender<()>)>,
    stash: Option<Vec<u8>>,
    created: Instant,
    caller_eof: bool,
}

struct UdpSess {
    target: SocketAddr,
    peer: usize,
    to_caller: mpsc::Sender<Vec<u8>>,
}

struct HsRuntime {
    hs: noise::Handshake,
    attempt: u32,
    started: Instant,
    retry_at: Instant,
    max_attempts: u32,
    cookie_follow_up_sent: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SessionFlush {
    Initiator,
    Responder,
}

struct PeerRt {
    endpoint: PeerConfig,
    /// AWG 3.x UDP window: the largest datagram seen on this peer in either
    /// direction; bounds content-padding additions and random trailers.
    udp_window: u32,
    resolved: Option<SocketAddr>,
    resolve_at: Option<Instant>,
    session: Option<noise::Session>,
    session_since: Option<Instant>,
    hs: Option<HsRuntime>,
    cookie: Option<([u8; 16], Instant)>,
    pending: VecDeque<Vec<u8>>,
    last_recv: Option<Instant>,
    last_sent: Option<Instant>,
    reactive_keepalive: Option<Instant>,
    another_keepalive: bool,
    flush: Option<SessionFlush>,
    kick: bool,
}

impl PeerRt {
    fn received_data(&mut self, now: Instant, timeout: Duration) {
        if self.reactive_keepalive.is_none() {
            self.reactive_keepalive = Some(now + timeout);
        } else {
            self.another_keepalive = true;
        }
    }

    fn new(endpoint: PeerConfig) -> Self {
        Self {
            endpoint,
            udp_window: awg::DEFAULT_UDP_WINDOW,
            resolved: None,
            resolve_at: None,
            session: None,
            session_since: None,
            hs: None,
            cookie: None,
            pending: VecDeque::new(),
            last_recv: None,
            last_sent: None,
            reactive_keepalive: None,
            another_keepalive: false,
            flush: None,
            kick: false,
        }
    }
}

struct WgDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    /// Recycled tx buffers: the pool behind `WgTxToken::consume`, so the
    /// per-packet `vec![0; len]` stops hitting the allocator on every IP
    /// packet the stack hands us.
    free: RefCell<Vec<Vec<u8>>>,
    mtu: usize,
}

impl WgDevice {
    fn new(mtu: usize) -> Self {
        Self {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            free: RefCell::new(Vec::new()),
            mtu,
        }
    }
}

struct WgRxToken<'a> {
    buffer: Vec<u8>,
    free: &'a RefCell<Vec<Vec<u8>>>,
}

impl PhyRxToken for WgRxToken<'_> {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        let result = f(&self.buffer);
        let mut free = self.free.borrow_mut();
        if free.len() < 64 {
            free.push(self.buffer);
        }
        result
    }
}

struct WgTxToken<'a> {
    queue: &'a mut VecDeque<Vec<u8>>,
    free: &'a RefCell<Vec<Vec<u8>>>,
}

impl PhyTxToken for WgTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buffer = match self.free.borrow_mut().pop() {
            Some(mut b) => {
                b.resize(len, 0);
                b
            }
            None => vec![0; len],
        };
        let result = f(&mut buffer);
        self.queue.push_back(buffer);
        result
    }
}

impl Device for WgDevice {
    type RxToken<'a> = WgRxToken<'a>;
    type TxToken<'a> = WgTxToken<'a>;

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.max_transmission_unit = self.mtu;
        caps.medium = Medium::Ip;
        caps.checksum = ChecksumCapabilities::default();
        caps
    }

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.rx.pop_front().map(move |buffer| {
            let rx = WgRxToken {
                buffer,
                free: &self.free,
            };
            let tx = WgTxToken {
                queue: &mut self.tx,
                free: &self.free,
            };
            (rx, tx)
        })
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(WgTxToken {
            queue: &mut self.tx,
            free: &self.free,
        })
    }
}

/// Longest-prefix match over the peer `allowed_ips_v4` tables.
fn lpm_v4(peers: &[PeerRt], ip: Ipv4Addr) -> Option<usize> {
    let addr = u32::from(ip);
    let mut best: Option<(u8, usize)> = None;
    for (i, peer) in peers.iter().enumerate() {
        for &(net, bits) in &peer.endpoint.allowed_ips_v4 {
            let hit = bits == 0 || (addr >> (32 - bits as u32)) == (net >> (32 - bits as u32));
            if hit && best.is_none_or(|(b, _)| bits > b) {
                best = Some((bits, i));
            }
        }
    }
    best.map(|(_, i)| i)
}

/// Longest-prefix match over the peer `allowed_ips_v6` tables.
fn lpm_v6(peers: &[PeerRt], ip: Ipv6Addr) -> Option<usize> {
    let addr = u128::from(ip);
    let mut best: Option<(u8, usize)> = None;
    for (i, peer) in peers.iter().enumerate() {
        for &(net, bits) in &peer.endpoint.allowed_ips_v6 {
            let hit = bits == 0 || (addr >> (128 - bits as u32)) == (net >> (128 - bits as u32));
            if hit && best.is_none_or(|(b, _)| bits > b) {
                best = Some((bits, i));
            }
        }
    }
    best.map(|(_, i)| i)
}

fn lpm_ip(peers: &[PeerRt], ip: IpAddr) -> Option<usize> {
    match ip {
        IpAddr::V4(v4) => lpm_v4(peers, v4),
        IpAddr::V6(v6) => lpm_v6(peers, v6),
    }
}

struct Stack {
    cfg: Arc<WgConfig>,
    sock: Arc<UdpSocket>,
    sock_v6: Option<Arc<UdpSocket>>,
    device: WgDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    peers: Vec<PeerRt>,
    index_peer: HashMap<u32, usize>,
    tcp: HashMap<u32, TcpConn>,
    udp: HashMap<u16, UdpSess>,
    next_port: u16,
    /// Transport datagrams sealed during one device flush, sent together.
    threaded_upload: bool,
    tx_load: tx_pipeline::Load,
    tx_sender: Option<tx_pipeline::Sender>,
    outbox: Vec<(SocketAddr, Vec<u8>)>,
    wire_buffers: Vec<Vec<u8>>,
    udp_gso: UdpGso,
    receive_activity: Option<handoff::ReceiveActivity>,
}

impl Stack {
    fn lpm(&self, ip: IpAddr) -> Option<usize> {
        lpm_ip(&self.peers, ip)
    }

    fn alloc_port(&mut self) -> u16 {
        let port = self.next_port;
        self.next_port = if port == u16::MAX {
            EPHEMERAL_BASE
        } else {
            port + 1
        };
        port
    }

    fn send_raw(&self, pi: usize, bytes: &[u8]) {
        self.send_raw_class(pi, bytes, None);
    }

    fn send_raw_class(&self, pi: usize, bytes: &[u8], class: Option<u8>) {
        if let Some(sender) = &self.tx_sender {
            sender.fence();
        }
        let Some(addr) = self.peers[pi].resolved else {
            return;
        };
        let sock = match addr {
            SocketAddr::V6(_) => match &self.sock_v6 {
                Some(s) => s,
                None => {
                    logging::debug(format_args!(
                        "wireguard[{}]: no ipv6 socket for {addr}",
                        self.cfg.tag
                    ));
                    return;
                }
            },
            SocketAddr::V4(_) => &self.sock,
        };
        let bytes = reserved::outbound(bytes, self.peers[pi].endpoint.reserved);
        let result = match class {
            Some(class) => send_control(sock, &bytes, addr, class),
            None => sock.try_send_to(&bytes, addr),
        };
        if let Err(e) = result
            && e.kind() != io::ErrorKind::WouldBlock
        {
            logging::debug(format_args!("wireguard[{}]: udp send: {e}", self.cfg.tag));
        }
    }

    /// Send a handshake initiation with AWG dressing: CPS junk datagrams
    /// (i1–i5), junk packets (jc of jmin..=jmax bytes) and the s1 random
    /// prefix, mirroring `SendHandshakeInitiation` in the reference device.
    fn send_handshake_init(&self, pi: usize, init: &[u8]) {
        let Some(params) = self.cfg.awg.as_ref() else {
            self.send_raw(pi, init);
            return;
        };
        let mut seed = [0u8; 4];
        awg::fill_random(&mut seed);
        let mut counter = u32::from_ne_bytes(seed);
        for chain in params.ipackets.iter().flatten() {
            let pkt = awg::render_chain_with_counter(chain, counter);
            if !pkt.is_empty() {
                self.send_raw(pi, &pkt);
                counter = counter.wrapping_add(1);
            }
        }
        for _ in 0..params.junk_count {
            let n = awg::junk_size(params.junk_min, params.junk_max);
            if n == 0 {
                continue;
            }
            let mut buf = vec![0u8; n];
            awg::fill_random(&mut buf);
            let mut class = [0u8; 1];
            awg::fill_random(&mut class);
            self.send_raw_class(pi, &buf, Some(class[0]));
        }
        let pad = params.padding(awg::INIT);
        let window = self.peers[pi].udp_window;
        let mut pkt = vec![0u8; pad + init.len()];
        awg::fill_random(&mut pkt[..pad]);
        pkt[pad..].copy_from_slice(init);
        if params.random_trailers {
            let at = pkt.len();
            pkt.resize(at + awg::trailer_len(window, pad + init.len()), 0);
            awg::fill_random(&mut pkt[at..]);
        }
        if let Some(key) = &params.header_protection {
            // The keystream nonce is the first 12 bytes of the datagram —
            // the s1 random prefix; only the message itself is masked.
            let nonce = pkt[..12].to_vec();
            awg::mask_header(key, &nonce, &mut pkt[pad..pad + init.len()]);
        }
        self.send_raw_class(pi, &pkt, Some(0x88));
    }

    fn send_handshake_resp(&self, pi: usize, resp: &[u8], src: SocketAddr) {
        if let Some(sender) = &self.tx_sender {
            sender.fence();
        }
        let sock = match src {
            SocketAddr::V6(_) => self.sock_v6.as_ref(),
            SocketAddr::V4(_) => Some(&self.sock),
        };
        let Some(params) = self.cfg.awg.as_ref() else {
            if let Some(s) = sock {
                let resp = reserved::outbound(resp, self.peers[pi].endpoint.reserved);
                let _ = s.try_send_to(&resp, src);
            }
            return;
        };
        let pad = params.padding(awg::RESPONSE);
        let window = self.peers[pi].udp_window;
        let mut pkt = vec![0u8; pad + resp.len()];
        awg::fill_random(&mut pkt[..pad]);
        pkt[pad..].copy_from_slice(resp);
        if params.random_trailers {
            let at = pkt.len();
            pkt.resize(at + awg::trailer_len(window, pad + resp.len()), 0);
            awg::fill_random(&mut pkt[at..]);
        }
        if let Some(key) = &params.header_protection {
            let nonce = pkt[..12].to_vec();
            awg::mask_header(key, &nonce, &mut pkt[pad..pad + resp.len()]);
        }
        if let Some(s) = sock {
            let _ = send_control(s, &pkt, src, 0x88);
        }
    }

    /// Seal one transport datagram with AWG 3.x dressing: content padding or
    /// a random trailer inside the AEAD, the s4 random prefix in front, and
    /// the header masked by the header-protection keystream.
    fn seal_transport(&mut self, pi: usize, pkt: &[u8]) -> Option<Vec<u8>> {
        let peer = &mut self.peers[pi];
        let session = peer.session.as_mut()?;
        let params = self.cfg.awg.as_deref();
        let s4 = params.map_or(0, |a| a.padding(awg::TRANSPORT));
        if params.is_some() {
            // Like the kernel, grow the window from the unpadded datagram.
            peer.udp_window = peer.udp_window.max((s4 + 32 + pkt.len()) as u32);
        }
        let pad_len = params.map_or_else(
            || awg::normal_transport_padding(pkt.len(), self.cfg.mtu),
            |a| awg::transport_padding(a, peer.udp_window, pkt.len(), s4, self.cfg.mtu),
        );
        let mut out = self.wire_buffers.pop().unwrap_or_default();
        if !session.seal_into(pkt, pkt.len() + pad_len, s4, &mut out) {
            self.wire_buffers.push(out);
            return None;
        }
        if let Some(a) = params {
            if s4 > 0 {
                awg::fill_random(&mut out[..s4]);
            }
            if let Some(key) = &a.header_protection {
                let (prefix, message) = out.split_at_mut(s4);
                awg::mask_header(key, prefix, &mut message[..16]);
            }
        }
        if params.is_none() {
            out[1..4].copy_from_slice(&peer.endpoint.reserved);
        }
        peer.reactive_keepalive = None;
        peer.another_keepalive = false;
        Some(out)
    }

    /// Queue an IP packet to a peer: seal via the session or buffer until the
    /// handshake completes. Returns the packet back when it was sent and the
    /// caller may recycle it.
    fn xmit_to_peer(&mut self, pi: usize, pkt: Vec<u8>) -> Option<Vec<u8>> {
        self.xmit_to_peer_into(pi, pkt, None)
    }

    /// [`Self::xmit_to_peer`], but a sealed datagram goes into `outbox`
    /// (when given and the peer has an address) instead of out at once.
    fn xmit_to_peer_into(
        &mut self,
        pi: usize,
        pkt: Vec<u8>,
        mut outbox: Option<&mut Vec<(SocketAddr, Vec<u8>)>>,
    ) -> Option<Vec<u8>> {
        if self.peers[pi].flush == Some(SessionFlush::Initiator)
            && !self.peers[pi].pending.is_empty()
        {
            // Staged plaintext precedes newly produced UDP or smoltcp data.
            if let Some(outbox) = outbox.as_deref_mut() {
                self.send_outbox(outbox);
            }
            self.flush_pending(pi);
        }
        self.send_peer_packet(pi, pkt, outbox)
    }

    fn send_peer_packet(
        &mut self,
        pi: usize,
        pkt: Vec<u8>,
        outbox: Option<&mut Vec<(SocketAddr, Vec<u8>)>>,
    ) -> Option<Vec<u8>> {
        let sealed = self.seal_transport(pi, &pkt);
        match sealed {
            Some(msg) => {
                match (outbox, self.peers[pi].resolved) {
                    (Some(outbox), Some(addr)) => outbox.push((addr, msg)),
                    _ => {
                        self.send_raw(pi, &msg);
                        self.wire_buffers.push(msg);
                    }
                }
                self.peers[pi].last_sent = Some(Instant::now());
                if self.peers[pi].flush == Some(SessionFlush::Initiator) && !pkt.is_empty() {
                    self.peers[pi].flush = None;
                }
                Some(pkt)
            }
            None => {
                // Session missing or counter exhausted — drop the session and
                // queue for the next handshake.
                if self.peers[pi].session.is_some() {
                    self.clear_session(pi);
                }
                if self.peers[pi].pending.len() >= PENDING_MAX {
                    self.peers[pi].pending.pop_front();
                }
                self.peers[pi].pending.push_back(pkt);
                self.peers[pi].kick = true;
                None
            }
        }
    }

    fn flush_pending(&mut self, pi: usize) {
        for pkt in std::mem::take(&mut self.peers[pi].pending) {
            let _ = self.send_peer_packet(pi, pkt, None);
        }
    }

    fn send_keepalive(&mut self, pi: usize) {
        if let Some(msg) = self.seal_transport(pi, &[]) {
            self.send_raw(pi, &msg);
            self.wire_buffers.push(msg);
            self.peers[pi].last_sent = Some(Instant::now());
        }
    }

    async fn resolve_peer(&mut self, pi: usize) {
        if self.peers[pi].endpoint.host.is_empty() {
            return;
        }
        if self.peers[pi]
            .resolve_at
            .is_some_and(|t| Instant::now() < t)
        {
            return;
        }
        let host = self.peers[pi].endpoint.host.clone();
        let port = self.peers[pi].endpoint.port;
        match resolve_host(&host, port).await {
            Ok(addr) => {
                self.peers[pi].resolved = Some(addr);
            }
            Err(e) => {
                logging::warn(format_args!(
                    "wireguard[{}]: resolve peer {host}:{port}: {e}",
                    self.cfg.tag
                ));
                self.peers[pi].resolve_at = Some(Instant::now() + RESOLVE_RETRY);
            }
        }
    }

    fn handshake_timeout(&self) -> Duration {
        self.cfg
            .awg
            .as_ref()
            .map(|a| awg::pick_secs(a.rekey_timeout, REKEY_TIMEOUT.as_secs()))
            .unwrap_or(REKEY_TIMEOUT)
    }

    fn reactive_timeout(&self) -> Duration {
        self.cfg
            .awg
            .as_ref()
            .map(|a| awg::pick_secs(a.keepalive_timeout, 10))
            .unwrap_or(Duration::from_secs(10))
    }

    fn clear_session(&mut self, pi: usize) {
        let peer = &mut self.peers[pi];
        peer.flush = None;
        if let Some(session) = peer.session.take() {
            self.index_peer.remove(&session.local_index);
        }
        peer.session_since = None;
    }

    fn install_session(&mut self, pi: usize, session: noise::Session) {
        self.clear_session(pi);
        self.index_peer.insert(session.local_index, pi);
        self.peers[pi].session = Some(session);
        self.peers[pi].session_since = Some(Instant::now());
    }

    fn clear_handshake(&mut self, pi: usize) {
        if let Some(hs) = self.peers[pi].hs.take() {
            self.index_peer.remove(&hs.hs.sender_index);
        }
    }

    fn send_new_initiation(&mut self, pi: usize, now: Instant) -> noise::Handshake {
        let cookie = self.peers[pi]
            .cookie
            .filter(|(_, exp)| now < *exp)
            .map(|(c, _)| c);
        let peer_pub = self.peers[pi].endpoint.public_key;
        let init_word = noise::gen_type(
            self.cfg
                .awg
                .as_ref()
                .map(|a| a.header(awg::INIT))
                .unwrap_or(noise::HDR_INIT),
        );
        let hs = loop {
            let hs = noise::build_initiation(
                &self.cfg.private_key,
                &self.cfg.public_key,
                &peer_pub,
                cookie.as_ref(),
                &noise::tai64n_now(),
                init_word,
            );
            if !self.index_peer.contains_key(&hs.sender_index) {
                break hs;
            }
        };
        self.index_peer.insert(hs.sender_index, pi);
        self.send_handshake_init(pi, hs.initiation());
        logging::debug(format_args!(
            "wireguard[{}]: initiation sent idx={} peer {pi}",
            self.cfg.tag, hs.sender_index
        ));
        hs
    }

    fn start_hs(&mut self, pi: usize) -> bool {
        if self.peers[pi].resolved.is_none() {
            return false;
        }
        let now = Instant::now();
        let hs = self.send_new_initiation(pi, now);
        let retry_at = now + self.handshake_timeout() + jitter();
        let max_attempts = self
            .cfg
            .awg
            .as_ref()
            .map(|a| awg::pick_opt(a.max_handshake_attempts, REKEY_ATTEMPT_COUNT))
            .unwrap_or(REKEY_ATTEMPT_COUNT);
        self.peers[pi].hs = Some(HsRuntime {
            attempt: 1,
            started: now,
            retry_at,
            max_attempts,
            cookie_follow_up_sent: false,
            hs,
        });
        self.peers[pi].kick = false;
        true
    }

    fn can_retry_handshake(&self, hs: &HsRuntime, at: Instant) -> bool {
        hs.attempt < hs.max_attempts
            && (self
                .cfg
                .awg
                .as_ref()
                .and_then(|a| a.max_handshake_attempts)
                .is_some()
                || at.duration_since(hs.started) < REKEY_ATTEMPT_TIME)
    }

    fn maintain_handshake(&mut self, pi: usize, now: Instant) {
        let Some(hs) = self.peers[pi].hs.as_ref().filter(|hs| now >= hs.retry_at) else {
            return;
        };
        if !self.can_retry_handshake(hs, now) {
            self.clear_handshake(pi);
            self.peers[pi].pending.clear();
            return;
        }

        // After a lost response the peer has already consumed the previous
        // timestamp. Build a new Noise message and retire the previous index.
        let hs = self.refresh_handshake(pi, now);
        hs.attempt += 1;
        hs.cookie_follow_up_sent = false;
    }

    fn refresh_handshake(&mut self, pi: usize, now: Instant) -> &mut HsRuntime {
        let fresh = self.send_new_initiation(pi, now);
        let retry_at = now + self.handshake_timeout() + jitter();
        let hs = self.peers[pi]
            .hs
            .as_mut()
            .expect("handshake retry is pending");
        self.index_peer.remove(&hs.hs.sender_index);
        hs.hs = fresh;
        hs.retry_at = retry_at;
        hs
    }

    fn process_cmd(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::TcpConnect {
                id,
                dst,
                to_caller,
                stalled,
                resp,
            } => {
                let Some(pi) = self.lpm(dst.ip()) else {
                    let _ = resp.send(Err(format!("no wireguard peer for {dst}")));
                    return;
                };
                let port = self.alloc_port();
                let recv_size = tcp_window::SMALL_RECV;
                let send_size = tcp_window::SMALL_SEND;
                let mut socket = TcpSock::new(
                    TcpBuffer::new(vec![0; recv_size]),
                    TcpBuffer::new(vec![0; send_size]),
                );
                // Negotiate future RX growth before SYN, while advertising
                // only the memory actually supplied to the socket.
                socket
                    .set_receive_capacity_limit(tcp_window::LARGE)
                    .expect("bounded receive capacity on a new TCP socket");
                socket.set_nagle_enabled(false);
                // Shorten the wait when too few later segments arrive to trigger fast retransmit.
                socket.set_minimum_retransmission_timeout(SmolDuration::from_millis(200));
                socket.set_selective_rto_replay(true);
                socket.set_timeout(Some(SmolDuration::from_millis(
                    CONNECT_TIMEOUT.as_millis() as u64
                )));
                let smol_addr = match dst.ip() {
                    IpAddr::V4(v4) => IpAddress::Ipv4(v4),
                    IpAddr::V6(v6) => IpAddress::Ipv6(v6),
                };
                if let Err(e) = socket.connect(self.iface.context(), (smol_addr, dst.port()), port)
                {
                    let _ = resp.send(Err(format!("wireguard connect: {e:?}")));
                    return;
                }
                let handle = self.sockets.add(socket);
                let limit_short_rtt = self
                    .cfg
                    .awg
                    .as_ref()
                    .and_then(|profile| profile.content_padding)
                    .is_some_and(|(_, max)| max > 0);
                self.tcp.insert(
                    id,
                    TcpConn {
                        receive_window: tcp_window::ReceiveWindow::new(limit_short_rtt),
                        send_window: tcp_window::SendWindow::default(),
                        handle,
                        dst,
                        to_caller: Some(to_caller),
                        stalled,
                        resp: Some(resp),
                        from_caller: VecDeque::new(),
                        stash: None,
                        created: Instant::now(),
                        caller_eof: false,
                    },
                );
                self.peers[pi].kick = true;
            }
            Cmd::TcpData {
                id,
                bytes,
                consumed,
            } => {
                let overflow = self.tcp.get(&id).is_some_and(|c| {
                    c.from_caller.iter().map(|b| b.0.len()).sum::<usize>() + bytes.len()
                        > EGRESS_BUF_MAX
                });
                if overflow {
                    if let Some(c) = self.tcp.remove(&id) {
                        self.sockets.remove(c.handle);
                        if let Some(resp) = c.resp {
                            let _ = resp.send(Err("outbound buffer overflow".into()));
                        }
                        drop(c.to_caller);
                    }
                    return;
                }
                if let Some(c) = self.tcp.get_mut(&id) {
                    c.from_caller.push_back((bytes, consumed));
                }
            }
            Cmd::TcpClose { id } => {
                if let Some(c) = self.tcp.get_mut(&id) {
                    c.caller_eof = true;
                }
            }
            Cmd::UdpOpen { target, resp } => {
                let Some(pi) = self.lpm(target.ip()) else {
                    let _ = resp.send(Err(format!("no wireguard peer for {target}")));
                    return;
                };
                let port = self.alloc_port();
                let (tx, rx) = mpsc::channel(REPLY_QUEUE);
                self.udp.insert(
                    port,
                    UdpSess {
                        target,
                        peer: pi,
                        to_caller: tx,
                    },
                );
                self.peers[pi].kick = true;
                let _ = resp.send(Ok((port, rx)));
            }
            Cmd::UdpSend { port, bytes } => {
                let Some(sess) = self.udp.get(&port) else {
                    return;
                };
                let pi = sess.peer;
                let dport = sess.target.port();
                let pkt = match sess.target.ip() {
                    IpAddr::V4(target_ip) => {
                        let Some(src) = self.cfg.local_addr_v4 else {
                            return;
                        };
                        build_ipv4_udp(src, target_ip, port, dport, &bytes)
                    }
                    IpAddr::V6(target_ip) => {
                        let Some(src) = self.cfg.local_addr_v6 else {
                            return;
                        };
                        build_ipv6_udp(src, target_ip, port, dport, &bytes)
                    }
                };
                let _ = self.xmit_to_peer(pi, pkt);
            }
            Cmd::UdpClose { port } => {
                self.udp.remove(&port);
            }
        }
    }

    fn process_inbound(&mut self, buf: &[u8], src: SocketAddr) {
        // Like the reference bind, remove the unencrypted WARP routing bytes
        // before type classification and MAC checks. AWG's 32-bit headers and
        // header protection have their own semantics and remain untouched.
        let canonical;
        let buf = if self.cfg.awg.is_none() {
            canonical = reserved::inbound(buf);
            canonical.as_ref()
        } else {
            buf
        };
        // AWG-aware classification: the message may carry an s-padding
        // prefix, a masked magic-header type word and a random trailer.
        let known_index = |idx: u32| self.index_peer.contains_key(&idx);
        let Some((msg_type, padding)) = awg::demux(self.cfg.awg.as_deref(), buf, &known_index)
        else {
            return;
        };
        // Header protection unmasks the canonical header in place, so only
        // that path takes an owned copy; plain wireguard classifies and
        // decrypts straight out of the recv buffer.
        let mut owned: Option<Vec<u8>> = None;
        if let Some(a) = self.cfg.awg.as_ref()
            && let Some(key) = &a.header_protection
        {
            let mut msg = buf[padding..].to_vec();
            let canon = match msg_type {
                noise::MSG_INITIATION => noise::INITIATION_LEN,
                noise::MSG_RESPONSE => noise::RESPONSE_LEN,
                noise::MSG_COOKIE_REPLY => noise::COOKIE_REPLY_LEN,
                _ => noise::TRANSPORT_HEADER_LEN,
            };
            let end = canon.min(msg.len());
            awg::mask_header(key, &buf[..12], &mut msg[..end]);
            owned = Some(msg);
        }
        let mut msg: &[u8] = owned.as_deref().unwrap_or(&buf[padding..]);
        if msg_type != noise::MSG_TRANSPORT {
            // Fixed-size handshake kinds: drop the AWG 3.x random trailer.
            let canon = match msg_type {
                noise::MSG_INITIATION => noise::INITIATION_LEN,
                noise::MSG_RESPONSE => noise::RESPONSE_LEN,
                _ => noise::COOKIE_REPLY_LEN,
            };
            msg = &msg[..canon.min(msg.len())];
        }
        if msg.len() < 8 {
            return;
        }
        let recv_idx = u32::from_le_bytes(msg[4..8].try_into().expect("4 bytes"));
        logging::debug(format_args!(
            "wireguard[{}]: recv type={msg_type} len={} idx={recv_idx} src={src}",
            self.cfg.tag,
            msg.len()
        ));
        match msg_type {
            noise::MSG_INITIATION => {
                self.on_initiation(msg, src);
            }
            // Handshake response layout: [4..8] = sender (responder),
            // [8..12] = receiver (our initiation sender index).
            noise::MSG_RESPONSE => {
                if msg.len() < 12 {
                    return;
                }
                let receiver = u32::from_le_bytes(msg[8..12].try_into().expect("4 bytes"));
                self.on_response(msg, receiver, src);
            }
            noise::MSG_COOKIE_REPLY => self.on_cookie(msg, recv_idx, Instant::now()),
            noise::MSG_TRANSPORT => self.on_transport(msg, recv_idx, src),
            _ => {}
        }
    }

    fn on_initiation(&mut self, msg: &[u8], src: SocketAddr) {
        let Ok(init_res) =
            noise::process_initiation(&self.cfg.private_key, &self.cfg.public_key, msg)
        else {
            return;
        };
        let Some(pi) = self
            .peers
            .iter()
            .position(|p| p.endpoint.public_key == init_res.sender_static_pub)
        else {
            logging::debug(format_args!(
                "wireguard[{}]: handshake initiation from unknown peer",
                self.cfg.tag
            ));
            return;
        };
        let psk = self.peers[pi].endpoint.pre_shared_key;
        let resp_word = noise::gen_type(
            self.cfg
                .awg
                .as_ref()
                .map(|a| a.header(awg::RESPONSE))
                .unwrap_or(noise::HDR_RESPONSE),
        );
        let (resp_msg, mut session) = loop {
            let response =
                noise::build_response(&init_res, &self.cfg.private_key, psk.as_ref(), resp_word);
            if !self.index_peer.contains_key(&response.1.local_index) {
                break response;
            }
        };
        if let Some(params) = self.cfg.awg.as_ref() {
            session.set_awg_transport(params.header(awg::TRANSPORT));
        }
        logging::debug(format_args!(
            "wireguard[{}]: handshake initiation accepted (peer {pi}) from {src}",
            self.cfg.tag
        ));
        self.peers[pi].resolved = Some(src);
        self.clear_handshake(pi);
        self.install_session(pi, session);
        self.peers[pi].last_recv = Some(Instant::now());
        self.send_handshake_resp(pi, &resp_msg, src);
        self.peers[pi].last_sent = Some(Instant::now());
        self.peers[pi].flush = Some(SessionFlush::Responder);
    }

    fn on_response(&mut self, msg: &[u8], recv_idx: u32, src: SocketAddr) {
        let Some(&pi) = self.index_peer.get(&recv_idx) else {
            logging::debug(format_args!(
                "wireguard[{}]: response for unknown index {recv_idx} (known: {:?})",
                self.cfg.tag,
                self.index_peer.keys().collect::<Vec<_>>()
            ));
            return;
        };
        let Some(hsrt) = self.peers[pi]
            .hs
            .take_if(|hs| hs.hs.sender_index == recv_idx)
        else {
            return;
        };
        let psk = self.peers[pi].endpoint.pre_shared_key;
        match noise::process_response(&hsrt.hs, msg, &self.cfg.public_key, psk.as_ref()) {
            Ok(mut session) => {
                if let Some(params) = self.cfg.awg.as_ref() {
                    session.set_awg_transport(params.header(awg::TRANSPORT));
                }
                logging::debug(format_args!(
                    "wireguard[{}]: handshake complete (peer {pi})",
                    self.cfg.tag
                ));
                self.peers[pi].resolved = Some(src);
                self.install_session(pi, session);
                self.peers[pi].last_recv = Some(Instant::now());
                self.peers[pi].flush = Some(SessionFlush::Initiator);
                self.peers[pi].kick = false;
            }
            Err(e) => {
                logging::debug(format_args!(
                    "wireguard[{}]: handshake response rejected: {e}",
                    self.cfg.tag
                ));
                // A valid response can still arrive before the scheduled retry.
                self.peers[pi].hs = Some(hsrt);
                self.peers[pi].kick = true;
            }
        }
    }

    fn on_cookie(&mut self, msg: &[u8], recv_idx: u32, now: Instant) {
        let Some(&pi) = self.index_peer.get(&recv_idx) else {
            return;
        };
        let Some(hsrt) = self.peers[pi]
            .hs
            .as_ref()
            .filter(|hs| hs.hs.sender_index == recv_idx)
        else {
            return;
        };
        let peer_pub = self.peers[pi].endpoint.public_key;
        match noise::decrypt_cookie(msg, &peer_pub, &hsrt.hs.mac1(), recv_idx) {
            Ok(cookie) => {
                let expires_at = now + COOKIE_TTL;
                let next_retry = hsrt.retry_at.max(now);
                let follow_up = self.cfg.awg.is_some()
                    && !hsrt.cookie_follow_up_sent
                    && (next_retry >= expires_at || !self.can_retry_handshake(hsrt, next_retry));
                self.peers[pi].cookie = Some((cookie, expires_at));
                if follow_up {
                    // Complete the cookie exchange in this attempt when the
                    // scheduled retry cannot carry a valid cookie.
                    self.refresh_handshake(pi, now).cookie_follow_up_sent = true;
                }
            }
            Err(e) => {
                logging::debug(format_args!(
                    "wireguard[{}]: cookie reply rejected: {e}",
                    self.cfg.tag
                ));
            }
        }
    }

    fn on_transport(&mut self, msg: &[u8], recv_idx: u32, src: SocketAddr) {
        let Some(&pi) = self.index_peer.get(&recv_idx) else {
            return;
        };
        // Decrypt into a recycled buffer: the plaintext either leaves for the
        // caller channel or goes into device.rx, so a per-packet malloc here
        // would be pure churn — the pool behind device.free is the same one
        // the tx path refills.
        let mut plain = self.device.free.get_mut().pop().unwrap_or_default();
        let opened = self.peers[pi]
            .session
            .as_mut()
            .is_some_and(|s| s.open_into(msg, &mut plain));
        if !opened {
            self.recycle(plain);
            return;
        }
        self.accepted_transport(pi, msg.len(), src, plain);
    }

    fn accepted_transport(
        &mut self,
        pi: usize,
        wire_len: usize,
        src: SocketAddr,
        mut plain: Vec<u8>,
    ) {
        let s4 = self
            .cfg
            .awg
            .as_ref()
            .map_or(0, |a| a.padding(awg::TRANSPORT));
        self.peers[pi].udp_window = self.peers[pi].udp_window.max((s4 + wire_len) as u32);
        self.peers[pi].last_recv = Some(Instant::now());
        self.peers[pi].resolved = Some(src);
        if plain.is_empty() {
            self.recycle(plain);
            return; // keepalive
        }
        plain.truncate(noise::trim_ip_padding(&plain).len());
        let Some((src_ip, dst, proto, hdr_len)) = ip_info(&plain) else {
            self.recycle(plain);
            return;
        };
        if self.lpm(src_ip) != Some(pi) {
            logging::debug(format_args!(
                "wireguard[{}]: cryptokey routing dropped packet with src {src_ip} from peer {pi}",
                self.cfg.tag
            ));
            self.recycle(plain);
            return;
        }
        if self.cfg.awg.is_some() {
            let timeout = self.reactive_timeout();
            self.peers[pi].received_data(Instant::now(), timeout);
        }
        let is_local = match dst {
            IpAddr::V4(v4) => self.cfg.local_addr_v4 == Some(v4),
            IpAddr::V6(v6) => self.cfg.local_addr_v6 == Some(v6),
        };
        if !is_local {
            if let Some(dest_pi) = self.lpm(dst)
                && dest_pi != pi
            {
                let _ = self.xmit_to_peer(dest_pi, plain);
                return;
            }
            self.recycle(plain);
            return;
        }
        if proto == 17 && plain.len() >= hdr_len + 8 {
            let udp_len = u16::from_be_bytes([plain[hdr_len + 4], plain[hdr_len + 5]]) as usize;
            if udp_len < 8 || udp_len > plain.len() - hdr_len {
                self.recycle(plain);
                return;
            }
            let sport = u16::from_be_bytes([plain[hdr_len], plain[hdr_len + 1]]);
            let dport = u16::from_be_bytes([plain[hdr_len + 2], plain[hdr_len + 3]]);
            let sender = match self.udp.get(&dport) {
                Some(sess)
                    if sess.target.ip() == src_ip
                        && (sess.target.port() == sport || sess.target.port() == 0) =>
                {
                    Some(sess.to_caller.clone())
                }
                _ => None,
            };
            if let Some(sender) = sender {
                let out = plain[hdr_len + 8..hdr_len + udp_len].to_vec();
                self.recycle(plain);
                let _ = sender.try_send(out);
                return;
            }
        }
        self.device.rx.push_back(plain);
    }

    /// Return a buffer to the pool, capped like the tx path's refill.
    fn recycle(&mut self, buf: Vec<u8>) {
        if self.device.free.get_mut().len() < 64 {
            self.device.free.get_mut().push(buf);
        }
    }

    async fn flush_device_tx(&mut self) {
        // Offload handles a single peer and reserves counters before send.
        // Finish a new session's first send on the normal ordered path.
        while !self
            .peers
            .first()
            .is_some_and(|peer| peer.flush == Some(SessionFlush::Initiator))
            && self.offload_transport()
        {}
        if self.device.tx.is_empty() {
            return;
        }
        if let Some(sender) = &self.tx_sender {
            sender.fence();
        }
        // A poll hands over a run of packets at once: they are sealed one by
        // one as before and leave in batches, one syscall per batch rather
        // than per datagram. The datagrams and their order are unchanged.
        let mut outbox = std::mem::take(&mut self.outbox);
        while let Some(pkt) = self.device.tx.pop_front() {
            let pkt = match ip_dst(&pkt).and_then(|dst| self.lpm(dst)) {
                Some(pi) => self.xmit_to_peer_into(pi, pkt, Some(&mut outbox)),
                None => Some(pkt),
            };
            if let Some(pkt) = pkt
                && self.device.free.get_mut().len() < 64
            {
                self.device.free.get_mut().push(pkt);
            }
            if outbox.len() >= SEND_BATCH {
                self.send_outbox(&mut outbox);
            }
        }
        self.send_outbox(&mut outbox);
        self.outbox = outbox;
    }

    /// Send and empty `outbox`, in order, one socket family run at a time.
    fn send_outbox(&mut self, outbox: &mut Vec<(SocketAddr, Vec<u8>)>) {
        let mut start = 0;
        while start < outbox.len() {
            let v6 = outbox[start].0.is_ipv6();
            let end = outbox[start..]
                .iter()
                .position(|(addr, _)| addr.is_ipv6() != v6)
                .map_or(outbox.len(), |n| start + n);
            let sock = if v6 {
                self.sock_v6.as_deref()
            } else {
                Some(&*self.sock)
            };
            match sock {
                Some(sock) => {
                    send_datagrams(sock, &outbox[start..end], &self.cfg.tag, &mut self.udp_gso)
                }
                None => logging::debug(format_args!(
                    "wireguard[{}]: no ipv6 socket for {}",
                    self.cfg.tag, outbox[start].0
                )),
            }
            start = end;
        }
        self.wire_buffers
            .extend(outbox.drain(..).map(|(_, msg)| msg));
    }

    fn maintain_tcp(&mut self) -> bool {
        let mut drained_receive_window = false;
        let track_receive = self.receive_activity.is_some();
        let mut received_tcp = 0usize;
        let mut queued_tcp = 0usize;
        let mut receive_stalled = false;
        let now = Instant::now();
        let ids: Vec<u32> = self.tcp.keys().copied().collect();
        for id in ids {
            let Some(mut conn) = self.tcp.remove(&id) else {
                continue;
            };
            let mut remote_closed = conn.to_caller.is_none();
            let mut caller_gone = false;
            let state = {
                let sock = self.sockets.get_mut::<TcpSock<'static>>(conn.handle);
                let pending = conn.from_caller.iter().map(|(bytes, _)| bytes.len()).sum();
                conn.send_window.maintain(sock, now, pending);
                let mut received = 0;

                while let Some((front, _)) = conn.from_caller.front_mut() {
                    match sock.send_slice(front) {
                        Ok(0) => break,
                        Ok(n) if n >= front.len() => {
                            if let Some((_, consumed)) = conn.from_caller.pop_front() {
                                let _ = consumed.send(());
                            }
                        }
                        Ok(n) => {
                            let rest = front.split_off(n);
                            *front = rest;
                        }
                        Err(_) => {
                            conn.from_caller.clear();
                            break;
                        }
                    }
                }

                if conn.stash.is_none()
                    && let Some(to_caller) = &conn.to_caller
                {
                    loop {
                        // Copy directly from the TCP ring to the message.
                        // At a wrap, recv exposes the second span next time.
                        match sock.recv(|buf| {
                            let len = buf.len().min(SCRATCH_BUF);
                            (len, buf[..len].to_vec())
                        }) {
                            Ok(data) if data.is_empty() => break,
                            Ok(data) => {
                                received += data.len();
                                drained_receive_window = true;
                                match to_caller.try_send(data) {
                                    Ok(()) => {}
                                    Err(mpsc::error::TrySendError::Full(v)) => {
                                        // Flag first, then retry: either the retry
                                        // finds room or the pump wakes us.
                                        conn.stalled.store(true, Ordering::SeqCst);
                                        conn.stash = Some(v);
                                        break;
                                    }
                                    Err(mpsc::error::TrySendError::Closed(_)) => {
                                        caller_gone = true;
                                        break;
                                    }
                                }
                            }
                            Err(TcpRecvError::InvalidState) => break,
                            Err(TcpRecvError::Finished) => {
                                remote_closed = true;
                                break;
                            }
                        }
                    }
                }
                if track_receive {
                    received_tcp = received_tcp.saturating_add(received);
                    queued_tcp = queued_tcp.saturating_add(sock.recv_queue());
                    receive_stalled |= conn.stash.is_some();
                }
                conn.receive_window.maintain(sock, now, received);
                // The caller is gone: FIN the remote, or `finished` waits for
                // a remote FIN that can never arrive (we never sent one) and
                // the socket leaks in the set forever — three cancelled LuCI
                // pings used to be three leaked sockets and ports.
                if conn.caller_eof && conn.from_caller.is_empty() {
                    sock.close();
                }
                sock.state()
            };
            if let Some(stash) = conn.stash.take()
                && let Some(to_caller) = &conn.to_caller
            {
                match to_caller.try_send(stash) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(v)) => {
                        conn.stalled.store(true, Ordering::SeqCst);
                        conn.stash = Some(v);
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => caller_gone = true,
                }
            }
            if conn.to_caller.as_ref().is_some_and(mpsc::Sender::is_closed) {
                caller_gone = true;
            }

            if matches!(state, TcpState::Established | TcpState::CloseWait)
                && let Some(resp) = conn.resp.take()
            {
                let _ = resp.send(Ok(()));
                self.sockets
                    .get_mut::<TcpSock<'static>>(conn.handle)
                    .set_timeout(None);
            }

            let connect_failed = conn.resp.is_some()
                && (state == TcpState::Closed || conn.created.elapsed() >= CONNECT_TIMEOUT);
            // Drop only the receive sender after every byte (including the
            // held-back chunk) was queued. The caller can still write after
            // receiving EOF; retain the TCP socket until its FIN is acked.
            if remote_closed && conn.stash.is_none() {
                conn.to_caller.take();
            }
            let finished = caller_gone
                || (matches!(state, TcpState::Closed | TcpState::TimeWait)
                    && conn.stash.is_none()
                    && !self.sockets.get::<TcpSock<'static>>(conn.handle).can_recv());

            if connect_failed && let Some(resp) = conn.resp.take() {
                let _ = resp.send(Err(match state {
                    TcpState::Closed => "connection reset".to_string(),
                    _ => "connect timeout".to_string(),
                }));
            }
            if finished {
                if let Some(resp) = conn.resp.take() {
                    let _ = resp.send(Err("connection closed".into()));
                }
                self.sockets.remove(conn.handle);
            } else {
                self.tcp.insert(id, conn);
            }
        }
        if let Some(activity) = &mut self.receive_activity {
            activity.observe(now, received_tcp, queued_tcp, receive_stalled);
        }
        drained_receive_window
    }

    async fn maintain_peers(&mut self) {
        let now = Instant::now();
        for pi in 0..self.peers.len() {
            let traffic = self.peers[pi].kick || !self.peers[pi].pending.is_empty();
            if self.peers[pi].resolved.is_none() && traffic {
                self.resolve_peer(pi).await;
            }

            if let Some((_, exp)) = self.peers[pi].cookie
                && now >= exp
            {
                self.peers[pi].cookie = None;
            }

            self.maintain_handshake(pi, now);

            // AWG 3.x: keychain expiry = reject_after_time.Hi. The lifetime
            // runs from initiation, like the reference's REJECT_AFTER_TIME:
            // binding it to last_recv let a fresh handshake inherit a stale
            // timestamp and be killed on the very next tick, and let
            // keepalives pin a session past its key lifetime forever.
            let reject_after = self
                .cfg
                .awg
                .as_ref()
                .and_then(|a| a.reject_after_time)
                .map(|(_, hi)| Duration::from_secs(hi as u64))
                .unwrap_or(REJECT_AFTER_TIME);
            if self.peers[pi].session.is_some()
                && let Some(since) = self.peers[pi].session_since
                && now.duration_since(since) >= reject_after
            {
                self.clear_session(pi);
            }

            let want_session = self.peers[pi].kick || !self.peers[pi].pending.is_empty();
            if want_session && self.peers[pi].session.is_none() && self.peers[pi].hs.is_none() {
                self.start_hs(pi);
            }

            let rekey_after = self
                .cfg
                .awg
                .as_ref()
                .map(|a| awg::pick_secs(a.rekey_after_time, REKEY_AFTER_TIME.as_secs()))
                .unwrap_or(REKEY_AFTER_TIME);
            if self.peers[pi].session.is_some()
                && self.peers[pi].hs.is_none()
                && let Some(since) = self.peers[pi].session_since
                && now.duration_since(since) >= rekey_after
            {
                self.start_hs(pi);
            }

            if self.peers[pi].flush == Some(SessionFlush::Initiator)
                && self.peers[pi].session.is_some()
            {
                self.flush_pending(pi);
                if self.peers[pi].flush == Some(SessionFlush::Initiator) {
                    // Pending or newly emitted data can confirm this session.
                    // Only send an empty transport if neither was available.
                    self.peers[pi].flush = None;
                    self.send_keepalive(pi);
                }
            }

            if self.peers[pi].session.is_some()
                && self.peers[pi]
                    .reactive_keepalive
                    .is_some_and(|at| now >= at)
            {
                let another = self.peers[pi].another_keepalive;
                if let Some(msg) = self.seal_transport(pi, &[]) {
                    self.send_raw(pi, &msg);
                    self.wire_buffers.push(msg);
                    self.peers[pi].last_sent = Some(now);
                    if another {
                        self.peers[pi].reactive_keepalive = Some(now + self.reactive_timeout());
                    }
                }
            }

            if let Some(range) = self.peers[pi].endpoint.keepalive
                && self.peers[pi].session.is_some()
            {
                let interval = Duration::from_secs(awg::pick_opt(Some(range), 0) as u64);
                let due = self.peers[pi]
                    .last_sent
                    .is_none_or(|t| now.duration_since(t) >= interval);
                if due && self.peers[pi].hs.is_none() {
                    self.send_keepalive(pi);
                }
            }

            if self.peers[pi].flush == Some(SessionFlush::Responder)
                && self.peers[pi].session.is_some()
            {
                self.peers[pi].flush = None;
                self.send_keepalive(pi);
                self.flush_pending(pi);
            }
        }
    }

    fn next_deadline(&mut self) -> tokio::time::Instant {
        let now = Instant::now();
        let mut best: Option<Instant> = None;
        let mut consider = |t: Instant| {
            best = Some(match best {
                Some(b) if b < t => b,
                _ => t,
            });
        };
        for peer in &self.peers {
            if let Some(hs) = &peer.hs {
                consider(hs.retry_at);
            }
            if let Some((_, exp)) = peer.cookie {
                consider(exp);
            }
            if peer.session.is_some() {
                if let Some(at) = peer.reactive_keepalive {
                    consider(at);
                }
                if let Some(since) = peer.session_since {
                    let rekey = self
                        .cfg
                        .awg
                        .as_ref()
                        .and_then(|a| a.rekey_after_time)
                        .map(|(lo, _)| Duration::from_secs(lo as u64))
                        .unwrap_or(REKEY_AFTER_TIME);
                    let reject = self
                        .cfg
                        .awg
                        .as_ref()
                        .and_then(|a| a.reject_after_time)
                        .map(|(_, hi)| Duration::from_secs(hi as u64))
                        .unwrap_or(REJECT_AFTER_TIME);
                    if peer.hs.is_none() {
                        consider(since + rekey);
                    }
                    consider(since + reject);
                }
                if let Some(range) = peer.endpoint.keepalive {
                    let interval = Duration::from_secs(awg::pick_opt(Some(range), 0) as u64);
                    if let Some(sent) = peer.last_sent {
                        consider(sent + interval);
                    } else {
                        consider(now);
                    }
                }
            }
        }
        for conn in self.tcp.values() {
            if conn.resp.is_some() {
                consider(conn.created + CONNECT_TIMEOUT);
            }
            if let Some(at) = conn.send_window.deadline() {
                consider(at);
            }
            if let Some(at) = conn.receive_window.deadline() {
                consider(at);
            }
        }
        // smoltcp itself may want a poll — data maintain_tcp just pushed into
        // a socket waits for the next poll to hit the wire, and honouring
        // poll_at is what the tun inbound does for the same reason (tun.rs).
        // Without it an interactive reply sat in the socket for up to the 1s
        // default deadline below.
        let now_smol = SmolInstant::now();
        if let Some(at) = self.iface.poll_at(now_smol, &self.sockets) {
            let due = if at <= now_smol {
                Duration::from_millis(1)
            } else {
                Duration::from_micros((at - now_smol).total_micros()).min(Duration::from_millis(50))
            };
            consider(now + due);
        }
        let deadline = match best {
            Some(t) if t <= now => now + Duration::from_millis(50),
            Some(t) => t,
            None => now + Duration::from_secs(1),
        };
        tokio::time::Instant::from_std(deadline)
    }

    fn poll_stack(&mut self) -> PollResult {
        let now = SmolInstant::now();
        self.iface.poll(now, &mut self.device, &mut self.sockets)
    }
}

async fn run(
    cfg: Arc<WgConfig>,
    sock: Arc<UdpSocket>,
    sock_v6: Option<Arc<UdpSocket>>,
    mut rx: mpsc::Receiver<Cmd>,
    wake: Arc<tokio::sync::Notify>,
    receive_feedback: Option<Arc<AtomicBool>>,
    threaded_upload: bool,
) -> io::Result<()> {
    let mtu = cfg.mtu;
    let mut device = WgDevice::new(mtu);
    let mut iconfig = IfaceConfig::new(HardwareAddress::Ip);
    let mut seed = [0u8; 8];
    getrandom::fill(&mut seed).map_err(|e| io::Error::other(format!("getrandom: {e}")))?;
    iconfig.random_seed = u64::from_le_bytes(seed);
    let mut iface = Interface::new(iconfig, &mut device, SmolInstant::now());
    iface.update_ip_addrs(|list| {
        for cidr in &cfg.local_cidrs {
            let _ = list.push(*cidr);
        }
    });
    // Medium::Ip never consults the gateway, but default routes are required
    // so non-local destinations egress instead of being dropped.
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::UNSPECIFIED);
    let _ = iface
        .routes_mut()
        .add_default_ipv6_route(Ipv6Address::UNSPECIFIED);

    let udp_gso = if cfg.awg.is_some() {
        UdpGso::ShortTail
    } else {
        UdpGso::Equal
    };
    let mut stack = Stack {
        cfg,
        sock,
        sock_v6,
        device,
        iface,
        sockets: SocketSet::new(Vec::new()),
        peers: Vec::new(),
        index_peer: HashMap::new(),
        tcp: HashMap::new(),
        udp: HashMap::new(),
        next_port: EPHEMERAL_BASE,
        threaded_upload,
        tx_load: Default::default(),
        tx_sender: None,
        outbox: Vec::new(),
        wire_buffers: Vec::new(),
        udp_gso,
        receive_activity: receive_feedback.map(handoff::ReceiveActivity::new),
    };
    // Peer configs live in cfg (Arc) — materialize runtime state.
    let peer_cfgs = stack.cfg.peers.clone();
    stack.peers = peer_cfgs.into_iter().map(PeerRt::new).collect();

    let mut buf = vec![0u8; MAX_DATAGRAM];
    let mut buf_v6 = vec![0u8; MAX_DATAGRAM];
    let mut batch_rx = threaded_upload.then(rx_batch::Receiver::new);
    loop {
        // Bound each producer's batch so sustained traffic cannot starve
        // commands, TCP polling, or replies in this single-owner stack task.
        if let Some(receiver) = batch_rx.as_mut().filter(|_| {
            stack
                .receive_activity
                .as_ref()
                .is_some_and(handoff::ReceiveActivity::active)
        }) {
            receiver.drain_ready(&mut stack, &mut buf).await?;
        } else {
            for _ in 0..64 {
                let Ok((n, src)) = stack.sock.try_recv_from(&mut buf) else {
                    break;
                };
                stack.process_inbound(&buf[..n], src);
            }
        }
        let s6_recv = stack.sock_v6.clone();
        if let Some(s6) = &s6_recv {
            for _ in 0..64 {
                let Ok((n, src)) = s6.try_recv_from(&mut buf_v6) else {
                    break;
                };
                stack.process_inbound(&buf_v6[..n], src);
            }
        }
        for _ in 0..64 {
            let Ok(cmd) = rx.try_recv() else {
                break;
            };
            stack.process_cmd(cmd);
        }
        // Caller data must reach the sockets before the stack polls, or every
        // freshly written chunk waits a whole extra wake cycle on the wire.
        stack.maintain_tcp();
        stack.poll_stack();
        // Deliver bytes processed by this poll now, rather than waiting for
        // another UDP packet or a delayed-ACK timer to wake the task.
        if stack.maintain_tcp() {
            // If draining the receive ring reopened a full window, smoltcp
            // can acknowledge it now, in this batch, instead of waiting for
            // the 1 ms timer or for the sender to probe its closed window.
            stack
                .iface
                .poll_egress(SmolInstant::now(), &mut stack.device, &mut stack.sockets);
        }
        stack.flush_device_tx().await;
        stack.maintain_peers().await;
        let deadline = stack.next_deadline();
        let sock = Arc::clone(&stack.sock);
        let s6_opt = stack.sock_v6.as_ref().map(Arc::clone);
        tokio::select! {
            // a stalled connection's caller made room: move the held-back
            // data and let the stack reopen the receive window
            _ = wake.notified() => {}
            cmd = rx.recv() => match cmd {
                Some(cmd) => stack.process_cmd(cmd),
                None => return Ok(()),
            },
            res = sock.recv_from(&mut buf) => match res {
                Ok((n, src)) => stack.process_inbound(&buf[..n], src),
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
            },
            res = async {
                match &s6_opt {
                    Some(s) => s.recv_from(&mut buf_v6).await,
                    None => std::future::pending().await,
                }
            } => match res {
                Ok((n, src)) => stack.process_inbound(&buf_v6[..n], src),
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
            },
            _ = tokio::time::sleep_until(deadline) => {}
        }
    }
}

pub(super) enum UdpGso {
    #[cfg(target_os = "linux")]
    Disabled,
    Equal,
    ShortTail,
}

/// Largest number of datagrams handed to the kernel in one call.
const SEND_BATCH: usize = 64;

/// Send `items` in order. A full socket send buffer drops the rest, as a
/// single `try_send_to` per datagram dropped it before: the stack task must
/// never wait here, because it is also the one reading the sockets, and a
/// wait leaves incoming datagrams to overflow the receive buffer. Any other
/// error skips just that datagram.
fn send_datagrams(sock: &UdpSocket, items: &[(SocketAddr, Vec<u8>)], tag: &str, gso: &mut UdpGso) {
    let mut sent = 0;
    while sent < items.len() {
        let chunk = &items[sent..items.len().min(sent + SEND_BATCH)];
        match send_some(sock, chunk, gso) {
            Ok(n) => sent += n.max(1),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
            Err(e) => {
                logging::debug(format_args!("wireguard[{tag}]: udp send: {e}"));
                sent += 1;
            }
        }
    }
}

/// One `sendmmsg(2)`: how many of `chunk` (1..=SEND_BATCH) the kernel took.
#[cfg(target_os = "linux")]
pub(super) fn send_some(
    sock: &UdpSocket,
    chunk: &[(SocketAddr, Vec<u8>)],
    gso: &mut UdpGso,
) -> io::Result<usize> {
    use std::os::fd::AsRawFd;
    if chunk.len() == 1 {
        return sock.try_send_to(&chunk[0].1, chunk[0].0).map(|_| 1);
    }
    if !matches!(gso, UdpGso::Disabled) {
        let (addr, first) = &chunk[0];
        let len = first.len();
        let count = chunk
            .iter()
            .take_while(|(to, data)| to == addr && data.len() == len)
            .count()
            .min(65_535 / len.max(1));
        if count > 1 && len > 0 {
            // Account for the IPv6 and UDP headers at the IP size limit.
            const MAX_SHORT_TAIL_BYTES: usize = 65_535 - 40 - 8;
            // UDP_SEGMENT permits a shorter final datagram. Include at most
            // one, without crossing an address or the byte limit.
            if matches!(gso, UdpGso::ShortTail)
                && chunk.get(count).is_some_and(|(to, tail)| {
                    to == addr
                        && !tail.is_empty()
                        && tail.len() < len
                        && count * len + tail.len() <= MAX_SHORT_TAIL_BYTES
                })
            {
                match send_segmented(sock, &chunk[..=count], len as u16) {
                    Ok(()) => return Ok(count + 1),
                    Err(e) if e.raw_os_error() == Some(libc::EMSGSIZE) => {}
                    Err(e) if gso_unavailable(&e) => *gso = UdpGso::Equal,
                    Err(e) => return Err(e),
                }
            }
            match send_segmented(sock, &chunk[..count], len as u16) {
                Ok(()) => return Ok(count),
                Err(e) if gso_unavailable(&e) => {
                    // Retain equal-size GSO if only the short-tail send is
                    // unsupported. Otherwise retry with sendmmsg.
                    *gso = UdpGso::Disabled;
                }
                Err(e) => return Err(e),
            }
        }
    }
    let addrs: Vec<socket2::SockAddr> = chunk
        .iter()
        .map(|(addr, _)| socket2::SockAddr::from(*addr))
        .collect();
    let mut iovs: Vec<libc::iovec> = chunk
        .iter()
        .map(|(_, data)| libc::iovec {
            iov_base: data.as_ptr() as *mut libc::c_void,
            iov_len: data.len(),
        })
        .collect();
    // SAFETY: an all-zero mmsghdr is a valid empty header
    let mut hdrs: Vec<libc::mmsghdr> = (0..chunk.len())
        .map(|_| unsafe { std::mem::zeroed() })
        .collect();
    for (i, hdr) in hdrs.iter_mut().enumerate() {
        hdr.msg_hdr.msg_name = addrs[i].as_ptr() as *mut libc::c_void;
        hdr.msg_hdr.msg_namelen = addrs[i].len();
        // a raw pointer per element: indexing would reborrow the whole slice
        // and invalidate the pointers already taken
        hdr.msg_hdr.msg_iov = unsafe { iovs.as_mut_ptr().add(i) };
        hdr.msg_hdr.msg_iovlen = 1;
    }
    let fd = sock.as_raw_fd();
    sock.try_io(tokio::io::Interest::WRITABLE, || {
        // SAFETY: every header points at a live address and iovec above,
        // and the kernel only reads them
        let rc = unsafe { libc::sendmmsg(fd, hdrs.as_mut_ptr(), hdrs.len() as _, 0 as _) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(rc as usize)
        }
    })
}

#[cfg(target_os = "linux")]
fn gso_unavailable(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EINVAL | libc::EIO | libc::ENOPROTOOPT | libc::EOPNOTSUPP | libc::EMSGSIZE)
    )
}

/// Scatter/gather avoids joining the encrypted packets in another buffer.
/// UDP_SEGMENT makes the kernel emit each iovec as its original datagram.
#[cfg(target_os = "linux")]
fn send_segmented(
    sock: &UdpSocket,
    chunk: &[(SocketAddr, Vec<u8>)],
    segment_size: u16,
) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let addr = socket2::SockAddr::from(chunk[0].0);
    let mut iovs: Vec<libc::iovec> = chunk
        .iter()
        .map(|(_, data)| libc::iovec {
            iov_base: data.as_ptr() as *mut libc::c_void,
            iov_len: data.len(),
        })
        .collect();
    // usize gives cmsghdr its native alignment, including on 32-bit targets.
    let mut control = [0usize; 8];
    // SAFETY: zero is a valid empty msghdr. All referenced storage outlives
    // sendmsg, and the kernel only reads these payloads and socket address.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_name = addr.as_ptr() as *mut libc::c_void;
    message.msg_namelen = addr.len();
    message.msg_iov = iovs.as_mut_ptr();
    message.msg_iovlen = iovs.len() as _;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = unsafe { libc::CMSG_SPACE(2) } as _;
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&message);
        (*cmsg).cmsg_level = libc::SOL_UDP;
        (*cmsg).cmsg_type = libc::UDP_SEGMENT;
        (*cmsg).cmsg_len = libc::CMSG_LEN(2) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<u16>(), segment_size);
    }
    sock.try_io(tokio::io::Interest::WRITABLE, || {
        let rc = unsafe { libc::sendmsg(sock.as_raw_fd(), &message, 0) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    })
}

#[cfg(not(target_os = "linux"))]
fn send_some(
    sock: &UdpSocket,
    chunk: &[(SocketAddr, Vec<u8>)],
    _gso: &mut UdpGso,
) -> io::Result<usize> {
    sock.try_send_to(&chunk[0].1, chunk[0].0).map(|_| 1)
}

async fn resolve_host(host: &str, port: u16) -> io::Result<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    if let Some((dns, resolver)) = crate::dns::current_policy() {
        let addrs = match resolver {
            Some(tag) => dns.resolve_via(&tag, host).await?,
            None => dns.resolve(host).await?,
        };
        let ip = addrs
            .into_iter()
            .next()
            .ok_or_else(|| io::Error::other(format!("no address for {host}")))?;
        return Ok(SocketAddr::new(ip, port));
    }
    tokio::net::lookup_host((host, port))
        .await?
        .next()
        .ok_or_else(|| io::Error::other(format!("no address for {host}")))
}

async fn resolve_target(target: &Target) -> io::Result<SocketAddr> {
    match target {
        Target::Ip(addr) => Ok(*addr),
        Target::Domain(host, port) => resolve_host(host, *port).await,
    }
}

fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in header.chunks(2) {
        let word = u16::from_be_bytes([chunk[0], *chunk.get(1).unwrap_or(&0)]);
        sum += word as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Wrap a payload into an IPv4/UDP packet (checksums: header computed, UDP
/// left zero — legal for IPv4).
fn build_ipv4_udp(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let total = 20 + 8 + payload.len();
    let mut pkt = Vec::with_capacity(total);
    pkt.extend_from_slice(&[
        0x45,
        0x00,
        (total >> 8) as u8,
        total as u8,
        0x00,
        0x00, // id
        0x00,
        0x00, // flags/frag
        64,   // ttl
        17,   // udp
        0x00,
        0x00, // checksum (filled below)
    ]);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    let csum = ipv4_checksum(&pkt[..20]);
    pkt[10] = (csum >> 8) as u8;
    pkt[11] = csum as u8;
    let ulen = 8 + payload.len();
    pkt.extend_from_slice(&sport.to_be_bytes());
    pkt.extend_from_slice(&dport.to_be_bytes());
    pkt.extend_from_slice(&(ulen as u16).to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00]); // udp checksum: not used (IPv4)
    pkt.extend_from_slice(payload);
    pkt
}

fn ipv6_udp_checksum(src: Ipv6Addr, dst: Ipv6Addr, sport: u16, dport: u16, payload: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in src.octets().chunks(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    for chunk in dst.octets().chunks(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    let ulen = (8 + payload.len()) as u32;
    sum += (ulen >> 16) & 0xffff;
    sum += ulen & 0xffff;
    sum += 17u32; // next header (UDP)

    sum += sport as u32;
    sum += dport as u32;
    sum += ulen & 0xffff;

    for chunk in payload.chunks(2) {
        let b1 = chunk[0];
        let b2 = *chunk.get(1).unwrap_or(&0);
        sum += u16::from_be_bytes([b1, b2]) as u32;
    }

    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let res = !(sum as u16);
    if res == 0 { 0xffff } else { res }
}

/// Wrap a payload into an IPv6/UDP packet with RFC-compliant checksum.
fn build_ipv6_udp(src: Ipv6Addr, dst: Ipv6Addr, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let ulen = 8 + payload.len();
    let total = 40 + ulen;
    let mut pkt = Vec::with_capacity(total);
    pkt.extend_from_slice(&[
        0x60, 0x00, 0x00, 0x00, // Version 6, Traffic Class 0, Flow Label 0
    ]);
    pkt.extend_from_slice(&(ulen as u16).to_be_bytes()); // Payload Length
    pkt.push(17); // Next Header: UDP
    pkt.push(64); // Hop Limit
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    pkt.extend_from_slice(&sport.to_be_bytes());
    pkt.extend_from_slice(&dport.to_be_bytes());
    pkt.extend_from_slice(&(ulen as u16).to_be_bytes());
    let csum = ipv6_udp_checksum(src, dst, sport, dport, payload);
    pkt.extend_from_slice(&csum.to_be_bytes());
    pkt.extend_from_slice(payload);
    pkt
}

/// Parse an IP packet header (v4 or v6): `(src, dst, protocol, header_len)`.
fn ip_info(pkt: &[u8]) -> Option<(IpAddr, IpAddr, u8, usize)> {
    if pkt.is_empty() {
        return None;
    }
    match pkt[0] >> 4 {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let hdr_len = (pkt[0] & 0x0f) as usize * 4;
            if hdr_len < 20 || pkt.len() < hdr_len {
                return None;
            }
            let src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
            let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
            Some((IpAddr::V4(src), IpAddr::V4(dst), pkt[9], hdr_len))
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            let mut src = [0u8; 16];
            src.copy_from_slice(&pkt[8..24]);
            let mut dst = [0u8; 16];
            dst.copy_from_slice(&pkt[24..40]);
            let proto = pkt[6]; // Next Header
            Some((
                IpAddr::V6(Ipv6Addr::from(src)),
                IpAddr::V6(Ipv6Addr::from(dst)),
                proto,
                40,
            ))
        }
        _ => None,
    }
}

fn ip_dst(pkt: &[u8]) -> Option<IpAddr> {
    ip_info(pkt).map(|(_, dst, _, _)| dst)
}

#[allow(dead_code)]
fn ipv4_info(pkt: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr, u8, usize)> {
    match ip_info(pkt)? {
        (IpAddr::V4(src), IpAddr::V4(dst), proto, hdr) => Some((src, dst, proto, hdr)),
        _ => None,
    }
}

#[allow(dead_code)]
fn ipv4_dst(pkt: &[u8]) -> Option<Ipv4Addr> {
    ipv4_info(pkt).map(|(_, dst, _, _)| dst)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn parallel_rx_commits_in_arrival_order_after_authentication() {
        let (mut stack, sender) = compat_stack(json!({})).await;
        let mut peer = compat_session(&mut stack);
        let mut probe = rx_batch::Receiver::new();
        let (tx, rx) = oneshot::channel();
        stack.process_cmd(Cmd::UdpOpen {
            target: "10.66.66.1:1234".parse().unwrap(),
            resp: tx,
        });
        let (port, mut delivered) = rx.await.unwrap().unwrap();
        let mut packets = Vec::new();
        for i in 0u8..9 {
            let inner = build_ipv4_udp(
                Ipv4Addr::new(10, 66, 66, 1),
                Ipv4Addr::new(10, 66, 66, 2),
                1234,
                port,
                &[i],
            );
            let mut wire = Vec::new();
            assert!(peer.seal_into(&inner, inner.len().next_multiple_of(16), 0, &mut wire));
            packets.push(wire);
        }
        let mut invalid = packets[3].clone();
        *invalid.last_mut().unwrap() ^= 1;
        // Nonzero reserved bytes take the ordinary path and must flush the prefix first.
        packets[8][1..4].copy_from_slice(&[9, 8, 7]);
        let order = [
            &packets[0],
            &packets[2],
            &invalid,
            &packets[1],
            &packets[3],
            &packets[2],
            &packets[4],
            &packets[8],
            &packets[7],
            &packets[6],
            &packets[5],
        ];
        for data in order {
            sender
                .send_to(data, stack.sock.local_addr().unwrap())
                .await
                .unwrap();
        }
        stack.sock.readable().await.unwrap();
        probe
            .drain_ready(&mut stack, &mut vec![0; 65536])
            .await
            .unwrap();
        for i in [0u8, 2, 1, 3, 4, 8, 7, 6, 5] {
            assert_eq!(delivered.try_recv().unwrap().as_slice(), &[i]);
        }
        assert!(delivered.try_recv().is_err());
    }

    #[tokio::test]
    async fn awg_parallel_rx_commits_after_authentication_with_s4_and_h4() {
        let (mut stack, sender) = compat_stack(json!({"s4":16,"h4":44040404})).await;
        let mut peer = compat_session(&mut stack);
        peer.set_awg_transport((44040404, 44040404));
        let mut probe = rx_batch::Receiver::new();
        let (tx, rx) = oneshot::channel();
        stack.process_cmd(Cmd::UdpOpen {
            target: "10.66.66.1:1234".parse().unwrap(),
            resp: tx,
        });
        let (port, mut delivered) = rx.await.unwrap().unwrap();
        let mut packets = Vec::new();
        for i in 0u8..9 {
            let inner = build_ipv4_udp(
                Ipv4Addr::new(10, 66, 66, 1),
                Ipv4Addr::new(10, 66, 66, 2),
                1234,
                port,
                &[i],
            );
            let mut wire = Vec::new();
            assert!(peer.seal_into(&inner, inner.len().next_multiple_of(16), 16, &mut wire));
            packets.push(wire);
        }
        let mut invalid = packets[3].clone();
        *invalid.last_mut().unwrap() ^= 1;
        // An AWG junk packet breaks the batch and must preserve delivery order.
        let junk = vec![0x33; 55];
        let order = [
            &packets[0],
            &packets[2],
            &invalid,
            &packets[1],
            &packets[3],
            &packets[2],
            &packets[4],
            &junk,
            &packets[8],
            &packets[7],
            &packets[6],
            &packets[5],
        ];
        for data in order {
            sender
                .send_to(data, stack.sock.local_addr().unwrap())
                .await
                .unwrap();
        }
        stack.sock.readable().await.unwrap();
        probe
            .drain_ready(&mut stack, &mut vec![0; 65536])
            .await
            .unwrap();
        for i in [0u8, 2, 1, 3, 4, 8, 7, 6, 5] {
            assert_eq!(delivered.try_recv().unwrap().as_slice(), &[i]);
        }
        assert!(delivered.try_recv().is_err());
    }

    #[tokio::test]
    async fn byte_gate_large_ready_prefix_and_short_tail_preserve_delivery() {
        for awg in [false, true] {
            let extra = if awg {
                json!({"s4":16,"h4":44040404})
            } else {
                json!({})
            };
            let (mut stack, sender) = compat_stack(extra).await;
            let mut peer = compat_session(&mut stack);
            if awg {
                peer.set_awg_transport((44040404, 44040404));
            }
            let mut probe = rx_batch::Receiver::new();
            let (tx, rx) = oneshot::channel();
            stack.process_cmd(Cmd::UdpOpen {
                target: "10.66.66.1:1234".parse().unwrap(),
                resp: tx,
            });
            let (port, mut delivered) = rx.await.unwrap().unwrap();
            for amount in [20u8, 1] {
                for i in 0..amount {
                    let payload = vec![i; 1200];
                    let ip = build_ipv4_udp(
                        Ipv4Addr::new(10, 66, 66, 1),
                        Ipv4Addr::new(10, 66, 66, 2),
                        1234,
                        port,
                        &payload,
                    );
                    let mut wire = Vec::new();
                    assert!(peer.seal_into(
                        &ip,
                        ip.len().next_multiple_of(16),
                        if awg { 16 } else { 0 },
                        &mut wire
                    ));
                    sender
                        .send_to(&wire, stack.sock.local_addr().unwrap())
                        .await
                        .unwrap();
                }
                stack.sock.readable().await.unwrap();
                probe
                    .drain_ready(&mut stack, &mut vec![0; 65536])
                    .await
                    .unwrap();
                for i in 0..amount {
                    assert_eq!(delivered.try_recv().unwrap(), vec![i; 1200]);
                }
                assert!(delivered.try_recv().is_err());
            }
        }
    }
    pub(super) async fn compat_stack(extra: Value) -> (Stack, UdpSocket) {
        use base64::Engine;
        let mut obj = wg_obj(extra);
        let public = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([2; 32]));
        obj.get_mut("peers").unwrap()[0]["public_key"] =
            json!(base64::engine::general_purpose::STANDARD.encode(public.as_bytes()));
        let wg = WireGuard::build(&obj, "test").unwrap();
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        sock.writable().await.unwrap();
        let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut device = WgDevice::new(1408);
        let iface = Interface::new(
            IfaceConfig::new(HardwareAddress::Ip),
            &mut device,
            SmolInstant::now(),
        );
        let mut peer = PeerRt::new(wg.cfg.peers[0].clone());
        peer.resolved = Some(sink.local_addr().unwrap());
        let stack = Stack {
            cfg: Arc::new(wg.cfg),
            sock,
            sock_v6: None,
            device,
            iface,
            sockets: SocketSet::new(Vec::new()),
            peers: vec![peer],
            index_peer: HashMap::new(),
            tcp: HashMap::new(),
            udp: HashMap::new(),
            next_port: EPHEMERAL_BASE,
            threaded_upload: false,
            tx_load: Default::default(),
            tx_sender: None,
            outbox: Vec::new(),
            wire_buffers: Vec::new(),
            udp_gso: UdpGso::Equal,
            receive_activity: None,
        };
        (stack, sink)
    }

    pub(super) fn compat_session(stack: &mut Stack) -> noise::Session {
        assert!(stack.start_hs(0));
        let hs = &stack.peers[0].hs.as_ref().unwrap().hs;
        let public = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([2; 32]));
        let init = noise::process_initiation(&[2; 32], public.as_bytes(), hs.initiation()).unwrap();
        let (response, session) = noise::build_response(&init, &[2; 32], None, 2);
        let index = hs.sender_index;
        stack.on_response(&response, index, stack.peers[0].resolved.unwrap());
        assert!(stack.peers[0].session.is_some());
        session
    }

    #[tokio::test]
    async fn handshake_confirmation_prefers_staged_data_then_ready_tcp() {
        for (profile, prefix) in [(json!({}), 0), (json!({"s4": 16}), 16)] {
            let (mut stack, sink) = compat_stack(profile).await;
            let src = Ipv4Addr::new(10, 66, 66, 2);
            let dst = Ipv4Addr::new(10, 66, 66, 1);
            let queued = build_ipv4_udp(src, dst, 123, 456, b"staged");
            assert!(stack.xmit_to_peer(0, queued.clone()).is_none());
            let mut server = compat_session(&mut stack);
            stack.iface.update_ip_addrs(|addrs| {
                addrs.push(IpCidr::new(IpAddress::Ipv4(src), 24)).unwrap();
            });
            let (to_caller, _received) = mpsc::channel(1);
            let (resp, _connected) = oneshot::channel();
            stack.process_cmd(Cmd::TcpConnect {
                id: 1,
                dst: SocketAddr::from((dst, 443)),
                to_caller,
                stalled: Arc::new(AtomicBool::new(false)),
                resp,
            });
            stack.poll_stack();
            assert_eq!(stack.device.tx.len(), 1);
            stack.flush_device_tx().await;
            stack.maintain_peers().await;

            let mut wire = [0; 512];
            tokio::time::timeout(Duration::from_secs(2), async {
                sink.recv(&mut wire).await.unwrap(); // initiation
                let n = sink.recv(&mut wire).await.unwrap();
                let data = server.open(&wire[prefix..n]).unwrap();
                assert_eq!(noise::trim_ip_padding(&data), queued.as_slice());
                assert_eq!(
                    u64::from_le_bytes(wire[prefix + 8..prefix + 16].try_into().unwrap()),
                    0
                );

                let n = sink.recv(&mut wire).await.unwrap();
                let syn = server.open(&wire[prefix..n]).unwrap();
                let (_, _, protocol, ip_len) = ip_info(&syn).unwrap();
                assert_eq!(protocol, 6);
                assert_ne!(syn[ip_len + 13] & 0x02, 0);
                assert_eq!(
                    u64::from_le_bytes(wire[prefix + 8..prefix + 16].try_into().unwrap()),
                    1
                );
            })
            .await
            .unwrap();
            assert!(stack.peers[0].pending.is_empty());
            assert!(stack.peers[0].flush.is_none());
            assert_eq!(
                sink.try_recv(&mut wire).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
    }

    #[tokio::test]
    async fn handshake_confirmation_sends_one_empty_packet_when_idle() {
        let (mut stack, sink) = compat_stack(json!({})).await;
        let mut server = compat_session(&mut stack);
        // Even when a persistent keepalive is due, one transport suffices.
        stack.maintain_peers().await;
        stack.maintain_peers().await;

        let mut wire = [0; 512];
        tokio::time::timeout(Duration::from_secs(2), async {
            sink.recv(&mut wire).await.unwrap(); // initiation
            let n = sink.recv(&mut wire).await.unwrap();
            assert_eq!(n, 32);
            assert!(server.open(&wire[..n]).unwrap().is_empty());
            assert_eq!(u64::from_le_bytes(wire[8..16].try_into().unwrap()), 0);
        })
        .await
        .unwrap();
        assert!(stack.peers[0].flush.is_none());
        assert_eq!(
            sink.try_recv(&mut wire).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[tokio::test]
    async fn handshake_timeout_rebuilds_initiation_and_retires_pending_index() {
        let (mut stack, _sink) = compat_stack(json!({})).await;
        compat_session(&mut stack);
        let live_index = stack.peers[0].session.as_ref().unwrap().local_index;
        assert!(stack.start_hs(0));
        stack.peers[0].pending.push_back(vec![1, 2, 3]);

        let previous = stack.peers[0].hs.as_ref().unwrap();
        let previous_index = previous.hs.sender_index;
        let started = previous.started;
        let max_attempts = previous.max_attempts;
        let due = previous.retry_at;
        let server_secret = [2; 32];
        let server_public =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(server_secret));
        let initial = noise::process_initiation(
            &server_secret,
            server_public.as_bytes(),
            previous.hs.initiation(),
        )
        .unwrap();
        let (delayed_response, _) = noise::build_response(&initial, &server_secret, None, 2);

        stack.maintain_handshake(0, due);
        let current = stack.peers[0].hs.as_ref().unwrap();
        assert_eq!(current.started, started);
        assert_eq!(current.max_attempts, max_attempts);
        assert_eq!(current.attempt, 2);
        assert!(current.retry_at >= due + REKEY_TIMEOUT);
        let current_index = current.hs.sender_index;
        assert_ne!(current_index, previous_index);
        assert_eq!(stack.index_peer.get(&current_index), Some(&0));
        assert!(!stack.index_peer.contains_key(&previous_index));
        assert_eq!(stack.index_peer.get(&live_index), Some(&0));
        assert_eq!(
            stack.peers[0].session.as_ref().unwrap().local_index,
            live_index
        );
        assert_eq!(
            stack.peers[0].pending.front().unwrap().as_slice(),
            [1, 2, 3]
        );
        let retried = noise::process_initiation(
            &server_secret,
            server_public.as_bytes(),
            current.hs.initiation(),
        )
        .unwrap();
        assert_ne!(retried.e_pub, initial.e_pub);
        let (response, _) = noise::build_response(&retried, &server_secret, None, 2);

        let src = stack.peers[0].resolved.unwrap();
        stack.on_response(&delayed_response, previous_index, src);
        assert_eq!(
            stack.peers[0].hs.as_ref().unwrap().hs.sender_index,
            current_index
        );
        stack.on_response(&response, current_index, src);
        assert!(stack.peers[0].hs.is_none());
        assert_eq!(
            stack.peers[0].session.as_ref().unwrap().local_index,
            current_index
        );
        assert!(!stack.index_peer.contains_key(&live_index));

        assert!(stack.start_hs(0));
        let last_attempt = stack.peers[0].hs.as_mut().unwrap();
        last_attempt.attempt = last_attempt.max_attempts;
        let last_index = last_attempt.hs.sender_index;
        let exhausted_at = last_attempt.retry_at;
        stack.maintain_handshake(0, exhausted_at);
        assert!(stack.peers[0].hs.is_none());
        assert!(stack.peers[0].pending.is_empty());
        assert!(!stack.index_peer.contains_key(&last_index));
        assert_eq!(stack.index_peer.get(&current_index), Some(&0));
    }

    #[tokio::test]
    async fn udp_transport_padding_is_removed_for_ipv4_ipv6_and_protected_awg() {
        use base64::Engine;
        for protected in [false, true] {
            let extra = if protected {
                json!({"s1":16,"s2":16,"s3":16,"s4":16,"header_protection_key":base64::engine::general_purpose::STANDARD.encode([3;32])})
            } else {
                json!({})
            };
            let (mut stack, _sink) = compat_stack(extra).await;
            let mut server = compat_session(&mut stack);
            Arc::make_mut(&mut stack.cfg).local_addr_v6 = Some("fd00::2".parse().unwrap());
            stack.peers[0].endpoint.allowed_ips_v6.push((0, 0));
            let source = stack.peers[0].resolved.unwrap();
            for ipv6 in [false, true] {
                let target = if ipv6 {
                    "[fd00::1]:1234"
                } else {
                    "10.66.66.1:1234"
                };
                let (resp, wait) = oneshot::channel();
                stack.process_cmd(Cmd::UdpOpen {
                    target: target.parse().unwrap(),
                    resp,
                });
                let (port, mut replies) = wait.await.unwrap().unwrap();
                for size in [0, 1, 4, 8, 15, 16, 17, 20, 64, 1232] {
                    let payload: Vec<_> = (0..size).map(|n| (n % 251) as u8).collect();
                    let packet = if ipv6 {
                        build_ipv6_udp(
                            "fd00::1".parse().unwrap(),
                            "fd00::2".parse().unwrap(),
                            1234,
                            port,
                            &payload,
                        )
                    } else {
                        build_ipv4_udp(
                            Ipv4Addr::new(10, 66, 66, 1),
                            Ipv4Addr::new(10, 66, 66, 2),
                            1234,
                            port,
                            &payload,
                        )
                    };
                    for extra in [0, 7, 64] {
                        let prefix = if protected { 16 } else { 0 };
                        let padded = packet.len().next_multiple_of(16) + extra;
                        let mut wire = Vec::new();
                        assert!(server.seal_into(&packet, padded, prefix, &mut wire));
                        if protected {
                            let (nonce, msg) = wire.split_at_mut(prefix);
                            awg::fill_random(nonce);
                            awg::mask_header(&[3; 32], nonce, &mut msg[..16]);
                        }
                        stack.process_inbound(&wire, source);
                        assert_eq!(
                            replies.try_recv().unwrap(),
                            payload,
                            "v6={ipv6}, protected={protected}, size={size}, padding={extra}"
                        );
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn received_sources_belong_to_the_longest_matching_peer() {
        let (mut stack, sender) = compat_stack(json!({})).await;
        let source = sender.local_addr().unwrap();
        let v4 = Ipv4Addr::new(10, 66, 66, 1);
        let v6: Ipv6Addr = "fd00::1".parse().unwrap();
        let local6: Ipv6Addr = "fd00::2".parse().unwrap();
        Arc::make_mut(&mut stack.cfg).local_addr_v6 = Some(local6);
        stack.peers[0].endpoint.allowed_ips_v6 = vec![(0, 0)];
        let mut specific = stack.peers[0].endpoint.clone();
        specific.allowed_ips_v4 = vec![(u32::from(v4), 32)];
        specific.allowed_ips_v6 = vec![(u128::from(v6), 128)];
        stack.peers.push(PeerRt::new(specific));
        for packet in [
            build_ipv4_udp(v4, stack.cfg.local_addr_v4.unwrap(), 53, 50000, b"v4"),
            build_ipv6_udp(v6, local6, 53, 50000, b"v6"),
        ] {
            stack.accepted_transport(0, packet.len(), source, packet.clone());
            assert!(stack.device.rx.is_empty());
            stack.accepted_transport(1, packet.len(), source, packet.clone());
            assert_eq!(stack.device.rx.pop_front(), Some(packet));
        }
    }

    #[tokio::test]
    async fn udp_length_cannot_expose_bytes_outside_the_ip_packet() {
        let (mut stack, _sink) = compat_stack(json!({})).await;
        let mut server = compat_session(&mut stack);
        let source = stack.peers[0].resolved.unwrap();
        let (resp, wait) = oneshot::channel();
        stack.process_cmd(Cmd::UdpOpen {
            target: "10.66.66.1:1234".parse().unwrap(),
            resp,
        });
        let (port, mut replies) = wait.await.unwrap().unwrap();
        for bad_length in [0u16, 7, 17, 65535] {
            let mut packet = build_ipv4_udp(
                Ipv4Addr::new(10, 66, 66, 1),
                Ipv4Addr::new(10, 66, 66, 2),
                1234,
                port,
                &[1; 8],
            );
            packet[24..26].copy_from_slice(&bad_length.to_be_bytes());
            let wire = server.seal(&packet).unwrap();
            stack.process_inbound(&wire, source);
            assert!(matches!(
                replies.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ));
        }
    }

    #[tokio::test]
    async fn awg_compat_protected_transport_larger_prefix_and_bounded_window() {
        use base64::Engine;
        for prefix in [12, 16, 64] {
            let (mut stack, _sink) =
                compat_stack(json!({"s1":prefix,"s2":prefix,"s3":prefix,"s4":prefix,
                "header_protection_key":base64::engine::general_purpose::STANDARD.encode([3;32]),
                "content_padding_addition":100}))
                .await;
            let mut server = compat_session(&mut stack);
            let mut packet = build_ipv4_udp(
                Ipv4Addr::new(10, 66, 66, 2),
                Ipv4Addr::new(10, 66, 66, 1),
                123,
                456,
                &[7; 372],
            );
            assert_eq!(packet.len(), 400);
            let wire = stack.seal_transport(0, &packet).unwrap();
            assert_eq!(wire.len(), 500usize.max(prefix + 32 + packet.len()));
            assert_eq!(
                stack.peers[0].udp_window,
                500u32.max((prefix + 32 + packet.len()) as u32)
            );
            let mut message = wire[prefix..].to_vec();
            awg::mask_header(&[3; 32], &wire[..12], &mut message[..16]);
            assert_eq!(
                noise::trim_ip_padding(&server.open(&message).unwrap()),
                packet
            );
            // Forged unauthenticated transport cannot enlarge the padding budget.
            packet.resize(2000, 0);
            let mut ciphertext = server.seal(&packet).unwrap();
            *ciphertext.last_mut().unwrap() ^= 1; // invalid authentication tag
            let mut forged = vec![0x55; prefix];
            awg::mask_header(&[3; 32], &forged[..12], &mut ciphertext[..16]);
            forged.extend_from_slice(&ciphertext);
            let before = stack.peers[0].udp_window;
            stack.process_inbound(&forged, stack.peers[0].resolved.unwrap());
            assert_eq!(stack.peers[0].udp_window, before);
        }
    }

    fn handshake_cookie_reply(stack: &Stack, cookie: &[u8; 16]) -> (u32, Vec<u8>) {
        use blake2::Digest;
        use chacha20poly1305::{
            KeyInit, XChaCha20Poly1305, XNonce,
            aead::{Aead, Payload},
        };
        let hs = &stack.peers[0].hs.as_ref().unwrap().hs;
        let index = hs.sender_index;
        let mut input = b"cookie--".to_vec();
        input.extend_from_slice(&stack.peers[0].endpoint.public_key);
        let key = blake2::Blake2s256::digest(&input);
        let cipher = XChaCha20Poly1305::new_from_slice(&key).unwrap();
        let nonce = [8; 24];
        let encrypted = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: cookie,
                    aad: &hs.mac1(),
                },
            )
            .unwrap();
        let mut msg = 3u32.to_le_bytes().to_vec();
        msg.extend_from_slice(&index.to_le_bytes());
        msg.extend_from_slice(&nonce);
        msg.extend_from_slice(&encrypted);
        (index, msg)
    }

    fn assert_initiation_mac2(hs: &mut noise::Handshake, cookie: &[u8; 16]) {
        let authenticated = hs.initiation().to_vec();
        assert_ne!(&authenticated[authenticated.len() - 16..], &[0; 16]);
        hs.set_cookie(cookie);
        assert_eq!(hs.initiation(), authenticated);
    }

    #[tokio::test]
    async fn awg_compat_cookie_is_consumed_even_when_challenges_disabled() {
        let (mut stack, _sink) =
            compat_stack(json!({"disable_cookies":true,"rekey_timeout":50})).await;
        assert!(stack.start_hs(0));
        let retry_at = stack.peers[0].hs.as_ref().unwrap().retry_at;
        let (index, msg) = handshake_cookie_reply(&stack, &[9; 16]);
        stack.on_cookie(&msg, index, Instant::now());
        let cookie = stack.peers[0].cookie.unwrap();
        assert_eq!(cookie.0, [9; 16]);
        let pending = stack.peers[0].hs.as_ref().unwrap();
        assert_eq!(pending.retry_at, retry_at);
        assert_eq!(pending.attempt, 1);
        assert_eq!(pending.hs.sender_index, index);
        let delay = retry_at.duration_since(Instant::now());
        assert!(delay >= Duration::from_secs(49) && delay < Duration::from_secs(51));

        stack.maintain_handshake(0, retry_at);
        stack.on_cookie(&msg, index, retry_at);
        assert_eq!(stack.peers[0].cookie, Some(cookie));
        let fresh = &mut stack.peers[0].hs.as_mut().unwrap().hs;
        assert_ne!(fresh.sender_index, index);
        assert_initiation_mac2(fresh, &cookie.0);
    }

    #[tokio::test]
    async fn awg_cookie_follow_up_is_bounded_when_scheduled_retry_cannot_use_cookie() {
        for config in [
            json!({"max_handshake_attempts":1, "rekey_timeout":5}),
            json!({"rekey_timeout":100}),
            json!({"max_handshake_attempts":3, "rekey_timeout":180}),
        ] {
            let (mut stack, _sink) = compat_stack(config).await;
            let timeout = stack.handshake_timeout();
            assert!(stack.start_hs(0));
            let pending = stack.peers[0].hs.as_ref().unwrap();
            let started = pending.started;
            let max_attempts = pending.max_attempts;
            let (first_index, first_reply) = handshake_cookie_reply(&stack, &[9; 16]);
            let before = Instant::now();
            stack.on_cookie(&first_reply, first_index, before);

            let follow_up = stack.peers[0].hs.as_mut().unwrap();
            assert!(follow_up.cookie_follow_up_sent);
            assert_eq!(follow_up.started, started);
            assert_eq!(follow_up.attempt, 1);
            assert_eq!(follow_up.max_attempts, max_attempts);
            let retry_at = follow_up.retry_at;
            assert!(retry_at >= before + timeout);
            assert_initiation_mac2(&mut follow_up.hs, &[9; 16]);

            let (current_index, second_reply) = handshake_cookie_reply(&stack, &[10; 16]);
            assert_ne!(current_index, first_index);
            assert!(!stack.index_peer.contains_key(&first_index));
            assert_eq!(stack.index_peer.get(&current_index), Some(&0));
            stack.on_cookie(&second_reply, current_index, Instant::now());
            assert_eq!(stack.peers[0].cookie.unwrap().0, [10; 16]);
            let pending = stack.peers[0].hs.as_ref().unwrap();
            assert_eq!(pending.retry_at, retry_at);
            assert_eq!(pending.attempt, 1);
            assert_eq!(pending.hs.sender_index, current_index);

            stack.maintain_handshake(0, retry_at);
            let pending = stack.peers[0].hs.as_ref();
            if timeout > COOKIE_TTL {
                let retry = pending.unwrap();
                assert!(!retry.cookie_follow_up_sent);
                assert_eq!(retry.attempt, 2);
                let unauthenticated = retry.hs.initiation();
                assert_eq!(&unauthenticated[unauthenticated.len() - 16..], &[0; 16]);

                let (retry_index, new_challenge) = handshake_cookie_reply(&stack, &[11; 16]);
                stack.on_cookie(&new_challenge, retry_index, retry_at);
                let follow_up = stack.peers[0].hs.as_mut().unwrap();
                assert!(follow_up.cookie_follow_up_sent);
                assert_eq!(follow_up.started, started);
                assert_eq!(follow_up.attempt, 2);
                let follow_up_index = follow_up.hs.sender_index;
                let follow_up_deadline = follow_up.retry_at;
                assert_ne!(follow_up_index, retry_index);
                assert!(!stack.index_peer.contains_key(&retry_index));
                assert_initiation_mac2(&mut follow_up.hs, &[11; 16]);

                let (_, repeated_challenge) = handshake_cookie_reply(&stack, &[12; 16]);
                stack.on_cookie(&repeated_challenge, follow_up_index, retry_at);
                let hs = stack.peers[0].hs.as_ref().unwrap();
                assert_eq!(hs.hs.sender_index, follow_up_index);
                assert_eq!(hs.retry_at, follow_up_deadline);
                assert_eq!(hs.attempt, 2);

                let server_secret = [2; 32];
                let server_public =
                    x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(server_secret));
                let initiation = noise::process_initiation(
                    &server_secret,
                    server_public.as_bytes(),
                    hs.hs.initiation(),
                )
                .unwrap();
                let (response, _) = noise::build_response(&initiation, &server_secret, None, 2);
                stack.on_response(&response, follow_up_index, stack.peers[0].resolved.unwrap());
                assert!(stack.peers[0].hs.is_none());
                assert_eq!(
                    stack.peers[0].session.as_ref().unwrap().local_index,
                    follow_up_index
                );
            } else {
                assert!(pending.is_none());
            }
            assert!(!stack.index_peer.contains_key(&current_index));
        }
    }

    #[tokio::test]
    async fn upload_shutdown_releases_a_pending_reservation_and_drains_accepted_data() {
        use tokio::io::AsyncWriteExt;

        let (send, mut blocks) = mpsc::channel(1);
        let mut writer = BufferedUpload {
            send: Some(send),
            reserve: None,
        };
        assert_eq!(writer.write(b"accepted").await.unwrap(), 8);
        let mut queued = Box::pin(writer.write(b"cancelled"));
        assert!(
            std::future::poll_fn(|cx| Poll::Ready(queued.as_mut().poll(cx).is_pending())).await
        );
        drop(queued);
        writer.shutdown().await.unwrap();
        assert_eq!(blocks.recv().await.unwrap().as_slice(), b"accepted");
        assert!(blocks.recv().await.is_none());
    }

    #[tokio::test]
    async fn tcp_reader_wakes_stack_and_drains_partial_chunk_before_eof() {
        let (tx, replies) = mpsc::channel(1);
        let stalled = Arc::new(AtomicBool::new(true));
        let wake = Arc::new(tokio::sync::Notify::new());
        let mut reader = TcpReader {
            replies,
            pending: Vec::new(),
            offset: 0,
            read_burst: 0,
            stalled: Arc::clone(&stalled),
            wake: Arc::clone(&wake),
        };
        tx.try_send(b"first".to_vec()).unwrap();
        let mut prefix = [0; 2];
        reader.read_exact(&mut prefix).await.unwrap();
        assert_eq!(&prefix, b"fi");
        assert!(!stalled.load(Ordering::SeqCst));
        tokio::time::timeout(Duration::from_secs(1), wake.notified())
            .await
            .unwrap();
        tx.try_send(b"second".to_vec()).unwrap();
        drop(tx);
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"rstsecond");
    }

    #[tokio::test]
    async fn awg_compat_reactive_keepalive_deadline_send_and_cancel() {
        let (mut stack, _sink) = compat_stack(json!({"keepalive_timeout":30})).await;
        let mut server = compat_session(&mut stack);
        stack.peers[0].flush = None;
        stack.peers[0].endpoint.keepalive = None;
        let data = build_ipv4_udp(
            Ipv4Addr::new(10, 66, 66, 1),
            Ipv4Addr::new(10, 66, 66, 2),
            456,
            123,
            b"data",
        );
        let encrypted = server.seal(&data).unwrap();
        let index = stack.peers[0].session.as_ref().unwrap().local_index;
        stack.on_transport(&encrypted, index, stack.peers[0].resolved.unwrap());
        let due = stack.peers[0].reactive_keepalive.unwrap();
        assert!(due.duration_since(Instant::now()) > Duration::from_secs(29));
        assert!(stack.next_deadline().into_std() <= due);
        stack.peers[0].reactive_keepalive = Some(Instant::now() - Duration::from_millis(1));
        stack.maintain_peers().await;
        assert!(stack.peers[0].reactive_keepalive.is_none());
        assert!(stack.peers[0].last_sent.is_some());
        stack.peers[0].received_data(Instant::now(), Duration::from_secs(30));
        stack.seal_transport(0, &data).unwrap();
        assert!(stack.peers[0].reactive_keepalive.is_none());
    }

    #[tokio::test]
    async fn awg_compat_plain_wg_transport_and_retry_remain_legacy() {
        let (mut stack, _sink) = compat_stack(json!({})).await;
        let mut server = compat_session(&mut stack);
        let data = build_ipv4_udp(
            Ipv4Addr::new(10, 66, 66, 2),
            Ipv4Addr::new(10, 66, 66, 1),
            123,
            456,
            b"legacy",
        );
        let wire = stack.seal_transport(0, &data).unwrap();
        assert_eq!(wire.len(), 32 + data.len().next_multiple_of(16));
        assert_eq!(noise::trim_ip_padding(&server.open(&wire).unwrap()), data);
        assert_eq!(stack.handshake_timeout(), REKEY_TIMEOUT);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn awg_compat_control_class_restores_socket_before_data() {
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let socket = UdpSocket::bind(bind).await.unwrap();
            let sink = UdpSocket::bind(bind).await.unwrap();
            socket.writable().await.unwrap();
            let addr = sink.local_addr().unwrap();
            let sr = socket2::SockRef::from(&socket);
            if addr.is_ipv4() {
                sr.set_tos_v4(0x20).unwrap();
            } else {
                sr.set_tclass_v6(0x20).unwrap();
            }
            assert_eq!(send_control(&socket, b"handshake", addr, 0x88).unwrap(), 9);
            assert_eq!(
                if addr.is_ipv4() {
                    sr.tos_v4().unwrap()
                } else {
                    sr.tclass_v6().unwrap()
                },
                0x20
            );
            let mut bytes = [0; 32];
            let (n, _) = sink.recv_from(&mut bytes).await.unwrap();
            assert_eq!(&bytes[..n], b"handshake");
        }
    }

    #[test]
    fn receive_tokens_recycle_packet_buffers_without_exceeding_pool_bound() {
        let mut device = WgDevice::new(1500);
        device.rx.push_back(vec![0x5a; 1500]);
        let pointer = device.rx.front().unwrap().as_ptr();
        let (rx, tx) = device.receive(SmolInstant::now()).unwrap();
        rx.consume(|packet| assert_eq!(packet, &[0x5a; 1500]));
        // RX and TX tokens coexist; consuming RX returns its allocation before
        // TX requests storage for the response packet.
        tx.consume(1500, |packet| {
            assert_eq!(packet.as_ptr(), pointer);
            packet.fill(0x33);
        });
        assert_eq!(device.tx.pop_front().unwrap(), vec![0x33; 1500]);
        for _ in 0..100 {
            device.rx.push_back(vec![0; 100]);
            let (rx, _) = device.receive(SmolInstant::now()).unwrap();
            rx.consume(|_| ());
        }
        assert_eq!(device.free.get_mut().len(), 64);
    }
    use serde_json::json;

    fn wg_obj(extra: Value) -> Map<String, Value> {
        let mut base = json!({
            "type": "wireguard",
            "tag": "wg",
            "private_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
            "address": ["10.66.66.2/24"],
            "peers": [{
                "address": "127.0.0.1",
                "port": 51820,
                "public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                "allowed_ips": ["0.0.0.0/0"],
                "persistent_keepalive_interval": 25
            }]
        });
        if let Value::Object(map) = extra {
            base.as_object_mut().unwrap().extend(map);
        }
        base.as_object().unwrap().clone()
    }

    #[test]
    fn build_valid_endpoint() {
        let wg = WireGuard::build(&wg_obj(json!({})), "endpoints[0]").expect("build");
        assert_eq!(wg.cfg.local_addr_v4, Some(Ipv4Addr::new(10, 66, 66, 2)));
        assert_eq!(wg.cfg.local_addr_v6, None);
        assert_eq!(wg.cfg.mtu, DEFAULT_MTU);
        assert_eq!(wg.cfg.peers.len(), 1);
        assert_eq!(wg.cfg.peers[0].port, DEFAULT_PORT);
        assert_eq!(wg.cfg.peers[0].keepalive, Some((25, 25)));
        assert_eq!(wg.cfg.peers[0].allowed_ips_v4, vec![(0, 0)]);
        assert!(wg.cfg.peers[0].allowed_ips_v6.is_empty());
    }

    #[test]
    fn routing_mark_is_validated_for_wireguard_and_awg() {
        for extra in [
            json!({"routing_mark": 0x0a000000}),
            json!({"routing_mark": "167772160"}),
            json!({"routing_mark": 0x0a000000,"jc":4}),
        ] {
            let wg = WireGuard::build(&wg_obj(extra), "endpoints[0]").unwrap();
            assert_eq!(wg.cfg.routing_mark, Some(0x0a000000));
        }
        for value in [json!(-1), json!(4294967296u64), json!(true), json!("bad")] {
            assert!(
                WireGuard::build(&wg_obj(json!({"routing_mark":value})), "endpoints[0]").is_err()
            );
        }
    }

    #[tokio::test]
    async fn reload_preflights_every_same_port_replacement_before_stopping_listeners() {
        use crate::route::{Outbound, Router};

        let reservations = [
            std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
            std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
        ];
        let ports = reservations
            .each_ref()
            .map(|socket| socket.local_addr().unwrap().port());
        drop(reservations);
        let root = json!({"endpoints": [
            wg_obj(json!({"tag":"first","listen_port":ports[0],"peers":[]})),
            wg_obj(json!({"tag":"second","listen_port":ports[1],"peers":[]}))
        ]});
        let router = Router::new(&root).unwrap();
        router.start_endpoints().await.unwrap();
        let old = router.inner();
        let existing = |index: usize| match &old.outbounds[index] {
            Outbound::WireGuard(endpoint) => endpoint,
            _ => panic!("expected WireGuard endpoint"),
        };
        let first = existing(0).shared().await.unwrap();
        let second = existing(1).shared().await.unwrap();

        let mut next = root.clone();
        next["endpoints"][0]["mtu"] = json!(1300);
        next["endpoints"][1]["routing_mark"] = json!(1);
        let next = Router::prepare(&next, &router, false).unwrap();
        let mut reload = router.prepare_endpoint_reload().await;
        let mut seen = Vec::new();
        let error = reload
            .start_with_preflight(&old, &next.inner(), |endpoint| {
                seen.push(endpoint.listen_port());
                if endpoint.listen_port() == ports[1] {
                    // Same error as a permission failure applying SO_MARK,
                    // without relying on what capabilities the tests have.
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "socket option",
                    ));
                }
                endpoint.prepare_listener_sockets()
            })
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(seen, ports);
        assert!(Arc::ptr_eq(&first, &existing(0).shared().await.unwrap()));
        assert!(Arc::ptr_eq(&second, &existing(1).shared().await.unwrap()));
        for port in ports {
            assert!(std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).is_err());
        }
        drop(reload);
        router.stop_runtime().await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn routing_mark_reaches_both_network_socket_families() {
        let mut sockets = Vec::new();
        let mut port = 0;
        for ipv6 in [false, true] {
            let socket = match configure_network_udp(ipv6, Some(0x0a000000))
                .and_then(|socket| bind_network_udp(socket, ipv6, port))
            {
                Ok(socket) => socket,
                Err(error) => {
                    if error.kind() == io::ErrorKind::PermissionDenied
                        && std::env::var("XRUST_TEST_REQUIRE_SO_MARK").as_deref() != Ok("1")
                    {
                        continue;
                    }
                    panic!("required socket protection failed: {error}");
                }
            };
            assert_eq!(socket2::SockRef::from(&socket).mark().unwrap(), 0x0a000000);
            port = socket.local_addr().unwrap().port();
            sockets.push(socket);
        }
    }

    #[test]
    fn build_valid_endpoint_ipv6() {
        let obj = wg_obj(json!({
            "address": ["fd00::2/64", "10.66.66.2/24"],
            "peers": [{
                "address": "[::1]",
                "port": 51820,
                "public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                "allowed_ips": ["::/0", "0.0.0.0/0"]
            }]
        }));
        let wg = WireGuard::build(&obj, "endpoints[0]").expect("build ipv6");
        assert_eq!(wg.cfg.local_addr_v4, Some(Ipv4Addr::new(10, 66, 66, 2)));
        assert!(wg.cfg.local_addr_v6.is_some());
        assert_eq!(wg.cfg.peers[0].allowed_ips_v4, vec![(0, 0)]);
        assert_eq!(wg.cfg.peers[0].allowed_ips_v6, vec![(0, 0)]);
    }

    #[test]
    fn build_rejects_system_and_awg() {
        WireGuard::build(&wg_obj(json!({"system": true})), "endpoints[0]").expect_err("system");
        // AWG 2.0 fields parse into obfuscation params.
        WireGuard::build(&wg_obj(json!({"jc": 4})), "endpoints[0]").expect("awg jc");
        WireGuard::build(&wg_obj(json!({"i1": "1"})), "endpoints[0]").expect("awg i1");
        // AWG 3.x-only features stay explicitly rejected.
        WireGuard::build(
            &wg_obj(json!({"header_protection_key": "x"})),
            "endpoints[0]",
        )
        .expect_err("awg hpk");
        // explicit zeroes are plain wireguard.
        WireGuard::build(&wg_obj(json!({"jc": 0})), "endpoints[0]").expect("zero jc");
    }

    #[test]
    fn build_requires_keys_and_allowed_ips() {
        let mut obj = wg_obj(json!({}));
        obj.remove("private_key");
        WireGuard::build(&obj, "endpoints[0]").expect_err("private key");

        let mut obj = wg_obj(json!({}));
        obj.insert(
            "peers".into(),
            json!([{
                "address": "127.0.0.1",
                "public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
            }]),
        );
        WireGuard::build(&obj, "endpoints[0]").expect_err("allowed ips");
    }

    #[test]
    fn keepalive_forms() {
        let at = "t";
        assert_eq!(
            parse_keepalive(Some(&json!(30)), at).unwrap(),
            Some((30, 30))
        );
        assert_eq!(
            parse_keepalive(Some(&json!("30")), at).unwrap(),
            Some((30, 30))
        );
        assert_eq!(
            parse_keepalive(Some(&json!("30-60")), at).unwrap(),
            Some((30, 60))
        );
        assert_eq!(
            parse_keepalive(Some(&json!("45s")), at).unwrap(),
            Some((45, 45))
        );
        assert_eq!(parse_keepalive(Some(&json!(0)), at).unwrap(), None);
        assert_eq!(parse_keepalive(None, at).unwrap(), None);
    }

    #[test]
    fn lpm_longest_prefix_wins() {
        let peers = vec![
            PeerRt::new(PeerConfig {
                host: "a".into(),
                port: 1,
                public_key: [1; 32],
                pre_shared_key: None,
                allowed_ips_v4: vec![(0, 0)],
                allowed_ips_v6: vec![(0, 0)],
                keepalive: None,
                reserved: [0; 3],
            }),
            PeerRt::new(PeerConfig {
                host: "b".into(),
                port: 2,
                public_key: [2; 32],
                pre_shared_key: None,
                allowed_ips_v4: vec![(u32::from(Ipv4Addr::new(10, 1, 0, 0)), 16)],
                allowed_ips_v6: Vec::new(),
                keepalive: None,
                reserved: [0; 3],
            }),
            PeerRt::new(PeerConfig {
                host: "c".into(),
                port: 3,
                public_key: [3; 32],
                pre_shared_key: None,
                allowed_ips_v4: vec![(u32::from(Ipv4Addr::new(10, 1, 2, 0)), 24)],
                allowed_ips_v6: Vec::new(),
                keepalive: None,
                reserved: [0; 3],
            }),
        ];
        assert_eq!(lpm_v4(&peers, Ipv4Addr::new(8, 8, 8, 8)), Some(0));
        assert_eq!(lpm_v4(&peers, Ipv4Addr::new(10, 1, 9, 9)), Some(1));
        assert_eq!(lpm_v4(&peers, Ipv4Addr::new(10, 1, 2, 7)), Some(2));
        assert_eq!(lpm_v4(&peers, Ipv4Addr::new(10, 2, 0, 1)), Some(0));
        assert_eq!(
            lpm_v6(&peers, "2001:db8::1".parse::<Ipv6Addr>().unwrap()),
            Some(0)
        );
    }

    #[test]
    fn ipv4_udp_roundtrip() {
        let src = Ipv4Addr::new(10, 66, 66, 2);
        let dst = Ipv4Addr::new(127, 0, 0, 1);
        let payload = b"hello tunnel";
        let pkt = build_ipv4_udp(src, dst, 40000, 53, payload);
        assert_eq!(pkt.len(), 20 + 8 + payload.len());
        let (got_src, got_dst, proto, hdr) = ip_info(&pkt).expect("parse");
        assert_eq!(got_src, IpAddr::V4(src));
        assert_eq!(got_dst, IpAddr::V4(dst));
        assert_eq!(proto, 17);
        assert_eq!(hdr, 20);
        let sport = u16::from_be_bytes([pkt[20], pkt[21]]);
        let dport = u16::from_be_bytes([pkt[22], pkt[23]]);
        assert_eq!((sport, dport), (40000, 53));
        assert_eq!(&pkt[28..], payload);
        let csum = u16::from_be_bytes([pkt[10], pkt[11]]);
        assert_ne!(csum, 0);
        assert_eq!(ipv4_checksum(&pkt[..20]), 0);
        assert_eq!(ip_dst(&pkt), Some(IpAddr::V4(dst)));
        assert!(ip_info(&[0u8; 10]).is_none());
    }

    #[test]
    fn ipv6_udp_roundtrip() {
        let src: Ipv6Addr = "fd00::1".parse().unwrap();
        let dst: Ipv6Addr = "fd00::2".parse().unwrap();
        let payload = b"hello ipv6 tunnel";
        let pkt = build_ipv6_udp(src, dst, 40000, 53, payload);
        assert_eq!(pkt.len(), 40 + 8 + payload.len());
        let (got_src, got_dst, proto, hdr) = ip_info(&pkt).expect("parse");
        assert_eq!(got_src, IpAddr::V6(src));
        assert_eq!(got_dst, IpAddr::V6(dst));
        assert_eq!(proto, 17);
        assert_eq!(hdr, 40);
        let sport = u16::from_be_bytes([pkt[40], pkt[41]]);
        let dport = u16::from_be_bytes([pkt[42], pkt[43]]);
        assert_eq!((sport, dport), (40000, 53));
        assert_eq!(&pkt[48..], payload);
        let csum = u16::from_be_bytes([pkt[46], pkt[47]]);
        assert_ne!(csum, 0);
        assert_eq!(ip_dst(&pkt), Some(IpAddr::V6(dst)));
    }

    fn b64(data: &[u8]) -> String {
        const B64_ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
        for chunk in data.chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
            out.push(B64_ALPHABET[(n >> 18) as usize & 63] as char);
            out.push(B64_ALPHABET[(n >> 12) as usize & 63] as char);
            out.push(if chunk.len() > 1 {
                B64_ALPHABET[(n >> 6) as usize & 63] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                B64_ALPHABET[n as usize & 63] as char
            } else {
                '='
            });
        }
        out
    }

    #[tokio::test]
    async fn wireguard_server_responder_accepts_initiation() {
        use std::net::IpAddr;

        let server_priv = [0x55u8; 32];
        let client_priv = [0x66u8; 32];
        let server_pub =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(server_priv))
                .to_bytes();
        let client_pub =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(client_priv))
                .to_bytes();

        let s_bind = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = s_bind.local_addr().unwrap().port();
        drop(s_bind);

        let cfg_json = json!({
            "private_key": b64(&server_priv),
            "address": ["10.66.66.1/24"],
            "listen_port": port,
            "peers": [{
                "public_key": b64(&client_pub),
                "allowed_ips": ["10.66.66.2/32"]
            }]
        });
        let map = cfg_json.as_object().unwrap();
        let wg = WireGuard::build(map, "endpoints[0]").expect("build wg server");
        wg.start_listen().await.expect("start listen");

        let client_sock = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("client sock");
        let server_addr = SocketAddr::new(IpAddr::from([127, 0, 0, 1]), port);

        let hs = noise::build_initiation(
            &client_priv,
            &client_pub,
            &server_pub,
            None,
            &noise::tai64n_now(),
            noise::HDR_INIT.0,
        );
        client_sock
            .send_to(hs.initiation(), server_addr)
            .await
            .expect("send init");

        let mut resp_buf = vec![0u8; 1500];
        let (n, from) =
            tokio::time::timeout(Duration::from_secs(3), client_sock.recv_from(&mut resp_buf))
                .await
                .expect("timeout waiting for handshake response")
                .expect("recv response");
        assert_eq!(from.port(), port);

        let mut client_session = noise::process_response(&hs, &resp_buf[..n], &client_pub, None)
            .expect("client process response");

        // Send transport keepalive from client to server
        let plain = b"";
        let sealed = client_session.seal(plain).expect("seal");
        client_sock
            .send_to(&sealed, server_addr)
            .await
            .expect("send transport");
    }
}

#[cfg(test)]
mod batch_send_tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn segmented_datagrams_keep_boundaries_and_order_for_both_families() {
        for host in ["127.0.0.1:0", "[::1]:0"] {
            for enabled in [true, false] {
                let rx = UdpSocket::bind(host).await.unwrap();
                let tx = UdpSocket::bind(host).await.unwrap();
                let to = rx.local_addr().unwrap();
                let items: Vec<_> = (0..70u8)
                    .map(|i| (to, vec![i; if i == 69 { 173 } else { 1400 }]))
                    .collect();
                tx.writable().await.unwrap();
                let mut gso = if enabled {
                    UdpGso::Equal
                } else {
                    UdpGso::Disabled
                };
                send_datagrams(&tx, &items, "test", &mut gso);
                let mut buf = [0; 2048];
                for (_, want) in &items {
                    let (n, from) =
                        tokio::time::timeout(Duration::from_secs(3), rx.recv_from(&mut buf))
                            .await
                            .unwrap()
                            .unwrap();
                    assert_eq!(from, tx.local_addr().unwrap());
                    assert_eq!(&buf[..n], want);
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn short_tail_keeps_datagram_boundaries_and_does_not_absorb_a_second_short_packet() {
        for host in ["127.0.0.1:0", "[::1]:0"] {
            let rx = UdpSocket::bind(host).await.unwrap();
            let tx = UdpSocket::bind(host).await.unwrap();
            let to = rx.local_addr().unwrap();
            let items = [
                (to, vec![1; 1312]),
                (to, vec![2; 1312]),
                (to, vec![3; 115]),
                (to, vec![4; 63]),
            ];
            tx.writable().await.unwrap();
            let mut gso = UdpGso::ShortTail;
            let sent = send_some(&tx, &items, &mut gso).unwrap();
            assert!((1..=items.len()).contains(&sent));
            if matches!(gso, UdpGso::ShortTail) {
                assert_eq!(sent, 3);
            }
            send_datagrams(&tx, &items[sent..], "test", &mut gso);
            for (_, expected) in &items {
                let mut payload = [0; 1500];
                let (len, from) =
                    tokio::time::timeout(Duration::from_secs(2), rx.recv_from(&mut payload))
                        .await
                        .unwrap()
                        .unwrap();
                assert_eq!(from, tx.local_addr().unwrap());
                assert_eq!(&payload[..len], expected);
            }
        }
    }

    /// A run of datagrams longer than one batch goes out through the
    /// batched path and arrives whole, once each and in order.
    #[tokio::test]
    async fn batched_datagrams_arrive_whole_and_in_order() {
        let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = rx.local_addr().unwrap();
        let items: Vec<(SocketAddr, Vec<u8>)> = (0..150u32)
            .map(|i| {
                // small enough that 150 of them fit the receiver's default
                // socket buffer, which is all a loopback test can count on
                let len = 32 + (i as usize * 37) % 160;
                (to, (0..len).map(|b| (b as u32 ^ i) as u8).collect())
            })
            .collect();
        // a fresh socket learns it is writable from the reactor first
        tx.writable().await.unwrap();
        send_datagrams(&tx, &items, "test", &mut UdpGso::Equal);
        let mut buf = vec![0u8; 2048];
        for (i, (_, want)) in items.iter().enumerate() {
            let (n, from) =
                tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv_from(&mut buf))
                    .await
                    .unwrap_or_else(|_| panic!("datagram {i} missing"))
                    .unwrap();
            assert_eq!(from, tx.local_addr().unwrap());
            assert_eq!(&buf[..n], &want[..], "datagram {i}");
        }
    }

    /// One datagram takes the plain path and counts as one.
    #[tokio::test]
    async fn a_single_datagram_is_sent_once() {
        let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = rx.local_addr().unwrap();
        tx.writable().await.unwrap();
        assert_eq!(
            send_some(&tx, &[(to, vec![7; 100])], &mut UdpGso::Equal).unwrap(),
            1
        );
        let mut buf = [0u8; 256];
        let (n, _) = rx.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &[7; 100][..]);
    }
}
