//! Shared QUIC plumbing for hysteria2: transport options, endpoint
//! construction without ring-gated helpers, salamander obfs relay, varint
//! codec, padding, and a stream duplex adapter.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use quinn::VarInt;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::inbound::Target;
use crate::logging;
use crate::outbound::urltest::parse_duration;
use crate::util::random_bytes;

/// Reference `hysteria.MbpsToBps`.
pub(crate) const MBPS_TO_BPS: u64 = 125_000;
/// Maximum application payload of an IPv4 UDP datagram.
pub(crate) const HY2_MAX_UDP: usize = 65_507;

const PADDING_CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

/// Default socket buffer size for UDP/QUIC (4 MiB).
/// Prevents kernel-level packet drops during high-throughput bursts.
pub(crate) const UDP_SOCKET_BUFFER: usize = 4 * 1024 * 1024;

/// Give a socket that takes datagrams from the network [`UDP_SOCKET_BUFFER`]
/// each way. A plain `SO_RCVBUF` is capped at `net.core.rmem_max`, 208 KiB on
/// OpenWrt: a burst then overflows the queue (`RcvbufErrors`) and every tunnel
/// TCP flow that lost a packet backs off for seconds. With CAP_NET_ADMIN the
/// `*BUFFORCE` options go past the cap, which is what wireguard-go (7 MiB) and
/// quic-go do; without it they fail and the plain size stays. The size is a
/// limit on queued data, not memory taken up front.
pub(crate) fn size_network_udp_buffers(sock: socket2::SockRef<'_>) {
    let _ = sock.set_recv_buffer_size(UDP_SOCKET_BUFFER);
    let _ = sock.set_send_buffer_size(UDP_SOCKET_BUFFER);
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let size = UDP_SOCKET_BUFFER as libc::c_int;
        for option in [libc::SO_RCVBUFFORCE, libc::SO_SNDBUFFORCE] {
            // SAFETY: a valid socket and a c_int option value of the right size
            unsafe {
                libc::setsockopt(
                    sock.as_raw_fd(),
                    libc::SOL_SOCKET,
                    option,
                    (&size as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
    }
}

/// Size of the client's first-flight datagrams, `protocol.InitialPacketSize`
/// in the quic-go fork Xray and the hysteria client both build on
/// (apernet/quic-go, the same value as upstream quic-go). quinn otherwise
/// uses 1200, and the 1250 here before this was Chrome's QUIC size, which
/// matched no quic-go client.
///
/// sing-box's fork is the one family member that differs: it keeps the older
/// split of 1252 for IPv4 and 1232 for IPv6. A node that would rather look
/// like sing-box can say so with `initial_packet_size`.
///
/// This sets the size of the datagrams quinn fills, and `pad_initial_to_mtu`
/// below makes every client Initial leave at that size, as the reference
/// sends them.
pub(crate) const QUIC_GO_INITIAL_MTU: u16 = 1280;
/// Length of the Destination Connection ID in a quic-go client's first
/// Initial (quinn otherwise picks 20 bytes).
const QUIC_GO_INITIAL_DCID_LEN: usize = 8;
/// `protocol.MaxPacketBufferSize` in quic-go: an ethernet frame less the IPv6
/// and UDP headers. It is what the reference clients are willing to receive,
/// so it is what their `max_udp_payload_size` advertises.
pub(crate) const QUIC_GO_MAX_PACKET_BUFFER: u16 = 1452;

/// Zero-length Source Connection IDs, as the reference clients use. Safe
/// here because every hysteria2 connection has its own endpoint and socket:
/// quinn then routes incoming packets by the remote address, which the hop
/// relay keeps fixed while the server port changes.
struct ZeroLengthCid;

impl quinn::ConnectionIdGenerator for ZeroLengthCid {
    fn generate_cid(&mut self) -> quinn::ConnectionId {
        quinn::ConnectionId::new(&[])
    }

    fn cid_len(&self) -> usize {
        0
    }

    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

/// Shape a one-connection client endpoint's handshake like quic-go's: an
/// 8-byte random Initial DCID, zero-length SCIDs, and no address
/// validation token carried over from an earlier connection (quic-go sets
/// no token store).
pub(crate) fn quic_go_client_shape(
    endpoint: &mut quinn::EndpointConfig,
    client: &mut quinn::ClientConfig,
) {
    endpoint.cid_generator(|| Box::new(ZeroLengthCid));
    client.initial_dst_cid_provider(Arc::new(|| {
        let mut cid = [0u8; QUIC_GO_INITIAL_DCID_LEN];
        let _ = random_bytes(&mut cid);
        quinn::ConnectionId::new(&cid)
    }));
    client.token_store(Arc::new(quinn::NoneTokenStore));
}

/// Pool bounds for the per-outbound QUIC connection pool: one shared QUIC
/// connection serializes every stream through a single quinn driver task and
/// one UDP socket, which loses to the reference at 8 streams.
pub(crate) const POOL_MAX_CONNS: usize = 8;
/// Streams (or UDP sessions) one pooled connection takes before the pool
/// opens the next one.
pub(crate) const POOL_STREAMS_PER_CONN: u32 = 2;

/// Slot in a pooled QUIC connection; dropping it returns the slot, so the
/// pool sees how busy each connection is.
pub struct PoolLease {
    count: Arc<AtomicU32>,
}

impl PoolLease {
    pub(crate) fn new(count: Arc<AtomicU32>) -> Self {
        count.fetch_add(1, Ordering::Relaxed);
        Self { count }
    }
}

impl Drop for PoolLease {
    fn drop(&mut self) {
        self.count.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CongestionKind {
    Bbr,
    /// hysteria's Brutal, at this many bytes per second.
    Brutal(u64),
}

mod brutal;
use brutal::BrutalConfig;

#[cfg(test)]
mod brutal_wire_tests;

#[cfg(not(feature = "forkop-client-lite"))]
pub(crate) fn xhttp_brutal_controller(
    bytes_per_second: u64,
    compensate_loss: bool,
) -> Arc<dyn quinn::congestion::ControllerFactory + Send + Sync> {
    Arc::new(BrutalConfig::new(bytes_per_second).loss_compensation(compensate_loss))
}

/// Parsed `QUICOutFields` with per-protocol defaults applied at build time.
#[derive(Debug)]
pub(crate) struct QuicTunnelOptions {
    pub idle_timeout: Option<Duration>,
    pub keep_alive_period: Option<Duration>,
    pub stream_receive_window: Option<u64>,
    pub connection_receive_window: Option<u64>,
    pub max_concurrent_streams: Option<u64>,
    pub initial_packet_size: Option<u16>,
    pub disable_path_mtu_discovery: bool,
}

impl QuicTunnelOptions {
    /// Chrome QUIC profile used only by HY2. Explicit window/MTU settings survive.
    pub fn build_hy2_configs(
        &self,
        congestion: CongestionKind,
    ) -> (quinn::EndpointConfig, quinn::TransportConfig) {
        // ChromeParrot always offers QUIC DATAGRAM, including for TCP-only
        // outbounds. HY2's application-level network permission stays separate.
        let (mut endpoint, mut transport) = self.build_configs(congestion, Some(103), true);
        let _ = endpoint.max_udp_payload_size(self.initial_packet_size.unwrap_or(1250).max(1472));
        transport.ack_frequency_config(None);
        transport.chrome_initial(true);
        (endpoint, transport)
    }
    pub fn parse(
        obj: &serde_json::Map<String, Value>,
        at: &str,
        defaults: QuicTunnelDefaults,
    ) -> anyhow::Result<Self> {
        let idle_timeout = match obj.get("idle_timeout") {
            Some(v) => Some(parse_duration(Some(v), defaults.idle_timeout, at)?),
            None => (defaults.idle_timeout != Duration::ZERO).then_some(defaults.idle_timeout),
        };
        let keep_alive_period = match obj.get("keep_alive_period") {
            Some(v) => Some(parse_duration(Some(v), defaults.keep_alive_period, at)?),
            None => {
                (defaults.keep_alive_period != Duration::ZERO).then_some(defaults.keep_alive_period)
            }
        };
        let stream_receive_window = match obj.get("stream_receive_window") {
            Some(v) => Some(parse_memory_bytes(Some(v), at)?),
            None => defaults.stream_receive_window,
        };
        let connection_receive_window = match obj.get("connection_receive_window") {
            Some(v) => Some(parse_memory_bytes(Some(v), at)?),
            None => defaults.connection_receive_window,
        };
        let max_concurrent_streams = obj
            .get("max_concurrent_streams")
            .and_then(Value::as_u64)
            .or(defaults.max_concurrent_streams);
        let initial_packet_size = match obj.get("initial_packet_size").and_then(Value::as_u64) {
            Some(v) => {
                let v = u16::try_from(v)
                    .map_err(|_| anyhow::anyhow!("{at}: invalid initial_packet_size"))?;
                if v < 1200 {
                    logging::warn(format_args!(
                        "{at}: initial_packet_size {v} < 1200 (ignored)"
                    ));
                    defaults.initial_packet_size
                } else {
                    Some(v)
                }
            }
            None => defaults.initial_packet_size,
        };
        let disable_path_mtu_discovery = obj
            .get("disable_path_mtu_discovery")
            .and_then(Value::as_bool)
            .unwrap_or(defaults.disable_path_mtu_discovery);
        Ok(Self {
            idle_timeout,
            keep_alive_period,
            stream_receive_window,
            connection_receive_window,
            max_concurrent_streams,
            initial_packet_size,
            disable_path_mtu_discovery,
        })
    }

    /// Build `(EndpointConfig, TransportConfig)` for quinn.
    pub fn build_configs(
        &self,
        congestion: CongestionKind,
        uni_streams: Option<u64>,
        datagram_rx: bool,
    ) -> (quinn::EndpointConfig, quinn::TransportConfig) {
        let mut reset = [0u8; 32];
        let _ = random_bytes(&mut reset);
        let mut endpoint = quinn::EndpointConfig::new(Arc::new(
            crate::outbound::quic::HmacSha256Wrapper::new(&reset),
        ));
        // What we are willing to receive, which is also the
        // `max_udp_payload_size` the hello advertises: a quic-go client sends
        // its `MaxPacketBufferSize`, an ethernet frame less the IPv6 and UDP
        // headers, where quinn would advertise its 65527-byte default. The
        // size we *send* is `initial_mtu` below, and a config that asks to
        // send more than the reference receives still has to receive its own
        // size.
        let receive_size = self
            .initial_packet_size
            .unwrap_or(0)
            .max(QUIC_GO_MAX_PACKET_BUFFER);
        if let Err(e) = endpoint.max_udp_payload_size(receive_size) {
            logging::warn(format_args!("max_udp_payload_size: {e}"));
        }

        let mut transport = quinn::TransportConfig::default();
        if let Some(idle) = self.idle_timeout {
            match quinn::IdleTimeout::try_from(idle) {
                Ok(t) => {
                    transport.max_idle_timeout(Some(t));
                }
                Err(_) => logging::warn(format_args!("idle_timeout out of range (ignored)")),
            }
        }
        transport.keep_alive_interval(self.keep_alive_period);
        if let Some(v) = self.stream_receive_window {
            transport.stream_receive_window(VarInt::from_u64(v).unwrap_or(VarInt::MAX));
        }
        if let Some(v) = self.connection_receive_window {
            transport.receive_window(VarInt::from_u64(v).unwrap_or(VarInt::MAX));
        }
        if let Some(v) = self.max_concurrent_streams {
            transport.max_concurrent_bidi_streams(VarInt::from_u64(v).unwrap_or(VarInt::MAX));
        }
        if let Some(v) = uni_streams {
            transport.max_concurrent_uni_streams(VarInt::from_u64(v).unwrap_or(VarInt::MAX));
        }
        transport.initial_mtu(self.initial_packet_size.unwrap_or(QUIC_GO_INITIAL_MTU));
        // Every client Initial goes out at that size, as the reference sends
        // them: a post-quantum hello spans two Initial datagrams, and quinn
        // would pad the second to RFC 9000's 1200-byte minimum instead, which
        // put a 1280/1200 pair on the wire where the reference puts two equal
        // lengths. The knob is ours, in the vendored quinn-proto.
        transport.pad_initial_to_mtu(true);
        if self.disable_path_mtu_discovery {
            transport.mtu_discovery_config(None);
        }
        transport.datagram_receive_buffer_size(datagram_rx.then_some(2 * 1024 * 1024));
        transport.datagram_send_buffer_size(2 * 1024 * 1024);
        // Acking every second ack-eliciting packet, and every out-of-order arrival
        // on top of it, is quinn's default when no ack-frequency policy is set. On a
        // saturated loopback path with several streams that is an ACK-only packet
        // per couple of data packets: each one is its own transmit, its own
        // `poll_writable` round trip and its own `sendmsg`, and the reordering it
        // manufactures on the sender's side is what costs the sender its congestion
        // window. Eight keeps the ACK path amortised without letting a lost packet
        // wait for a timer.
        let mut ack = quinn::AckFrequencyConfig::default();
        ack.max_ack_delay(Some(Duration::from_millis(25)))
            .ack_eliciting_threshold(VarInt::from_u32(8))
            .reordering_threshold(VarInt::from_u32(4));
        transport.ack_frequency_config(Some(ack));
        transport.congestion_controller_factory(match congestion {
            CongestionKind::Bbr => Arc::new(quinn::congestion::BbrConfig::default()),
            CongestionKind::Brutal(bytes_per_second) => {
                Arc::new(BrutalConfig::new(bytes_per_second))
            }
        });
        (endpoint, transport)
    }
}

/// Per-protocol QUIC defaults (reference hysteria client).
pub(crate) struct QuicTunnelDefaults {
    pub idle_timeout: Duration,
    pub keep_alive_period: Duration,
    pub stream_receive_window: Option<u64>,
    pub connection_receive_window: Option<u64>,
    pub max_concurrent_streams: Option<u64>,
    pub initial_packet_size: Option<u16>,
    pub disable_path_mtu_discovery: bool,
}

impl QuicTunnelDefaults {
    /// Outbound ChromeParrot profile; retain HY2's 10 s keepalive so idle
    /// proxied TCP sessions survive. Servers keep the ordinary HY2 defaults.
    pub fn hysteria2_chrome_client() -> Self {
        Self {
            stream_receive_window: Some(6 * 1024 * 1024),
            connection_receive_window: Some(15 * 1024 * 1024),
            initial_packet_size: Some(1250),
            ..Self::hysteria2()
        }
    }

    /// Ordinary HY2 server defaults, independent of client camouflage.
    pub fn hysteria2() -> Self {
        Self {
            idle_timeout: Duration::from_secs(30),
            keep_alive_period: Duration::from_secs(10),
            stream_receive_window: Some(8 * 1024 * 1024),
            connection_receive_window: Some(20 * 1024 * 1024),
            max_concurrent_streams: None,
            initial_packet_size: None,
            disable_path_mtu_discovery: false,
        }
    }
}

/// MemoryBytes: number = raw bytes; string = digits + unit (1024 base).
pub(crate) fn parse_memory_bytes(value: Option<&Value>, at: &str) -> anyhow::Result<u64> {
    let Some(value) = value else {
        return Ok(0);
    };
    match value {
        Value::Number(n) => n
            .as_u64()
            .ok_or_else(|| anyhow::anyhow!("{at}: invalid memory size")),
        Value::String(raw) => {
            let raw = raw.trim();
            let digits = raw.chars().take_while(|c| c.is_ascii_digit()).count();
            if digits == 0 {
                anyhow::bail!("{at}: invalid memory size {raw:?}");
            }
            let n: u64 = raw[..digits]
                .parse()
                .map_err(|_| anyhow::anyhow!("{at}: invalid memory size {raw:?}"))?;
            let unit = raw[digits..].trim();
            let mult = match unit.to_ascii_lowercase().as_str() {
                "" | "b" => 1u64,
                "k" | "kb" => 1024,
                "mb" => 1024 * 1024,
                "gb" => 1024 * 1024 * 1024,
                "tb" => 1024u64.pow(4),
                other => anyhow::bail!("{at}: unsupported memory unit {other:?}"),
            };
            n.checked_mul(mult)
                .ok_or_else(|| anyhow::anyhow!("{at}: memory size overflow"))
        }
        other => anyhow::bail!("{at}: invalid memory size {other}"),
    }
}

/// QUIC varint (RFC 9000 §16).
pub(crate) fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    debug_assert!(v < (1 << 62));
    if v < (1 << 6) {
        out.push(v as u8);
    } else if v < (1 << 14) {
        out.extend_from_slice(&(((v >> 8) as u8) | 0x40).to_be_bytes());
        out.push(v as u8);
    } else if v < (1 << 30) {
        out.push(((v >> 24) as u8) | 0x80);
        out.extend_from_slice(&((v >> 16) as u16).to_be_bytes());
        // 4-byte form: top byte already has 0x80, next two are mid, last is low.
        // Rebuild cleanly:
        out.truncate(out.len() - 3);
        out.push(((v >> 24) as u8) | 0x80);
        out.push((v >> 16) as u8);
        out.push((v >> 8) as u8);
        out.push(v as u8);
    } else {
        out.push(((v >> 56) as u8) | 0xc0);
        for shift in [48, 40, 32, 24, 16, 8] {
            out.push((v >> shift) as u8);
        }
        out.push(v as u8);
    }
    let _ = &mut v;
}

/// Read a QUIC varint; returns `(value, bytes_consumed)`.
pub(crate) fn read_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = match first >> 6 {
        0 => 1,
        1 => 2,
        2 => 4,
        _ => 8,
    };
    if buf.len() < len {
        return None;
    }
    let mut v = u64::from(first & 0x3f);
    for &b in &buf[1..len] {
        v = (v << 8) | u64::from(b);
    }
    Some((v, len))
}

/// Go `net.JoinHostPort` style destination string for hy2.
pub(crate) fn dest_string(target: &Target) -> String {
    match target {
        Target::Ip(addr) => addr.to_string(),
        Target::Domain(host, port) => {
            if host.contains(':') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            }
        }
    }
}

/// Random alphanumeric padding, half-open `[min, max)`.
pub(crate) fn random_padding(min: usize, max: usize) -> String {
    debug_assert!(max > min);
    let mut len_buf = [0u8; 8];
    if random_bytes(&mut len_buf).is_err() {
        return "x".repeat(min);
    }
    let span = (max - min) as u64;
    let n = min + (u64::from_le_bytes(len_buf) % span.max(1)) as usize;
    let mut out = String::with_capacity(n);
    let mut buf = vec![0u8; n];
    if random_bytes(&mut buf).is_err() {
        return "x".repeat(n);
    }
    for b in buf {
        out.push(PADDING_CHARS[(b as usize) % PADDING_CHARS.len()] as char);
    }
    out
}

#[cfg(test)]
fn blake2b256(data: &[u8]) -> [u8; 32] {
    use blake2::Blake2bVar;
    use blake2::digest::{Update, VariableOutput};
    let mut h = Blake2bVar::new(32).expect("blake2b-32");
    h.update(data);
    let mut out = [0u8; 32];
    h.finalize_variable(&mut out).expect("blake2b-32 output");
    out
}

/// Salamander outbound seal: `salt8 || xor(payload, blake2b256(password||salt))`.
pub(crate) fn salamander_seal(password: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    salamander_seal_into(password, payload, &mut out);
    out
}

fn salamander_key(password: &[u8], salt: &[u8]) -> [u8; 32] {
    use blake2::Blake2bVar;
    use blake2::digest::{Update, VariableOutput};
    let mut hash = Blake2bVar::new(32).expect("blake2b-32");
    hash.update(password);
    hash.update(salt);
    let mut key = [0u8; 32];
    hash.finalize_variable(&mut key).expect("blake2b-32 output");
    key
}

fn salamander_seal_into(password: &[u8], payload: &[u8], out: &mut Vec<u8>) {
    out.clear();
    salamander_seal_append(password, payload, out);
}

fn salamander_seal_append(password: &[u8], payload: &[u8], out: &mut Vec<u8>) {
    let mut salt = [0u8; 8];
    let _ = random_bytes(&mut salt);
    let key = salamander_key(password, &salt);
    let start = out.len();
    out.reserve(8 + payload.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(payload);
    salamander_xor(&mut out[start + 8..], &key);
}

/// XOR full key blocks a machine word at a time, without a Vec capacity check
/// for every byte. Native-endian reads/writes preserve the byte-wise XOR and
/// need no aligned pointers or architecture-specific code.
fn salamander_xor(payload: &mut [u8], key: &[u8; 32]) {
    let (blocks, remainder) = payload.as_chunks_mut::<32>();
    let (key_words, _) = key.as_chunks::<8>();
    for block in blocks {
        let (words, _) = block.as_chunks_mut::<8>();
        for (word, mask) in words.iter_mut().zip(key_words) {
            *word = (u64::from_ne_bytes(*word) ^ u64::from_ne_bytes(*mask)).to_ne_bytes();
        }
    }
    for (byte, mask) in remainder.iter_mut().zip(key) {
        *byte ^= mask;
    }
}

/// Salamander inbound open; `None` when the packet is too short.
pub(crate) fn salamander_open(password: &[u8], packet: &[u8]) -> Option<Vec<u8>> {
    if packet.len() <= 8 {
        return None;
    }
    let key = salamander_key(password, &packet[..8]);
    let mut out = packet[8..].to_vec();
    salamander_xor(&mut out, &key);
    Some(out)
}

fn salamander_open_in_place<'a>(password: &[u8], packet: &'a mut [u8]) -> Option<&'a [u8]> {
    if packet.len() <= 8 {
        return None;
    }
    let key = salamander_key(password, &packet[..8]);
    salamander_xor(&mut packet[8..], &key);
    Some(&packet[8..])
}

fn open_salamander_datagrams(password: &[u8], buf: &mut [u8], stride: usize) -> usize {
    let mut plain_len = 0;
    for start in (0..buf.len()).step_by(stride) {
        let end = (start + stride).min(buf.len());
        if let Some(plain) = salamander_open_in_place(password, &mut buf[start..end]) {
            let len = plain.len();
            buf.copy_within(start + 8..end, plain_len);
            plain_len += len;
        }
    }
    plain_len
}

/// Plain Salamander over Quinn's network socket, without a loopback UDP relay.
/// The wrapper uses Quinn's receive batching and applies the salt to each
/// individual datagram, including when the kernel coalesces receives.
pub(crate) struct SalamanderSocket {
    socket: Arc<dyn quinn::AsyncUdpSocket>,
    peer: Option<SocketAddr>,
    password: Vec<u8>,
    sealed: std::sync::Mutex<Vec<u8>>,
}

impl SalamanderSocket {
    pub(crate) fn bind(
        runtime: &dyn quinn::Runtime,
        peer: SocketAddr,
        password: Vec<u8>,
        routing_mark: Option<u32>,
    ) -> io::Result<Self> {
        let udp = std::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0))?;
        crate::outbound::dial::apply_transport_mark(socket2::SockRef::from(&udp), routing_mark)?;
        udp.set_nonblocking(true)?;
        // Keep the network queue limits of the relay socket.
        let sock_ref = socket2::SockRef::from(&udp);
        let _ = sock_ref.set_recv_buffer_size(UDP_SOCKET_BUFFER);
        let _ = sock_ref.set_send_buffer_size(UDP_SOCKET_BUFFER);
        #[cfg(target_os = "linux")]
        let options = udp.try_clone()?;
        let socket = runtime.wrap_udp_socket(udp)?;
        // The old network-facing relay socket allowed IPv4 fragmentation.
        // Restore its default after Quinn configures its receive backend.
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let mode: libc::c_int = libc::IP_PMTUDISC_WANT;
            // SAFETY: the duplicate refers to the same live IPv4 UDP socket.
            let result = unsafe {
                libc::setsockopt(
                    options.as_raw_fd(),
                    libc::IPPROTO_IP,
                    libc::IP_MTU_DISCOVER,
                    (&raw const mode).cast(),
                    size_of_val(&mode) as libc::socklen_t,
                )
            };
            if result != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(Self {
            socket,
            peer: Some(peer),
            password,
            sealed: std::sync::Mutex::new(Vec::new()),
        })
    }

    #[cfg(any(feature = "server-inbounds", test))]
    pub(crate) fn listen(
        runtime: &dyn quinn::Runtime,
        udp: std::net::UdpSocket,
        password: Vec<u8>,
    ) -> io::Result<Self> {
        udp.set_nonblocking(true)?;
        Ok(Self {
            socket: runtime.wrap_udp_socket(udp)?,
            peer: None,
            password,
            sealed: std::sync::Mutex::new(Vec::new()),
        })
    }
}

impl std::fmt::Debug for SalamanderSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SalamanderSocket")
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

impl quinn::AsyncUdpSocket for SalamanderSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        Arc::clone(&self.socket).create_io_poller()
    }

    fn try_send(&self, tx: &quinn::udp::Transmit<'_>) -> io::Result<()> {
        let mut sealed = self.sealed.lock().unwrap();
        // Quinn supplies one plaintext segment size; every wire datagram
        // needs an independent salt, including the final short segment.
        let segment = tx.segment_size;
        if let Some(size) = segment {
            if size == 0 || size > usize::from(u16::MAX) - 8 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid Salamander segment size",
                ));
            }
            if tx.contents.len().div_ceil(size) > 16 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "too many Salamander segments",
                ));
            }
            sealed.clear();
            if tx.contents.is_empty() {
                // Even an empty plaintext datagram retains its salt prefix.
                salamander_seal_append(&self.password, &[], &mut sealed);
            } else {
                for payload in tx.contents.chunks(size) {
                    salamander_seal_append(&self.password, payload, &mut sealed);
                }
            }
        } else {
            salamander_seal_into(&self.password, tx.contents, &mut sealed);
        }
        self.socket.try_send(&quinn::udp::Transmit {
            destination: tx.destination,
            ecn: None,
            contents: &sealed,
            segment_size: segment.map(|size| size + 8),
            src_ip: if self.peer.is_none() { tx.src_ip } else { None },
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let count = std::task::ready!(self.socket.poll_recv(cx, bufs, meta))?;
        for (buf, meta) in bufs.iter_mut().zip(&mut meta[..count]) {
            if self.peer.is_some_and(|peer| meta.addr.ip() != peer.ip()) || meta.stride <= 8 {
                meta.len = 0;
                continue;
            }
            meta.len = open_salamander_datagrams(&self.password, &mut buf[..meta.len], meta.stride);
            meta.stride -= 8;
            // The client keeps its stable peer address. A listener must
            // retain the actual source and local destination for each client.
            if let Some(peer) = self.peer {
                meta.addr = peer;
                meta.dst_ip = None;
            }
            meta.ecn = None;
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    fn max_receive_segments(&self) -> usize {
        // Quinn sizes each receive buffer for the advertised plaintext
        // datagrams. Leave room for their eight-byte wire prefixes.
        let segments = self.socket.max_receive_segments();
        segments + (segments * 8).div_ceil(1200)
    }

    fn max_transmit_segments(&self) -> usize {
        if self.peer.is_some() {
            self.socket.max_transmit_segments().clamp(1, 16)
        } else {
            1
        }
    }

    fn may_fragment(&self) -> bool {
        // From QUIC's perspective this replaces the plaintext loopback
        // socket, whose PMTU discovery behaviour stays in effect.
        self.socket.may_fragment()
    }
}

#[cfg(all(test, target_os = "linux"))]
mod salamander_gso_tests {
    use super::*;
    use quinn::AsyncUdpSocket;

    #[derive(Debug)]
    struct FallbackSocket {
        segments: std::sync::atomic::AtomicUsize,
        block_once: std::sync::atomic::AtomicBool,
        sent: std::sync::Mutex<Vec<(Vec<u8>, Option<usize>)>>,
    }

    #[derive(Debug)]
    struct Writable;

    impl quinn::UdpPoller for Writable {
        fn poll_writable(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl quinn::AsyncUdpSocket for FallbackSocket {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
            Box::pin(Writable)
        }
        fn try_send(&self, tx: &quinn::udp::Transmit<'_>) -> io::Result<()> {
            if self
                .block_once
                .swap(false, std::sync::atomic::Ordering::Relaxed)
            {
                self.segments.store(1, std::sync::atomic::Ordering::Relaxed);
                return Err(io::ErrorKind::WouldBlock.into());
            }
            self.sent
                .lock()
                .unwrap()
                .push((tx.contents.to_vec(), tx.segment_size));
            Ok(())
        }
        fn poll_recv(
            &self,
            _: &mut Context<'_>,
            _: &mut [io::IoSliceMut<'_>],
            _: &mut [quinn::udp::RecvMeta],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok("127.0.0.1:12345".parse().unwrap())
        }
        fn max_transmit_segments(&self) -> usize {
            self.segments.load(std::sync::atomic::Ordering::Relaxed)
        }
    }

    #[tokio::test]
    async fn capacity_fallback_preserves_buffered_segments_and_single_datagrams() {
        let backend = Arc::new(FallbackSocket {
            segments: std::sync::atomic::AtomicUsize::new(64),
            block_once: std::sync::atomic::AtomicBool::new(true),
            sent: std::sync::Mutex::new(Vec::new()),
        });
        let password = b"fallback-formula";
        let sender = Arc::new(SalamanderSocket {
            socket: backend.clone(),
            peer: Some(backend.local_addr().unwrap()),
            password: password.to_vec(),
            sealed: std::sync::Mutex::new(Vec::new()),
        });
        assert_eq!(sender.max_transmit_segments(), 16);
        let data = b"aaaabbbbcc";
        let tx = quinn::udp::Transmit {
            destination: sender.peer.unwrap(),
            ecn: None,
            contents: data,
            segment_size: Some(4),
            src_ip: None,
        };
        assert_eq!(
            sender.try_send(&tx).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(backend.sent.lock().unwrap().is_empty());
        assert_eq!(sender.max_transmit_segments(), 1);
        let mut poller = Arc::clone(&sender).create_io_poller();
        std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx))
            .await
            .unwrap();
        // Quinn may retry an older buffered transmit after the capability
        // changes. It must remain three separately salted datagrams.
        sender.try_send(&tx).unwrap();
        for (contents, segment_size) in [
            (b"single".as_slice(), None),
            (b"".as_slice(), None),
            (b"".as_slice(), Some(4)),
        ] {
            sender
                .try_send(&quinn::udp::Transmit {
                    destination: sender.peer.unwrap(),
                    ecn: None,
                    contents,
                    segment_size,
                    src_ip: None,
                })
                .unwrap();
        }
        let sent = backend.sent.lock().unwrap();
        assert_eq!(sent.len(), 4);
        assert_eq!(sent[0].1, Some(12));
        assert_eq!(sent[0].0.len(), data.len() + 3 * 8);
        for (wire, expected) in sent[0].0.chunks(12).zip(data.chunks(4)) {
            assert_eq!(wire.len(), expected.len() + 8);
            let key = blake2b256(&[password.as_slice(), &wire[..8]].concat());
            let plain: Vec<_> = wire[8..]
                .iter()
                .enumerate()
                .map(|(i, b)| b ^ key[i % 32])
                .collect();
            assert_eq!(plain, expected);
        }
        assert_eq!(sent[1].1, None);
        assert_eq!(sent[1].0.len(), 14);
        let key = blake2b256(&[password.as_slice(), &sent[1].0[..8]].concat());
        assert_eq!(
            sent[1].0[8..]
                .iter()
                .enumerate()
                .map(|(i, b)| b ^ key[i % 32])
                .collect::<Vec<_>>(),
            b"single"
        );
        assert_eq!(sent[2].0.len(), 8);
        assert_eq!(sent[3].0.len(), 8);
        drop(sent);
        for size in [0, usize::from(u16::MAX) - 7, usize::MAX] {
            let invalid = quinn::udp::Transmit {
                destination: sender.peer.unwrap(),
                ecn: None,
                contents: b"x",
                segment_size: Some(size),
                src_ip: None,
            };
            assert_eq!(
                sender.try_send(&invalid).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        let invalid = quinn::udp::Transmit {
            destination: sender.peer.unwrap(),
            ecn: None,
            contents: &[0; 17],
            segment_size: Some(1),
            src_ip: None,
        };
        assert_eq!(
            sender.try_send(&invalid).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            backend.sent.lock().unwrap().len(),
            4,
            "invalid descriptors must not reach the backend"
        );
    }

    #[tokio::test]
    async fn gso_keeps_independent_wire_datagrams_and_salts() {
        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = receiver.local_addr().unwrap();
        let password = b"synthetic-independent-formula";
        let sender =
            SalamanderSocket::bind(&quinn::TokioRuntime, peer, password.to_vec(), None).unwrap();
        assert!(
            sender.max_transmit_segments() >= 3,
            "requires UDP GSO support"
        );
        let data = [vec![0x11; 1250], vec![0x22; 1250], vec![0x33; 177]].concat();
        let sender = Arc::new(sender);
        let mut poller = Arc::clone(&sender).create_io_poller();
        loop {
            std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx))
                .await
                .unwrap();
            match sender.try_send(&quinn::udp::Transmit {
                destination: peer,
                ecn: None,
                contents: &data,
                segment_size: Some(1250),
                src_ip: None,
            }) {
                Ok(()) => break,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => panic!("GSO send failed: {e}"),
            }
        }
        let mut salts = std::collections::HashSet::new();
        for expected in data.chunks(1250) {
            let mut buf = vec![0; 65536];
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), receiver.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(n, expected.len() + 8);
            assert!(
                salts.insert(buf[..8].to_vec()),
                "each datagram needs a fresh salt"
            );
            let key = blake2b256(&[password.as_slice(), &buf[..8]].concat());
            let decoded: Vec<u8> = buf[8..n]
                .iter()
                .enumerate()
                .map(|(i, b)| b ^ key[i % 32])
                .collect();
            assert_eq!(decoded, expected);
        }
        assert!(
            tokio::time::timeout(
                Duration::from_millis(20),
                receiver.recv_from(&mut [0; 2048])
            )
            .await
            .is_err()
        );
        assert_eq!(
            sender
                .try_send(&quinn::udp::Transmit {
                    destination: peer,
                    ecn: None,
                    contents: b"x",
                    segment_size: Some(0),
                    src_ip: None
                })
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
}

/// Gecko obfuscation: the salamander framing plus a fragmentation layer, from
/// `sing-quic/hysteria2/gecko.go`.
///
/// A datagram starting with a QUIC long header is split into 2..=8 chunks,
/// each prefixed with `[flag][msg id][index<<4 | count][pad_len:u16]`
/// and padded with random bytes. The receiver reassembles by message ID.
const GECKO_FRAGMENT_FLAG: u8 = 0x80;
const QUIC_LONG_HEADER_FLAG: u8 = 0x80;
const GECKO_HEADER_LEN: usize = 5;
const GECKO_MIN_CHUNKS: usize = 2;
const GECKO_MAX_CHUNKS: usize = 8;
const GECKO_DEFAULT_MIN_PACKET: usize = 512;
const GECKO_DEFAULT_MAX_PACKET: usize = 1200;
#[allow(dead_code)]
const GECKO_MAX_ON_WIRE: usize = 2048;
const GECKO_REASSEMBLY_TTL: Duration = Duration::from_secs(8);
const GECKO_MAX_REASSEMBLY: usize = 4096;

/// Reassembles gecko fragments on the way in.
pub(crate) struct GeckoReassembler {
    chunks: HashMap<u8, GeckoEntry>,
    bytes: usize,
    last_sweep: Instant,
}

struct GeckoEntry {
    chunks: Vec<Option<Vec<u8>>>,
    total: usize,
    deadline: Instant,
}

impl GeckoReassembler {
    pub(crate) fn new() -> Self {
        Self {
            chunks: HashMap::new(),
            bytes: 0,
            last_sweep: Instant::now(),
        }
    }

    /// `Some(packet)` once every chunk of a message arrived.
    pub(crate) fn accept(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        if packet.is_empty() {
            return None;
        }
        if packet[0] & GECKO_FRAGMENT_FLAG == 0 {
            return Some(packet.to_vec());
        }
        if packet.len() < GECKO_HEADER_LEN {
            return None;
        }
        let message_id = packet[1];
        let index = usize::from(packet[2] >> 4);
        let total = usize::from(packet[2] & 0x0f);
        let pad = usize::from(u16::from_be_bytes([packet[3], packet[4]]));
        if !(GECKO_MIN_CHUNKS..=GECKO_MAX_CHUNKS).contains(&total) || index >= total {
            return None;
        }
        let start = GECKO_HEADER_LEN + pad;
        if start > packet.len() {
            return None;
        }
        self.sweep();
        if !self.chunks.contains_key(&message_id) && self.chunks.len() >= GECKO_MAX_REASSEMBLY {
            self.evict_oldest();
        }
        let now = Instant::now();
        let entry = self.chunks.entry(message_id).or_insert_with(|| GeckoEntry {
            chunks: (0..total).map(|_| None).collect(),
            total,
            deadline: now + GECKO_REASSEMBLY_TTL,
        });
        if entry.total != total {
            return None;
        }
        if index >= entry.chunks.len() || entry.chunks[index].is_some() {
            return None;
        }
        let chunk = packet[start..].to_vec();
        self.bytes += chunk.len();
        entry.chunks[index] = Some(chunk);
        if entry.chunks.iter().any(Option::is_none) {
            return None;
        }
        let entry = self.chunks.remove(&message_id)?;
        let total_len: usize = entry.chunks.iter().flatten().map(Vec::len).sum();
        self.bytes -= total_len;
        // sized once: Vec::new() grew by reallocation as each fragment
        // arrived, copying the message again on every doubling
        let mut out = Vec::with_capacity(total_len);
        for chunk in entry.chunks.into_iter().flatten() {
            out.extend_from_slice(&chunk);
        }
        Some(out)
    }

    fn sweep(&mut self) {
        if self.last_sweep.elapsed() < GECKO_REASSEMBLY_TTL / 2 {
            return;
        }
        let now = Instant::now();
        self.chunks.retain(|_, entry| entry.deadline > now);
        self.last_sweep = now;
    }

    fn evict_oldest(&mut self) {
        let Some(oldest) = self
            .chunks
            .iter()
            .min_by_key(|(_, entry)| entry.deadline)
            .map(|(id, _)| *id)
        else {
            return;
        };
        if let Some(entry) = self.chunks.remove(&oldest) {
            self.bytes -= entry.chunks.iter().flatten().map(Vec::len).sum::<usize>();
        }
    }
}

/// Splits one packet into gecko frames, each already padded.
pub(crate) fn gecko_frames(
    payload: &[u8],
    message_id: u8,
    min_packet_size: usize,
    max_packet_size: usize,
) -> Vec<Vec<u8>> {
    let chunks = GECKO_MIN_CHUNKS + random_below(GECKO_MAX_CHUNKS - GECKO_MIN_CHUNKS + 1);
    let chunk_size = (payload.len() / chunks).max(1);
    let mut frames = Vec::with_capacity(chunks);
    for index in 0..chunks {
        let start = (index * chunk_size).min(payload.len());
        let end = if index + 1 < chunks {
            (start + chunk_size).min(payload.len())
        } else {
            payload.len()
        };
        let chunk = &payload[start..end];
        // the on-wire size is the salamander salt plus this header and chunk
        let base = 8 + GECKO_HEADER_LEN + chunk.len();
        let low = min_packet_size.max(base);
        let pad = if low > max_packet_size {
            0
        } else {
            low - base + random_below(max_packet_size - low + 1)
        };
        let mut frame = vec![0u8; GECKO_HEADER_LEN + pad + chunk.len()];
        frame[0] = GECKO_FRAGMENT_FLAG;
        frame[1] = message_id;
        frame[2] = (index as u8) << 4 | chunks as u8;
        frame[3..5].copy_from_slice(&(pad as u16).to_be_bytes());
        let _ = random_bytes(&mut frame[GECKO_HEADER_LEN..GECKO_HEADER_LEN + pad]);
        frame[GECKO_HEADER_LEN + pad..].copy_from_slice(chunk);
        frames.push(frame);
    }
    frames
}

fn random_below(limit: usize) -> usize {
    if limit <= 1 {
        return 0;
    }
    let mut bytes = [0u8; 8];
    let _ = random_bytes(&mut bytes);
    (u64::from_le_bytes(bytes) % limit as u64) as usize
}

/// Randomly pick a port uniformly from a slice of inclusive `(start, end)` ranges.
pub(crate) fn pick_port_from_ranges(ranges: &[(u16, u16)]) -> u16 {
    if ranges.is_empty() {
        return 0;
    }
    let total: u32 = ranges
        .iter()
        .map(|(s, e)| (e.saturating_sub(*s) + 1) as u32)
        .sum();
    if total == 0 {
        return ranges[0].0;
    }
    let mut b = [0u8; 4];
    let _ = getrandom::fill(&mut b);
    let mut idx = (u32::from_le_bytes(b) % total) as usize;
    for &(start, end) in ranges {
        let count = (end.saturating_sub(start) + 1) as usize;
        if idx < count {
            return start + idx as u16;
        }
        idx -= count;
    }
    ranges[0].0
}

/// Two-socket salamander/hop relay in front of a quinn endpoint.
///
/// * `sock_ep` — loopback, connected to the endpoint's local addr (plaintext side).
/// * `sock_srv` — wildcard, connected/directed to the real server (sealed or hopped side).
///
/// Returns the loopback address quinn should `connect()` to, plus task handles.
pub(crate) struct SalamanderRelay {
    pub local: SocketAddr,
    pub(crate) handles: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for SalamanderRelay {
    fn drop(&mut self) {
        for h in &self.handles {
            h.abort();
        }
    }
}

fn path_mtu_rejected(error: &io::Error) -> bool {
    #[cfg(unix)]
    {
        error.raw_os_error() == Some(libc::EMSGSIZE)
    }
    #[cfg(not(unix))]
    {
        let _ = error;
        false
    }
}

/// Unified QUIC relay supporting port hopping, salamander obfs, and gecko fragmentation.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn spawn_hop_relay(
    server_ip: IpAddr,
    port_ranges: Vec<(u16, u16)>,
    initial_port: u16,
    hop_interval: Option<Duration>,
    hop_interval_max: Option<Duration>,
    obfs_password: Option<Vec<u8>>,
    gecko: Option<(usize, usize)>,
    endpoint_local: SocketAddr,
    routing_mark: Option<u32>,
) -> io::Result<SalamanderRelay> {
    let ep_bind = if server_ip.is_ipv4() {
        "127.0.0.1:0"
    } else {
        "[::1]:0"
    };
    let sock_ep = Arc::new(tokio::net::UdpSocket::bind(ep_bind).await?);
    let _ = socket2::SockRef::from(&*sock_ep).set_recv_buffer_size(UDP_SOCKET_BUFFER);
    let _ = socket2::SockRef::from(&*sock_ep).set_send_buffer_size(UDP_SOCKET_BUFFER);
    sock_ep.connect(endpoint_local).await?;
    let local = sock_ep.local_addr()?;

    let srv_bind = if server_ip.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let sock_srv = Arc::new(tokio::net::UdpSocket::bind(srv_bind).await?);
    crate::outbound::dial::apply_transport_mark(socket2::SockRef::from(&*sock_srv), routing_mark)?;
    let _ = socket2::SockRef::from(&*sock_srv).set_recv_buffer_size(UDP_SOCKET_BUFFER);
    let _ = socket2::SockRef::from(&*sock_srv).set_send_buffer_size(UDP_SOCKET_BUFFER);

    let current_target = Arc::new(std::sync::RwLock::new(SocketAddr::new(
        server_ip,
        initial_port,
    )));
    let mut handles = Vec::new();

    if let Some(interval) = hop_interval
        && !port_ranges.is_empty()
        && interval > Duration::ZERO
    {
        let target = Arc::clone(&current_target);
        let ranges = port_ranges.clone();
        let hop_h = tokio::spawn(async move {
            loop {
                let sleep_dur = match hop_interval_max {
                    Some(max) if max > interval => {
                        let range_ms = (max - interval).as_millis() as u64;
                        if range_ms > 0 {
                            let mut b = [0u8; 8];
                            let _ = getrandom::fill(&mut b);
                            let add_ms = u64::from_le_bytes(b) % range_ms;
                            interval + Duration::from_millis(add_ms)
                        } else {
                            interval
                        }
                    }
                    _ => interval,
                };
                tokio::time::sleep(sleep_dur).await;
                let next_port = pick_port_from_ranges(&ranges);
                if let Ok(mut g) = target.write() {
                    *g = SocketAddr::new(server_ip, next_port);
                    logging::debug(format_args!("hysteria2: hopped port to {next_port}"));
                }
            }
        });
        handles.push(hop_h);
    }

    let pw_up = obfs_password.clone();
    let sock_ep_up = Arc::clone(&sock_ep);
    let sock_srv_up = Arc::clone(&sock_srv);
    let target_up = Arc::clone(&current_target);
    let up = tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        let mut sealed = Vec::with_capacity(2048);
        let mut message_id = 0u8;
        'relay: loop {
            let Ok(n) = sock_ep_up.recv(&mut buf).await else {
                break;
            };
            let datagram = &buf[..n];
            if gecko.is_some() && datagram.is_empty() {
                continue;
            }
            let dst = *target_up.read().unwrap();
            // Xray Gecko fragments datagrams starting with a QUIC long header.
            // Short-header traffic uses the ordinary Salamander format.
            if let Some((min_packet, max_packet)) = gecko
                && datagram
                    .first()
                    .is_some_and(|byte| byte & QUIC_LONG_HEADER_FLAG != 0)
            {
                let min_p = if min_packet == 0 {
                    GECKO_DEFAULT_MIN_PACKET
                } else {
                    min_packet
                };
                let max_p = if max_packet == 0 {
                    GECKO_DEFAULT_MAX_PACKET
                } else {
                    max_packet
                };
                message_id = message_id.wrapping_add(1);
                for frame in gecko_frames(datagram, message_id, min_p, max_p) {
                    let packet = if let Some(ref pw) = pw_up {
                        salamander_seal(pw, &frame)
                    } else {
                        frame
                    };
                    if let Err(error) = sock_srv_up.send_to(&packet, dst).await {
                        if path_mtu_rejected(&error) {
                            continue 'relay;
                        }
                        return;
                    }
                }
                continue;
            }
            let packet: &[u8] = if let Some(ref pw) = pw_up {
                salamander_seal_into(pw, datagram, &mut sealed);
                &sealed
            } else {
                datagram
            };
            // Treat an oversized datagram like loss. Quinn can then deliver a
            // smaller probe over the same relay to recover from the MTU drop.
            if let Err(error) = sock_srv_up.send_to(packet, dst).await
                && !path_mtu_rejected(&error)
            {
                break;
            }
        }
    });
    handles.push(up);

    let pw_down = obfs_password.clone();
    let sock_ep_down = Arc::clone(&sock_ep);
    let sock_srv_down = Arc::clone(&sock_srv);
    let down = tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        let mut reassembler = GeckoReassembler::new();
        loop {
            let (n, src) = match sock_srv_down.recv_from(&mut buf).await {
                Ok(packet) => packet,
                Err(error) if path_mtu_rejected(&error) => continue,
                Err(_) => break,
            };
            if src.ip() != server_ip {
                continue;
            }
            if gecko.is_some() {
                let plain_data = if let Some(ref pw) = pw_down {
                    let Some(p) = salamander_open(pw, &buf[..n]) else {
                        continue;
                    };
                    p
                } else {
                    buf[..n].to_vec()
                };
                let Some(packet) = reassembler.accept(&plain_data) else {
                    continue;
                };
                if sock_ep_down.send(&packet).await.is_err() {
                    break;
                }
            } else if let Some(ref pw) = pw_down {
                let Some(plain) = salamander_open_in_place(pw, &mut buf[..n]) else {
                    continue;
                };
                if sock_ep_down.send(plain).await.is_err() {
                    break;
                }
            } else if sock_ep_down.send(&buf[..n]).await.is_err() {
                break;
            }
        }
    });
    handles.push(down);

    Ok(SalamanderRelay { local, handles })
}

/// Two-socket relay that applies gecko on top of salamander, in both
/// directions. The salamander password is the same; only the framing differs.
#[allow(dead_code)]
pub(crate) async fn spawn_gecko_relay(
    server: SocketAddr,
    password: Vec<u8>,
    endpoint_local: SocketAddr,
    min_packet_size: usize,
    max_packet_size: usize,
) -> io::Result<SalamanderRelay> {
    spawn_hop_relay(
        server.ip(),
        Vec::new(),
        server.port(),
        None,
        None,
        Some(password),
        Some((min_packet_size, max_packet_size)),
        endpoint_local,
        None,
    )
    .await
}

#[allow(dead_code)]
pub(crate) async fn spawn_salamander_relay(
    server: SocketAddr,
    password: Vec<u8>,
    endpoint_local: SocketAddr,
) -> io::Result<SalamanderRelay> {
    spawn_hop_relay(
        server.ip(),
        Vec::new(),
        server.port(),
        None,
        None,
        Some(password),
        None,
        endpoint_local,
        None,
    )
    .await
}

/// Adapter so `HmacSha256Key` can be wrapped without orphan-rule issues at
/// the call site (the type already implements `quinn::crypto::HmacKey`).
pub(crate) struct HmacSha256Wrapper(core_tls::quic::HmacSha256Key);

impl HmacSha256Wrapper {
    pub fn new(key: &[u8]) -> Self {
        Self(core_tls::quic::HmacSha256Key::new(key))
    }
}

impl quinn::crypto::HmacKey for HmacSha256Wrapper {
    fn sign(&self, data: &[u8], signature_out: &mut [u8]) {
        self.0.sign(data, signature_out);
    }

    fn signature_len(&self) -> usize {
        self.0.signature_len()
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), quinn::crypto::CryptoError> {
        self.0.verify(data, signature)
    }
}

/// Resolve the outbound server address (dns section → system fallback).
pub(crate) async fn resolve_host(host: &str, port: u16) -> io::Result<SocketAddr> {
    if let Some(ip) = crate::dns::transport::is_ip_literal(host) {
        return Ok(SocketAddr::new(ip, port));
    }
    if let Some(dns) = crate::dns::current() {
        let addrs = match crate::dns::default_domain_resolver() {
            Some(tag) => dns.resolve_via(&tag, host).await?,
            None => dns.resolve(host).await?,
        };
        let ip = addrs
            .into_iter()
            .next()
            .ok_or_else(|| io::Error::other(format!("no address for {host}")))?;
        return Ok(SocketAddr::new(ip, port));
    }
    let mut addrs = tokio::net::lookup_host((host, port)).await?;
    addrs
        .next()
        .ok_or_else(|| io::Error::other(format!("no address for {host}")))
}

/// Bind a nonblocking UDP socket for a quinn endpoint with tuned buffers.
pub(crate) fn bind_udp(local: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let bind = if local.is_ipv4() {
        SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0))
    };
    let sock = std::net::UdpSocket::bind(bind)?;
    sock.set_nonblocking(true)?;
    size_network_udp_buffers(socket2::SockRef::from(&sock));
    Ok(sock)
}

/// Bind a loopback UDP socket (salamander plaintext side).
pub(crate) fn bind_udp_loopback(is_ipv4: bool) -> io::Result<std::net::UdpSocket> {
    let bind = if is_ipv4 {
        SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0))
    } else {
        SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0))
    };
    let sock = std::net::UdpSocket::bind(bind)?;
    sock.set_nonblocking(true)?;
    let sock_ref = socket2::SockRef::from(&sock);
    let _ = sock_ref.set_recv_buffer_size(UDP_SOCKET_BUFFER);
    let _ = sock_ref.set_send_buffer_size(UDP_SOCKET_BUFFER);
    Ok(sock)
}

/// Bidirectional quinn stream exposed as [`crate::inbound::AnyStream`].
pub struct QuicStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    _lease: Option<PoolLease>,
}

impl QuicStream {
    pub fn new(send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self {
            send,
            recv,
            _lease: None,
        }
    }

    /// Same stream, holding a pool slot for as long as it lives.
    pub fn with_lease(send: quinn::SendStream, recv: quinn::RecvStream, lease: PoolLease) -> Self {
        Self {
            send,
            recv,
            _lease: Some(lease),
        }
    }

    pub fn split(self) -> (quinn::SendStream, quinn::RecvStream) {
        (self.send, self.recv)
    }
}

impl AsyncRead for QuicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(Into::into)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send)
            .poll_shutdown(cx)
            .map_err(Into::into)
    }
}

/// Incremental QUIC-varint reader for stream state machines.
#[derive(Debug, Default)]
pub(crate) struct VarintReader {
    buf: Vec<u8>,
}

impl VarintReader {
    /// Feed bytes; returns a complete value once enough prefix bytes arrive.
    pub fn push(&mut self, byte: u8) -> Option<u64> {
        if self.buf.is_empty() {
            let need = match byte >> 6 {
                0 => 1,
                1 => 2,
                2 => 4,
                _ => 8,
            };
            self.buf.reserve(need);
        }
        self.buf.push(byte);
        if self.buf.len() >= self.needed() {
            let (v, _) = read_varint(&self.buf)?;
            self.buf.clear();
            return Some(v);
        }
        None
    }

    fn needed(&self) -> usize {
        self.buf.first().map_or(1, |&b| match b >> 6 {
            0 => 1,
            1 => 2,
            2 => 4,
            _ => 8,
        })
    }
}

/// Fragment reassembler for HY2 datagrams, keyed by packet identity.
///
/// Fragments are `Bytes`: a slice of the datagram is shared by reference
/// count, so a single-fragment packet -- the overwhelmingly common case --
/// travels through without a copy at all; only the multi-fragment reassembly
/// copies, and then once, into the contiguous output.
///
/// Only a few packets are held in assembly (upstream Hysteria keeps one):
/// a new packet past [`DEFRAG_MAX_PENDING`] drops the oldest unfinished one,
/// and a packet whose fragments add up past the largest UDP payload is
/// dropped, so a lossy or hostile peer cannot grow the buffer indefinitely.
pub(crate) struct Defragger<K = u16> {
    // unfinished packets, oldest first
    items: std::collections::VecDeque<PendingPacket<K>>,
}

/// Unfinished packets one reassembler keeps.
const DEFRAG_MAX_PENDING: usize = 4;
/// Largest reassembled packet: one UDP payload.
const DEFRAG_MAX_BYTES: usize = 0xffff;

struct PendingPacket<K> {
    id: K,
    slots: Vec<Option<bytes::Bytes>>,
    received: usize,
    size: usize,
}

impl<K: PartialEq> Defragger<K> {
    pub fn new() -> Self {
        Self {
            items: std::collections::VecDeque::new(),
        }
    }

    /// Feed one fragment; returns the reassembled payload when complete.
    pub fn feed(
        &mut self,
        packet_id: K,
        frag_id: u8,
        frag_total: u8,
        data: bytes::Bytes,
    ) -> Option<bytes::Bytes> {
        if frag_total <= 1 {
            return Some(data);
        }
        if frag_id >= frag_total {
            return None;
        }
        let found = self.items.iter().position(|p| p.id == packet_id);
        let at = match found {
            Some(at) if self.items[at].slots.len() == usize::from(frag_total) => at,
            found => {
                // a reused id with another fragment count starts over
                if let Some(at) = found {
                    self.items.remove(at);
                }
                if self.items.len() >= DEFRAG_MAX_PENDING {
                    self.items.pop_front();
                }
                self.items.push_back(PendingPacket {
                    id: packet_id,
                    slots: vec![None; usize::from(frag_total)],
                    received: 0,
                    size: 0,
                });
                self.items.len() - 1
            }
        };
        let item = &mut self.items[at];
        let slot = &mut item.slots[usize::from(frag_id)];
        if slot.is_some() {
            return None;
        }
        item.size += data.len();
        if item.size > DEFRAG_MAX_BYTES {
            self.items.remove(at);
            return None;
        }
        *slot = Some(data);
        item.received += 1;
        if item.received < item.slots.len() {
            return None;
        }
        let item = self.items.remove(at)?;
        let mut out = bytes::BytesMut::with_capacity(item.size);
        for slot in item.slots {
            out.extend_from_slice(&slot?);
        }
        Some(out.freeze())
    }
}

/// Allocate a connected loopback UDP pair; returns `(local, peer)` where
/// `local` is handed to the hub and `peer` stays inside the bridge tasks.
pub(crate) async fn udp_loopback_pair() -> io::Result<(tokio::net::UdpSocket, tokio::net::UdpSocket)>
{
    let a = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let b = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let _ = socket2::SockRef::from(&a).set_recv_buffer_size(UDP_SOCKET_BUFFER);
    let _ = socket2::SockRef::from(&a).set_send_buffer_size(UDP_SOCKET_BUFFER);
    let _ = socket2::SockRef::from(&b).set_recv_buffer_size(UDP_SOCKET_BUFFER);
    let _ = socket2::SockRef::from(&b).set_send_buffer_size(UDP_SOCKET_BUFFER);
    a.connect(b.local_addr()?).await?;
    b.connect(a.local_addr()?).await?;
    Ok((a, b))
}

/// Map a connection/datagram error to io::Error with context.
pub(crate) fn io_from_quinn(e: quinn::ConnectionError) -> io::Error {
    io::Error::from(e)
}

pub(crate) fn io_from_datagram(e: quinn::SendDatagramError) -> io::Error {
    io::Error::other(e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn hy2_client_defaults_to_keepalive_and_honors_explicit_interval() {
        let defaults = QuicTunnelDefaults::hysteria2_chrome_client();
        let options = QuicTunnelOptions::parse(&serde_json::Map::new(), "hy2", defaults).unwrap();
        assert_eq!(options.keep_alive_period, Some(Duration::from_secs(10)));
        assert_eq!(options.stream_receive_window, Some(6 * 1024 * 1024));
        assert_eq!(options.connection_receive_window, Some(15 * 1024 * 1024));

        let explicit = json!({"keep_alive_period": "25s"});
        let options = QuicTunnelOptions::parse(
            explicit.as_object().unwrap(),
            "hy2",
            QuicTunnelDefaults::hysteria2_chrome_client(),
        )
        .unwrap();
        assert_eq!(options.keep_alive_period, Some(Duration::from_secs(25)));
    }
    #[test]
    fn varint_roundtrip() {
        for v in [0u64, 63, 64, 16_383, 16_384, 1_073_741_823, 1 << 40] {
            let mut buf = Vec::new();
            put_varint(&mut buf, v);
            let (got, n) = read_varint(&buf).expect("read");
            assert_eq!(got, v, "value {v}");
            assert_eq!(n, buf.len(), "len {v}");
        }
    }

    #[test]
    fn memory_bytes_parse() {
        assert_eq!(parse_memory_bytes(Some(&json!(1234)), "t").unwrap(), 1234);
        assert_eq!(
            parse_memory_bytes(Some(&json!("8MB")), "t").unwrap(),
            8 * 1024 * 1024
        );
        assert_eq!(parse_memory_bytes(Some(&json!("2k")), "t").unwrap(), 2048);
        assert!(parse_memory_bytes(Some(&json!("2xx")), "t").is_err());
    }

    #[test]
    fn gecko_frames_split_and_reassemble() {
        let payload: Vec<u8> = (0..600u32).map(|i| i as u8).collect();
        let frames = gecko_frames(&payload, 7, 512, 1200);
        assert!((2..=8).contains(&frames.len()), "chunks: {}", frames.len());
        let mut reassembler = GeckoReassembler::new();
        let mut out = Vec::new();
        for frame in &frames {
            // every frame is a legal salamander payload plus padding
            assert_eq!(frame[0], GECKO_FRAGMENT_FLAG);
            assert_eq!(frame[1], 7, "the message id rides along");
            let pad = usize::from(u16::from_be_bytes([frame[3], frame[4]]));
            assert!(GECKO_HEADER_LEN + pad <= frame.len());
            if let Some(packet) = reassembler.accept(frame) {
                out = packet;
            }
        }
        assert_eq!(out, payload);
        assert!(
            reassembler.chunks.is_empty(),
            "the reassembly buffer is released"
        );
    }

    #[test]
    fn gecko_frames_respect_the_size_range() {
        let payload = vec![0u8; 1000];
        for frame in gecko_frames(&payload, 1, 512, 1200) {
            // the wire size is the salamander salt plus this frame
            let wire = 8 + frame.len();
            assert!(
                (512..=1200).contains(&wire),
                "frame of {wire} bytes is outside the negotiated range"
            );
        }
    }

    #[test]
    fn gecko_passes_unfragmented_packets_through() {
        let mut reassembler = GeckoReassembler::new();
        assert_eq!(
            reassembler.accept(&[0x40, 1, 2, 3]).expect("plain"),
            vec![0x40, 1, 2, 3]
        );
    }

    #[tokio::test]
    async fn gecko_relay_fragments_only_long_header_datagrams() {
        tokio::time::timeout(Duration::from_secs(2), async {
            let password = b"gecko-test";
            let endpoint = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let relay = spawn_gecko_relay(
                server.local_addr().unwrap(),
                password.to_vec(),
                endpoint.local_addr().unwrap(),
                512,
                1200,
            )
            .await
            .unwrap();
            let mut buf = [0; 2048];
            let short = [0x40; 97];

            endpoint.send_to(&[], relay.local).await.unwrap();
            endpoint.send_to(&short, relay.local).await.unwrap();
            let (n, relay_server) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!(n, short.len() + 8);
            assert_eq!(salamander_open(password, &buf[..n]).unwrap(), short);

            let long = [0xc0; 1250];
            endpoint.send_to(&long, relay.local).await.unwrap();
            let mut reassembler = GeckoReassembler::new();
            loop {
                let (n, _) = server.recv_from(&mut buf).await.unwrap();
                assert!((512..=1200).contains(&n));
                let frame = salamander_open(password, &buf[..n]).unwrap();
                assert_eq!(frame[0], GECKO_FRAGMENT_FLAG);
                if let Some(datagram) = reassembler.accept(&frame) {
                    assert_eq!(datagram, long);
                    break;
                }
            }

            server
                .send_to(&salamander_seal(password, &short), relay_server)
                .await
                .unwrap();
            let (n, _) = endpoint.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], short.as_slice());
        })
        .await
        .expect("Gecko relay traffic timed out");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn salamander_relay_survives_oversized_egress_datagram() {
        let endpoint = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_address = server.local_addr().unwrap();
        let password = b"relay-mtu-test";
        let relay = spawn_salamander_relay(
            server_address,
            password.to_vec(),
            endpoint.local_addr().unwrap(),
        )
        .await
        .unwrap();

        // Force a real EMSGSIZE on loopback without changing the host MTU.
        // A maximum-size IPv4 payload fits until the relay adds the salt.
        let oversized = vec![0x40; HY2_MAX_UDP];
        let sealed = salamander_seal(password, &oversized);
        assert_eq!(
            endpoint
                .send_to(&sealed, server_address)
                .await
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EMSGSIZE)
        );
        endpoint.send_to(&oversized, relay.local).await.unwrap();
        endpoint
            .send_to(b"smaller probe", relay.local)
            .await
            .unwrap();

        let mut buf = [0; 128];
        let (len, peer) = tokio::time::timeout(Duration::from_secs(2), server.recv_from(&mut buf))
            .await
            .expect("the relay must keep forwarding after EMSGSIZE")
            .unwrap();
        assert_eq!(
            salamander_open(password, &buf[..len]).unwrap(),
            b"smaller probe"
        );
        server
            .send_to(&salamander_seal(password, b"ack"), peer)
            .await
            .unwrap();
        let (len, _) = tokio::time::timeout(Duration::from_secs(2), endpoint.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..len], b"ack");
    }

    #[test]
    fn gecko_rejects_malformed_frames() {
        let mut reassembler = GeckoReassembler::new();
        // shorter than the header
        assert!(reassembler.accept(&[GECKO_FRAGMENT_FLAG, 1]).is_none());
        // a chunk count outside 2..=8
        let mut frame = vec![GECKO_FRAGMENT_FLAG, 1, 1, 0, 0];
        frame.extend_from_slice(b"x");
        assert!(reassembler.accept(&frame).is_none());
        // an index past the declared count
        let mut frame = vec![GECKO_FRAGMENT_FLAG, 1, 0x22, 0, 0];
        frame.extend_from_slice(b"x");
        assert!(reassembler.accept(&frame).is_none());
        // a pad length past the end of the frame
        let frame = [GECKO_FRAGMENT_FLAG, 1, 2, 0xff, 0xff, b'x'];
        assert!(reassembler.accept(&frame).is_none());
    }

    #[test]
    fn salamander_roundtrip() {
        let pw = b"secret";
        let payload = b"hello salamander";
        let sealed = salamander_seal(pw, payload);
        assert!(sealed.len() > 8);
        let opened = salamander_open(pw, &sealed).expect("open");
        assert_eq!(opened, payload);
        assert!(salamander_open(pw, &sealed[..4]).is_none());
        assert!(salamander_open(b"wrong", &sealed).unwrap() != payload);
    }

    #[test]
    fn coalesced_salamander_datagrams_keep_their_boundaries() {
        let password = b"test";
        let mut batch = salamander_seal(password, b"first");
        let stride = batch.len();
        batch.extend(salamander_seal(password, b"other"));
        let full_batch = batch.clone();
        batch.extend(salamander_seal(password, b"end"));
        let n = open_salamander_datagrams(password, &mut batch, stride);
        assert_eq!(&batch[..n], b"firstotherend");

        let mut batch = full_batch;
        batch.extend([0; 8]);
        let n = open_salamander_datagrams(password, &mut batch, stride);
        assert_eq!(&batch[..n], b"firstother");
    }

    #[test]
    fn salamander_reuse_preserves_wire_bytes_and_in_place_open() {
        let password = b"test-password";
        let mut sealed = Vec::with_capacity(65_543);
        let allocation = sealed.as_ptr();
        for length in [1, 8, 31, 32, 33, 63, 64, 65, 1200, 1452, 65_535, 9] {
            let payload: Vec<u8> = (0..length).map(|i| (i % 251) as u8).collect();
            salamander_seal_into(password, &payload, &mut sealed);
            assert_eq!(sealed.as_ptr(), allocation);
            assert_eq!(sealed.len(), length + 8);
            // Independent old framing: hash the concatenated password/salt,
            // then XOR the payload. No transport parameter or padding changes.
            let mut input = password.to_vec();
            input.extend_from_slice(&sealed[..8]);
            let key = blake2b256(&input);
            let expected: Vec<u8> = payload
                .iter()
                .enumerate()
                .map(|(i, b)| b ^ key[i % 32])
                .collect();
            assert_eq!(&sealed[8..], expected);
            assert_eq!(
                salamander_open_in_place(password, &mut sealed),
                Some(payload.as_slice())
            );
        }
        for length in 0..=8 {
            let mut short = vec![0; length];
            assert!(salamander_open_in_place(password, &mut short).is_none());
        }
    }

    #[test]
    fn dest_string_formats() {
        assert_eq!(
            dest_string(&Target::Domain("example.com".into(), 443)),
            "example.com:443"
        );
        assert_eq!(
            dest_string(&Target::Ip("10.0.0.1:80".parse().unwrap())),
            "10.0.0.1:80"
        );
        assert_eq!(
            dest_string(&Target::Ip("[2001:db8::1]:443".parse().unwrap())),
            "[2001:db8::1]:443"
        );
    }

    #[test]
    fn padding_lengths() {
        for _ in 0..32 {
            let s = random_padding(64, 512);
            assert!((64..512).contains(&s.len()));
            assert!(s.bytes().all(|b| PADDING_CHARS.contains(&b)));
        }
    }

    #[test]
    fn defragger_reassembles() {
        let mut d = Defragger::new();
        assert_eq!(
            d.feed(1, 0, 1, bytes::Bytes::from_static(b"one")),
            Some(bytes::Bytes::from_static(b"one"))
        );
        assert_eq!(d.feed(2, 0, 2, bytes::Bytes::from_static(b"ab")), None);
        assert_eq!(
            d.feed(2, 1, 2, bytes::Bytes::from_static(b"cd")),
            Some(bytes::Bytes::from_static(b"abcd"))
        );
    }

    #[test]
    fn defragger_bounds_unfinished_packets() {
        let frag = bytes::Bytes::from(vec![0u8; 1200]);
        // every packet loses its second fragment
        let mut d = Defragger::new();
        for id in 0..=u16::MAX {
            assert_eq!(d.feed(id, 0, 2, frag.clone()), None);
        }
        assert!(
            d.items.len() <= 4,
            "{} unfinished packets kept",
            d.items.len()
        );
        // a stale fragment is not joined to a later packet under the same id
        let mut d = Defragger::new();
        d.feed(5, 0, 2, bytes::Bytes::from_static(b"old"));
        for id in 6..1000 {
            d.feed(id, 0, 2, frag.clone());
        }
        assert_eq!(d.feed(5, 1, 2, bytes::Bytes::from_static(b"new")), None);
        // fragments adding up past one UDP payload are not kept
        let mut d = Defragger::new();
        for i in 0..55 {
            d.feed(9, i, 255, frag.clone());
        }
        assert!(d.items.is_empty(), "an oversize packet is kept in assembly");
        // interleaved packets still complete
        let mut d = Defragger::new();
        assert_eq!(d.feed(1, 0, 2, bytes::Bytes::from_static(b"a")), None);
        assert_eq!(d.feed(2, 1, 2, bytes::Bytes::from_static(b"d")), None);
        assert_eq!(
            d.feed(2, 0, 2, bytes::Bytes::from_static(b"c")).as_deref(),
            Some(&b"cd"[..])
        );
        assert_eq!(
            d.feed(1, 1, 2, bytes::Bytes::from_static(b"b")).as_deref(),
            Some(&b"ab"[..])
        );
        assert!(d.items.is_empty());
    }
}

#[cfg(all(test, target_os = "linux"))]
mod udp_buffer_tests {
    use super::*;

    /// Root (as on the router) gets the whole size past `rmem_max`; anyone
    /// else keeps at least what a plain `SO_RCVBUF` gives.
    #[test]
    fn network_sockets_get_the_full_buffer_with_cap_net_admin() {
        let plain = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let _ = socket2::SockRef::from(&plain).set_recv_buffer_size(UDP_SOCKET_BUFFER);
        let plain_size = socket2::SockRef::from(&plain).recv_buffer_size().unwrap();
        let sock = bind_udp("127.0.0.1:1".parse().unwrap()).unwrap();
        let got = socket2::SockRef::from(&sock);
        assert!(got.recv_buffer_size().unwrap() >= plain_size);
        // SAFETY: geteuid has no preconditions
        if unsafe { libc::geteuid() } == 0 {
            assert!(got.recv_buffer_size().unwrap() >= UDP_SOCKET_BUFFER);
            assert!(got.send_buffer_size().unwrap() >= UDP_SOCKET_BUFFER);
        }
    }
}
