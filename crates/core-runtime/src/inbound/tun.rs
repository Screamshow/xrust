//! TUN inbound — virtual network interface for transparent proxying (Phase F6).
//!
//! Features:
//! - Own a Linux TUN interface through `/dev/net/tun` without attaching to an existing device.
//! - Userspace TCP/IP stack based on `smoltcp` supporting transparent TCP proxying without drop.
//! - Bidirectional UDP forwarding via `UdpHub` preserving original source and destination endpoints.
//! - ICMP (v4) and ICMPv6 echo responders for ping connectivity.
//! - Non-destructive policy routing (`auto_route`) using custom routing table (2022) and fwmark rules.
//! - IPv4 netmask configuration via `SIOCSIFNETMASK` and IPv6 addressing support.
//! - Strict compliance with the "None of them is silent" project convention.

#[allow(unused_imports)]
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(target_os = "linux")]
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value;
#[allow(unused_imports)]
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
#[allow(unused_imports)]
use smoltcp::phy::{
    ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken as PhyRxToken,
    TxToken as PhyTxToken,
};
#[allow(unused_imports)]
use smoltcp::socket::tcp::State as TcpState;
#[allow(unused_imports)]
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer};
use smoltcp::time::Instant as SmolInstant;
#[allow(unused_imports)]
use smoltcp::wire::{HardwareAddress, Ipv4Address, Ipv6Address};

use bytes::Bytes;
#[cfg(target_os = "linux")]
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc};
#[cfg(target_os = "linux")]
use tokio::task::JoinSet;

#[allow(unused_imports)]
use crate::inbound::udp::{DEFAULT_UDP_TIMEOUT, DatagramFrame, Reply, TunReply, UdpHub};
#[allow(unused_imports)]
use crate::inbound::{ClientConn, Target, drive_framed};
use crate::logging;
use crate::outbound::urltest::parse_duration;
use crate::route::Router;

const DEFAULT_MTU: usize = 9000;
#[allow(dead_code)]
const SOCKET_BUF: usize = 65_536;
const DEFAULT_TABLE_INDEX: u32 = 2022;
const DEFAULT_RULE_INDEX: u32 = 9000;
#[allow(dead_code)]
const ROUTING_FWMARK: u32 = 0x2022;

const WARN_IGNORED_FIELDS: &[&str] = &[
    "netns",
    "dns_mode",
    "dns_address",
    "auto_redirect",
    "auto_redirect_input_mark",
    "auto_redirect_output_mark",
    "auto_redirect_reset_mark",
    "auto_redirect_nfqueue",
    "auto_redirect_iproute2_fallback_rule_index",
    "exclude_mptcp",
    "loopback_address",
    "route_address_set",
    "route_exclude_address_set",
    "include_interface",
    "exclude_interface",
    "include_uid",
    "include_uid_range",
    "exclude_uid",
    "exclude_uid_range",
    "include_android_user",
    "include_package",
    "exclude_package",
    "include_mac_address",
    "exclude_mac_address",
    "udp_mapping",
    "udp_filtering",
    "udp_nat_max",
    "platform",
    "endpoint_independent_nat",
];

/// Parse CIDR string (e.g. "172.19.0.1/30") into `(Ipv4Addr, u8)`.
pub(crate) fn parse_ipv4_cidr(s: &str) -> anyhow::Result<(Ipv4Addr, u8)> {
    let (ip_str, prefix_str) = s
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("missing prefix length in CIDR {s:?}"))?;
    let ip: Ipv4Addr = ip_str.parse()?;
    let prefix: u8 = prefix_str.parse()?;
    if prefix > 32 {
        anyhow::bail!("invalid IPv4 prefix length {prefix}");
    }
    Ok((ip, prefix))
}

/// Parse IPv6 CIDR string (e.g. "fdfe:dcba:9876::1/64") into `(Ipv6Addr, u8)`.
pub(crate) fn parse_ipv6_cidr(s: &str) -> anyhow::Result<(Ipv6Addr, u8)> {
    let (ip_str, prefix_str) = s
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("missing prefix length in IPv6 CIDR {s:?}"))?;
    let ip: Ipv6Addr = ip_str.parse()?;
    let prefix: u8 = prefix_str.parse()?;
    if prefix > 128 {
        anyhow::bail!("invalid IPv6 prefix length {prefix}");
    }
    Ok((ip, prefix))
}

/// Convert prefix length (e.g. 30) to IPv4 netmask address.
#[allow(dead_code)]
pub(crate) fn prefix_to_ipv4_netmask(prefix: u8) -> Ipv4Addr {
    if prefix == 0 {
        Ipv4Addr::new(0, 0, 0, 0)
    } else if prefix >= 32 {
        Ipv4Addr::new(255, 255, 255, 255)
    } else {
        let mask = !((1u32 << (32 - prefix)) - 1);
        Ipv4Addr::from(mask)
    }
}

#[allow(dead_code)]
pub struct Tun {
    tag: String,
    interface_name: String,
    mtu: usize,
    ipv4_addrs: Vec<(Ipv4Addr, u8)>,
    ipv6_addrs: Vec<(Ipv6Addr, u8)>,
    router: Arc<Router>,
    udp_timeout: Duration,
    local_addr: SocketAddr,
    #[cfg(target_os = "linux")]
    _auto_route: Option<linux::AutoRoute>,
    #[cfg(target_os = "linux")]
    async_fd: AsyncFd<OwnedFd>,
}

impl Tun {
    pub async fn bind(obj: &Value, router: Arc<Router>) -> anyhow::Result<Self> {
        let obj = obj
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("inbound: must be an object"))?;
        let tag = obj.get("tag").and_then(Value::as_str).unwrap_or("tun");
        let at = format!("inbound[{tag}]");

        // Log warnings for any unhonored fields from schema ("None of them is silent")
        for field in WARN_IGNORED_FIELDS {
            if obj.contains_key(*field) {
                logging::warn(format_args!(
                    "inbound tun[{tag}]: option {field:?} is not honored by runtime"
                ));
            }
        }

        let interface_name = obj
            .get("interface_name")
            .and_then(Value::as_str)
            .unwrap_or("tun0")
            .to_string();

        let mtu = obj
            .get("mtu")
            .and_then(Value::as_u64)
            .map(|v| v as usize)
            .unwrap_or(DEFAULT_MTU);

        let gso = obj.get("gso").and_then(Value::as_bool).unwrap_or(false);
        let auto_route = obj
            .get("auto_route")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let strict_route = obj
            .get("strict_route")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let table_index = obj
            .get("iproute2_table_index")
            .and_then(Value::as_u64)
            .map(|v| v as u32)
            .unwrap_or(DEFAULT_TABLE_INDEX);

        let rule_index = obj
            .get("iproute2_rule_index")
            .and_then(Value::as_u64)
            .map(|v| v as u32)
            .unwrap_or(DEFAULT_RULE_INDEX);

        let udp_timeout = parse_duration(
            obj.get("udp_timeout"),
            DEFAULT_UDP_TIMEOUT,
            &format!("{at}: udp_timeout"),
        )?;

        let mut ipv4_addrs = Vec::new();
        let mut ipv6_addrs = Vec::new();

        let collect_addrs =
            |val: Option<&Value>, v4: &mut Vec<(Ipv4Addr, u8)>, v6: &mut Vec<(Ipv6Addr, u8)>| {
                if let Some(v) = val {
                    if let Some(s) = v.as_str() {
                        if let Ok(cidr) = parse_ipv4_cidr(s) {
                            v4.push(cidr);
                        } else if let Ok(cidr) = parse_ipv6_cidr(s) {
                            v6.push(cidr);
                        }
                    } else if let Some(arr) = v.as_array() {
                        for item in arr {
                            if let Some(s) = item.as_str() {
                                if let Ok(cidr) = parse_ipv4_cidr(s) {
                                    v4.push(cidr);
                                } else if let Ok(cidr) = parse_ipv6_cidr(s) {
                                    v6.push(cidr);
                                }
                            }
                        }
                    }
                }
            };

        collect_addrs(obj.get("address"), &mut ipv4_addrs, &mut ipv6_addrs);
        collect_addrs(obj.get("inet4_address"), &mut ipv4_addrs, &mut ipv6_addrs);
        collect_addrs(obj.get("inet6_address"), &mut ipv4_addrs, &mut ipv6_addrs);

        let local_addr = ipv4_addrs
            .first()
            .map(|(ip, _)| SocketAddr::new(IpAddr::V4(*ip), 0))
            .or_else(|| {
                ipv6_addrs
                    .first()
                    .map(|(ip, _)| SocketAddr::new(IpAddr::V6(*ip), 0))
            })
            .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));

        #[cfg(target_os = "linux")]
        {
            if gso {
                logging::warn(format_args!(
                    "inbound tun[{tag}]: GSO unavailable, using kernel-segmented packets"
                ));
            }
            let tun = linux::open_tun(&interface_name, mtu, &ipv4_addrs, &ipv6_addrs)
                .map_err(|err| anyhow::anyhow!("{at}: open tun {interface_name}: {err}"))?;
            let async_fd = AsyncFd::new(tun)?;

            let auto_route_state = auto_route
                .then(|| {
                    linux::AutoRoute::install(
                        &interface_name,
                        strict_route,
                        table_index,
                        rule_index,
                        !ipv4_addrs.is_empty() || ipv6_addrs.is_empty(),
                        !ipv6_addrs.is_empty(),
                    )
                })
                .transpose()
                .map_err(|err| anyhow::anyhow!("{at}: auto_route: {err}"))?;

            logging::info(format_args!(
                "inbound tun[{tag}] opened interface {interface_name} (mtu={mtu}, auto_route={auto_route}, v4={ipv4_addrs:?}, v6={ipv6_addrs:?})"
            ));
            Ok(Self {
                tag: tag.to_string(),
                interface_name,
                mtu,
                ipv4_addrs,
                ipv6_addrs,
                router,
                udp_timeout,
                local_addr,
                _auto_route: auto_route_state,
                async_fd,
            })
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = (
                tag,
                &interface_name,
                mtu,
                gso,
                auto_route,
                strict_route,
                table_index,
                rule_index,
                &ipv4_addrs,
                &ipv6_addrs,
                &router,
                udp_timeout,
                local_addr,
            );
            Err(anyhow::anyhow!("{at}: tun is only supported on Linux"))
        }
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    pub async fn serve(self) {
        #[cfg(target_os = "linux")]
        {
            use tokio::sync::mpsc;

            let (tun_tx, mut tun_rx) = mpsc::channel::<TunReply>(1024);
            let hub = UdpHub::new(
                Arc::clone(&self.router),
                self.udp_timeout,
                DatagramFrame::Raw,
            );
            let _stop_hub = crate::inbound::udp::StopHub(Arc::clone(&hub));
            let reply = Reply::Tun { sender: tun_tx };

            let async_fd = &self.async_fd;

            // The writer belongs to the listener. Stopping the listener drops
            // pending replies and releases the device in the same operation.
            let udp_replies = async {
                while let Some(reply) = tun_rx.recv().await {
                    let packet = match (reply.src, reply.dest) {
                        (SocketAddr::V4(src), SocketAddr::V4(dst)) => build_ipv4_udp(
                            *src.ip(),
                            *dst.ip(),
                            src.port(),
                            dst.port(),
                            &reply.payload,
                        ),
                        (SocketAddr::V6(src), SocketAddr::V6(dst)) => build_ipv6_udp(
                            *src.ip(),
                            *dst.ip(),
                            src.port(),
                            dst.port(),
                            &reply.payload,
                        ),
                        _ => continue,
                    };
                    if let Err(error) = linux::write_packet(async_fd, &packet).await {
                        logging::debug(format_args!(
                            "inbound tun[{}]: UDP reply: {error}",
                            self.tag
                        ));
                    }
                }
            };
            tokio::pin!(udp_replies);

            // Initialize smoltcp stack for user-space TCP transparent proxying
            let mut device = TunDevice::new(self.mtu);
            let mut iconfig = IfaceConfig::new(HardwareAddress::Ip);
            let mut seed = [0u8; 8];
            crate::util::random_bytes(&mut seed)
                .unwrap_or_else(|_| seed = [1, 2, 3, 4, 5, 6, 7, 8]);
            iconfig.random_seed = u64::from_le_bytes(seed);
            let mut iface = Interface::new(iconfig, &mut device, SmolInstant::now());
            iface.set_any_ip(true);

            let mut ip_addrs: Vec<smoltcp::wire::IpCidr> = Vec::new();
            for &(ip4, prefix) in &self.ipv4_addrs {
                ip_addrs.push(smoltcp::wire::IpCidr::new(
                    smoltcp::wire::IpAddress::Ipv4(ip4),
                    prefix,
                ));
            }
            for &(ip6, prefix) in &self.ipv6_addrs {
                ip_addrs.push(smoltcp::wire::IpCidr::new(
                    smoltcp::wire::IpAddress::Ipv6(ip6),
                    prefix,
                ));
            }
            if ip_addrs.is_empty() {
                ip_addrs.push(smoltcp::wire::IpCidr::new(
                    smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(172, 19, 0, 1)),
                    30,
                ));
            }
            // Add catch-all on-link CIDR so smoltcp can emit packets to any client IP directly over TUN
            ip_addrs.push(smoltcp::wire::IpCidr::new(
                smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::UNSPECIFIED),
                0,
            ));
            ip_addrs.push(smoltcp::wire::IpCidr::new(
                smoltcp::wire::IpAddress::Ipv6(smoltcp::wire::Ipv6Address::UNSPECIFIED),
                0,
            ));

            iface.update_ip_addrs(|list| {
                for cidr in ip_addrs {
                    let _ = list.push(cidr);
                }
            });

            let mut sockets = SocketSet::new(Vec::new());
            let mut tcp_sessions: HashMap<(SocketAddr, SocketAddr), TunTcpSession> = HashMap::new();
            let mut scratch_buf = vec![0u8; SOCKET_BUF];

            let mut buf = vec![0u8; self.mtu + 64];

            let notify = Arc::new(Notify::new());
            let mut flows = JoinSet::new();

            loop {
                let now = SmolInstant::now();
                let delay = match iface.poll_at(now, &sockets) {
                    Some(at) if at <= now => Duration::from_millis(1),
                    Some(at) => Duration::from_micros((at - now).total_micros())
                        .min(Duration::from_millis(50)),
                    None => Duration::from_millis(50),
                };

                tokio::select! {
                    read_res = linux::read_packet(async_fd, &mut buf) => {
                        let n = match read_res {
                            Ok(0) => break,
                            Ok(n) => n,
                            Err(e) => {
                                if e.kind() == io::ErrorKind::Interrupted {
                                    continue;
                                }
                                logging::error(format_args!("inbound tun[{}]: read error: {e}", self.tag));
                                break;
                            }
                        };
                        if n < 20 {
                            continue;
                        }

                        let packet = &buf[..n];
                        let handle_packet = match packet[0] >> 4 {
                            4 => handle_ipv4_packet,
                            6 => handle_ipv6_packet,
                            _ => continue,
                        };
                        handle_packet(
                            packet,
                            &self.tag,
                            &self.router,
                            &hub,
                            &reply,
                            &mut flows,
                            &mut device,
                            &mut sockets,
                            &mut tcp_sessions,
                            &notify,
                        );

                        // Drive smoltcp stack immediately after packet arrival
                        drive_tun_stack(
                            &mut iface,
                            &mut device,
                            &mut sockets,
                            &mut tcp_sessions,
                            async_fd,
                            &mut scratch_buf,
                        ).await;
                    }
                    _ = &mut udp_replies => break,
                    _ = flows.join_next(), if !flows.is_empty() => {}
                    _ = notify.notified() => {
                        // Immediate wakeup when application writes data into TunStream
                        drive_tun_stack(
                            &mut iface,
                            &mut device,
                            &mut sockets,
                            &mut tcp_sessions,
                            async_fd,
                            &mut scratch_buf,
                        ).await;
                    }
                    _ = tokio::time::sleep(delay) => {
                        // Periodic/scheduled smoltcp timer poll for TCP retransmissions, ACKs, and session draining
                        drive_tun_stack(
                            &mut iface,
                            &mut device,
                            &mut sockets,
                            &mut tcp_sessions,
                            async_fd,
                            &mut scratch_buf,
                        ).await;
                    }
                }
            }
            flows.shutdown().await;
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = self;
        }
    }
}

/// A smoltcp Virtual Device feeding IP packets between TUN and user-space TCP stack.
#[allow(dead_code)]
struct TunDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl TunDevice {
    #[allow(dead_code)]
    fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
        }
    }
}

/// Cap on the queues between TUN and the userspace stack. A flood the stack
/// cannot drain must drop (the kernel retransmits TCP) rather than grow until
/// the OOM killer picks the daemon on a 128 MiB router.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))] // only the linux TUN path drains these queues
const TUN_QUEUE_CAP: usize = 512;

impl Device for TunDevice {
    type RxToken<'a>
        = TunRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = TunTxToken<'a>
    where
        Self: 'a;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if let Some(packet) = self.rx_queue.pop_front() {
            let rx = TunRxToken { packet };
            let tx = TunTxToken {
                queue: &mut self.tx_queue,
            };
            Some((rx, tx))
        } else {
            None
        }
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(TunTxToken {
            queue: &mut self.tx_queue,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.checksum.ipv4 = smoltcp::phy::Checksum::Tx;
        caps.checksum.tcp = smoltcp::phy::Checksum::Tx;
        caps.checksum.udp = smoltcp::phy::Checksum::Tx;
        caps.checksum.icmpv4 = smoltcp::phy::Checksum::Tx;
        caps.checksum.icmpv6 = smoltcp::phy::Checksum::Tx;
        caps
    }
}

#[allow(dead_code)]
struct TunRxToken {
    packet: Vec<u8>,
}

impl PhyRxToken for TunRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.packet)
    }
}

#[allow(dead_code)]
struct TunTxToken<'a> {
    queue: &'a mut VecDeque<Vec<u8>>,
}

impl PhyTxToken for TunTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buffer = vec![0u8; len];
        let result = f(&mut buffer);
        if self.queue.len() < TUN_QUEUE_CAP {
            self.queue.push_back(buffer);
        }
        result
    }
}

/// An active transparent TCP session bridged between `smoltcp` and the Xrust router.
#[allow(dead_code)]
struct TunTcpSession {
    handle: SocketHandle,
    source: SocketAddr,
    dest: SocketAddr,
    to_app: mpsc::Sender<Bytes>,
    from_app: mpsc::Receiver<Bytes>,
    /// Leftover of a chunk `send_slice` could not fully take; kept until the
    /// socket drains — dropping the tail would silently corrupt the TCP stream.
    pending_app: Option<Bytes>,
    created: Instant,
    app_closed: bool,
    established: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum TunPump {
    Progress,
    Blocked,
    Closed,
}

/// One FIFO chunk. A partial write or error leaves the remainder for the next poll.
fn pump_tun_chunk(
    pending: &mut Option<Bytes>,
    from_app: &mut mpsc::Receiver<Bytes>,
    mut send: impl FnMut(&[u8]) -> Result<usize, smoltcp::socket::tcp::SendError>,
) -> TunPump {
    let chunk = match pending.take() {
        Some(chunk) => chunk,
        None => match from_app.try_recv() {
            Ok(chunk) => chunk,
            Err(mpsc::error::TryRecvError::Empty) => return TunPump::Blocked,
            Err(mpsc::error::TryRecvError::Disconnected) => return TunPump::Closed,
        },
    };
    match send(&chunk) {
        Ok(n) if n == chunk.len() => TunPump::Progress,
        Ok(n) => {
            *pending = Some(chunk.slice(n..));
            TunPump::Blocked
        }
        Err(_) => {
            *pending = Some(chunk);
            TunPump::Blocked
        }
    }
}

type TunReservation = std::pin::Pin<
    Box<
        dyn std::future::Future<
                Output = Result<mpsc::OwnedPermit<Bytes>, mpsc::error::SendError<()>>,
            > + Send,
    >,
>;

/// AsyncRead + AsyncWrite stream adapter bridging mpsc channels to `ClientConn`.
#[allow(dead_code)]
struct TunStream {
    rx: mpsc::Receiver<Bytes>,
    tx: mpsc::Sender<Bytes>,
    notify: Arc<Notify>,
    current: Option<(Bytes, usize)>,
    reservation: Option<TunReservation>,
}

impl AsyncRead for TunStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        loop {
            if let Some((chunk, offset)) = &mut self.current {
                let available = chunk.len() - *offset;
                if available > 0 {
                    let to_copy = available.min(buf.remaining());
                    buf.put_slice(&chunk[*offset..*offset + to_copy]);
                    *offset += to_copy;
                    if *offset >= chunk.len() {
                        self.current = None;
                    }
                    return std::task::Poll::Ready(Ok(()));
                }
                self.current = None;
            }

            match self.rx.poll_recv(cx) {
                std::task::Poll::Ready(Some(chunk)) => {
                    self.current = Some((chunk, 0));
                }
                std::task::Poll::Ready(None) => {
                    return std::task::Poll::Ready(Ok(())); // EOF
                }
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for TunStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        if buf.is_empty() {
            return std::task::Poll::Ready(Ok(0));
        }
        if self.reservation.is_none() {
            self.reservation = Some(Box::pin(self.tx.clone().reserve_owned()));
        }
        let reservation = self.reservation.as_mut().expect("reservation");
        match reservation.as_mut().poll(cx) {
            std::task::Poll::Ready(Ok(permit)) => {
                self.reservation = None;
                permit.send(Bytes::copy_from_slice(buf));
                self.notify.notify_one();
                std::task::Poll::Ready(Ok(buf.len()))
            }
            std::task::Poll::Ready(Err(_)) => {
                self.reservation = None;
                std::task::Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
            }
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        self.notify.notify_one();
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        self.notify.notify_one();
        std::task::Poll::Ready(Ok(()))
    }
}

/// Drive smoltcp stack polling, I/O pumping and egress transmission to TUN.
#[cfg(target_os = "linux")]
async fn drive_tun_stack(
    iface: &mut Interface,
    device: &mut TunDevice,
    sockets: &mut SocketSet<'static>,
    sessions: &mut HashMap<(SocketAddr, SocketAddr), TunTcpSession>,
    async_fd: &AsyncFd<OwnedFd>,
    scratch: &mut [u8],
) {
    let now = SmolInstant::now();
    let _ = iface.poll(now, device, sockets);

    // Pump data between smoltcp TCP sockets and application streams
    let mut finished = Vec::new();

    for (&key, session) in sessions.iter_mut() {
        let sock = sockets.get_mut::<TcpSocket<'static>>(session.handle);
        let state = sock.state();

        if state == TcpState::Established {
            if !session.established {
                session.established = true;
            }

            // Drain data from smoltcp socket to application stream
            while sock.can_recv() {
                let Ok(permit) = session.to_app.try_reserve() else {
                    break;
                };
                match sock.recv_slice(scratch) {
                    Ok(0) => break,
                    Ok(n) => {
                        permit.send(Bytes::copy_from_slice(&scratch[..n]));
                    }
                    Err(_) => break,
                }
            }

            // Drain data from application stream to smoltcp socket
            while sock.can_send() {
                match pump_tun_chunk(&mut session.pending_app, &mut session.from_app, |chunk| {
                    sock.send_slice(chunk)
                }) {
                    TunPump::Progress => {}
                    TunPump::Blocked => break,
                    TunPump::Closed => {
                        session.app_closed = true;
                        sock.close();
                        break;
                    }
                }
            }
        }

        if state == TcpState::Closed
            || state == TcpState::TimeWait
            || (session.app_closed && !sock.can_recv())
        {
            finished.push(key);
        }
    }

    for key in finished {
        if let Some(session) = sessions.remove(&key) {
            sockets.remove(session.handle);
        }
    }

    // Flush smoltcp output and ICMP replies to the TUN interface.
    while let Some(out_pkt) = device.tx_queue.pop_front() {
        if let Err(error) = linux::write_packet(async_fd, &out_pkt).await {
            logging::debug(format_args!("inbound tun: packet write: {error}"));
        }
    }
}

/// Handle a single IPv4 packet arriving on TUN.
#[cfg(target_os = "linux")]
// Keep the explicit shared event-loop state here; grouping it would only change
// the handler interface without simplifying packet processing.
#[allow(clippy::too_many_arguments)]
fn handle_ipv4_packet(
    packet: &[u8],
    tag: &str,
    router: &Arc<Router>,
    hub: &Arc<UdpHub>,
    reply: &Reply,
    flows: &mut JoinSet<()>,
    device: &mut TunDevice,
    sockets: &mut SocketSet<'static>,
    sessions: &mut HashMap<(SocketAddr, SocketAddr), TunTcpSession>,
    notify: &Arc<Notify>,
) {
    if packet.len() < 20 {
        return;
    }
    let ihl = ((packet[0] & 0x0f) * 4) as usize;
    if ihl < 20 || packet.len() < ihl {
        return;
    }
    let proto = packet[9];
    let src_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);

    match proto {
        // ICMP
        1 => {
            if packet.len() >= ihl + 8 {
                let icmp_type = packet[ihl];
                let icmp_code = packet[ihl + 1];
                // Echo Request (type 8, code 0)
                if icmp_type == 8 && icmp_code == 0 {
                    let mut reply_pkt = packet.to_vec();
                    reply_pkt[12..16].copy_from_slice(&dst_ip.octets());
                    reply_pkt[16..20].copy_from_slice(&src_ip.octets());
                    reply_pkt[10] = 0;
                    reply_pkt[11] = 0;
                    let ip_csum = ipv4_checksum(&reply_pkt[..ihl]);
                    reply_pkt[10] = (ip_csum >> 8) as u8;
                    reply_pkt[11] = ip_csum as u8;

                    reply_pkt[ihl] = 0; // Echo Reply (type 0)
                    reply_pkt[ihl + 2] = 0;
                    reply_pkt[ihl + 3] = 0;
                    let icmp_csum = ipv4_checksum(&reply_pkt[ihl..]);
                    reply_pkt[ihl + 2] = (icmp_csum >> 8) as u8;
                    reply_pkt[ihl + 3] = icmp_csum as u8;

                    if device.tx_queue.len() < TUN_QUEUE_CAP {
                        device.tx_queue.push_back(reply_pkt);
                    }
                }
            }
        }
        // UDP
        17 => {
            if packet.len() >= ihl + 8 {
                let src_port = u16::from_be_bytes([packet[ihl], packet[ihl + 1]]);
                let dst_port = u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);
                let udp_len = u16::from_be_bytes([packet[ihl + 4], packet[ihl + 5]]) as usize;
                if udp_len >= 8 && packet.len() >= ihl + udp_len {
                    let payload = &packet[ihl + 8..ihl + udp_len];
                    let source = SocketAddr::new(IpAddr::V4(src_ip), src_port);
                    let dest = SocketAddr::new(IpAddr::V4(dst_ip), dst_port);

                    // one task per opening flow; its other datagrams queue
                    if let Some(opener) = hub.offer(source, dest, payload) {
                        let reply = reply.clone();
                        let tag = tag.to_string();
                        flows.spawn(async move {
                            let _ = opener.run(reply, &tag).await;
                        });
                    }
                }
            }
        }
        // TCP
        6 if packet.len() >= ihl + 20 => {
            let src_port = u16::from_be_bytes([packet[ihl], packet[ihl + 1]]);
            let dst_port = u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);
            let source = SocketAddr::new(IpAddr::V4(src_ip), src_port);
            let dest = SocketAddr::new(IpAddr::V4(dst_ip), dst_port);
            let key = (source, dest);

            let tcp_flags = packet[ihl + 13];
            let is_syn = (tcp_flags & 0x02) != 0 && (tcp_flags & 0x10) == 0;

            if is_syn && !sessions.contains_key(&key) {
                let rx_buf = TcpSocketBuffer::new(vec![0u8; SOCKET_BUF]);
                let tx_buf = TcpSocketBuffer::new(vec![0u8; SOCKET_BUF]);
                let mut sock = TcpSocket::new(rx_buf, tx_buf);

                if sock.listen(dest).is_ok() {
                    let handle = sockets.add(sock);
                    let (to_app_tx, to_app_rx) = mpsc::channel(64);
                    let (from_app_tx, from_app_rx) = mpsc::channel(64);

                    let tun_stream = TunStream {
                        rx: to_app_rx,
                        tx: from_app_tx,
                        notify: Arc::clone(notify),
                        current: None,
                        reservation: None,
                    };

                    let client = ClientConn::framed(Box::new(tun_stream), source);
                    let router = Arc::clone(router);
                    let tag = tag.to_string();

                    flows.spawn(async move {
                        let _ = drive_framed(client, source, Target::Ip(dest), &tag, &router).await;
                    });

                    sessions.insert(
                        key,
                        TunTcpSession {
                            handle,
                            source,
                            dest,
                            to_app: to_app_tx,
                            from_app: from_app_rx,
                            pending_app: None,
                            created: Instant::now(),
                            app_closed: false,
                            established: false,
                        },
                    );
                }
            }

            if device.rx_queue.len() < TUN_QUEUE_CAP {
                device.rx_queue.push_back(packet.to_vec());
            }
        }
        _ => {}
    }
}

/// Handle a single IPv6 packet arriving on TUN.
#[cfg(target_os = "linux")]
// Mirrors the IPv4 handler and uses the same event-loop state.
#[allow(clippy::too_many_arguments)]
fn handle_ipv6_packet(
    packet: &[u8],
    tag: &str,
    router: &Arc<Router>,
    hub: &Arc<UdpHub>,
    reply: &Reply,
    flows: &mut JoinSet<()>,
    device: &mut TunDevice,
    sockets: &mut SocketSet<'static>,
    sessions: &mut HashMap<(SocketAddr, SocketAddr), TunTcpSession>,
    notify: &Arc<Notify>,
) {
    if packet.len() < 40 {
        return;
    }
    let mut src_bytes = [0u8; 16];
    src_bytes.copy_from_slice(&packet[8..24]);
    let mut dst_bytes = [0u8; 16];
    dst_bytes.copy_from_slice(&packet[24..40]);
    let src_ip = Ipv6Addr::from(src_bytes);
    let dst_ip = Ipv6Addr::from(dst_bytes);
    let proto = packet[6];
    let payload = &packet[40..];

    match proto {
        // ICMPv6
        58 => {
            if payload.len() >= 8 {
                let icmp_type = payload[0];
                let icmp_code = payload[1];
                // Echo Request (type 128, code 0)
                if icmp_type == 128 && icmp_code == 0 {
                    let mut reply_pkt = packet.to_vec();
                    reply_pkt[8..24].copy_from_slice(&dst_ip.octets());
                    reply_pkt[24..40].copy_from_slice(&src_ip.octets());
                    reply_pkt[40] = 129; // Echo Reply (type 129)
                    reply_pkt[42] = 0;
                    reply_pkt[43] = 0;
                    let csum = ipv6_icmp_checksum(dst_ip, src_ip, &reply_pkt[40..]);
                    reply_pkt[42] = (csum >> 8) as u8;
                    reply_pkt[43] = csum as u8;

                    if device.tx_queue.len() < TUN_QUEUE_CAP {
                        device.tx_queue.push_back(reply_pkt);
                    }
                }
            }
        }
        // UDP
        17 => {
            if payload.len() >= 8 {
                let src_port = u16::from_be_bytes([payload[0], payload[1]]);
                let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
                let udp_len = u16::from_be_bytes([payload[4], payload[5]]) as usize;
                if udp_len >= 8 && payload.len() >= udp_len {
                    let data = &payload[8..udp_len];
                    let source = SocketAddr::new(IpAddr::V6(src_ip), src_port);
                    let dest = SocketAddr::new(IpAddr::V6(dst_ip), dst_port);

                    // one task per opening flow; its other datagrams queue
                    if let Some(opener) = hub.offer(source, dest, data) {
                        let reply = reply.clone();
                        let tag = tag.to_string();
                        flows.spawn(async move {
                            let _ = opener.run(reply, &tag).await;
                        });
                    }
                }
            }
        }
        // TCP
        6 if payload.len() >= 20 => {
            let src_port = u16::from_be_bytes([payload[0], payload[1]]);
            let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
            let source = SocketAddr::new(IpAddr::V6(src_ip), src_port);
            let dest = SocketAddr::new(IpAddr::V6(dst_ip), dst_port);
            let key = (source, dest);

            let tcp_flags = payload[13];
            let is_syn = (tcp_flags & 0x02) != 0 && (tcp_flags & 0x10) == 0;

            if is_syn && !sessions.contains_key(&key) {
                let rx_buf = TcpSocketBuffer::new(vec![0u8; SOCKET_BUF]);
                let tx_buf = TcpSocketBuffer::new(vec![0u8; SOCKET_BUF]);
                let mut sock = TcpSocket::new(rx_buf, tx_buf);

                if sock.listen(dest).is_ok() {
                    let handle = sockets.add(sock);
                    let (to_app_tx, to_app_rx) = mpsc::channel(64);
                    let (from_app_tx, from_app_rx) = mpsc::channel(64);

                    let tun_stream = TunStream {
                        rx: to_app_rx,
                        tx: from_app_tx,
                        notify: Arc::clone(notify),
                        current: None,
                        reservation: None,
                    };

                    let client = ClientConn::framed(Box::new(tun_stream), source);
                    let router = Arc::clone(router);
                    let tag = tag.to_string();

                    flows.spawn(async move {
                        let _ = drive_framed(client, source, Target::Ip(dest), &tag, &router).await;
                    });

                    sessions.insert(
                        key,
                        TunTcpSession {
                            handle,
                            source,
                            dest,
                            to_app: to_app_tx,
                            from_app: from_app_rx,
                            pending_app: None,
                            created: Instant::now(),
                            app_closed: false,
                            established: false,
                        },
                    );
                }
            }

            if device.rx_queue.len() < TUN_QUEUE_CAP {
                device.rx_queue.push_back(packet.to_vec());
            }
        }
        _ => {}
    }
}

/// Compute IPv4 16-bit one's complement checksum.
pub(crate) fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in header.chunks(2) {
        let word = u16::from_be_bytes([chunk[0], *chunk.get(1).unwrap_or(&0)]);
        sum += word as u32;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Construct a raw IPv4 UDP packet.
#[allow(dead_code)]
pub(crate) fn build_ipv4_udp(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let total_len = 20 + 8 + payload.len();
    let mut pkt = vec![0u8; total_len];

    // IPv4 header (20 bytes)
    pkt[0] = 0x45; // Version 4, IHL 5
    pkt[1] = 0x00; // DSCP / ECN
    pkt[2] = (total_len >> 8) as u8;
    pkt[3] = total_len as u8;
    pkt[4] = 0x00; // Identification
    pkt[5] = 0x00;
    pkt[6] = 0x40; // Flags: Don't Fragment (DF)
    pkt[7] = 0x00;
    pkt[8] = 64; // TTL
    pkt[9] = 17; // Protocol: UDP
    pkt[10] = 0; // Checksum placeholder
    pkt[11] = 0;
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());

    let ip_csum = ipv4_checksum(&pkt[..20]);
    pkt[10] = (ip_csum >> 8) as u8;
    pkt[11] = ip_csum as u8;

    // UDP header (8 bytes)
    let udp_len = 8 + payload.len();
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[26] = 0; // Checksum optional for IPv4 UDP
    pkt[27] = 0;

    // Payload
    pkt[28..].copy_from_slice(payload);
    pkt
}

/// Construct a raw IPv6 UDP packet with RFC-compliant checksum.
#[allow(dead_code)]
pub(crate) fn build_ipv6_udp(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    let ulen = 8 + payload.len();
    let total = 40 + ulen;
    let mut pkt = Vec::with_capacity(total);
    pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    pkt.extend_from_slice(&(ulen as u16).to_be_bytes());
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

/// RFC 2460 IPv6 UDP checksum calculation.
#[allow(dead_code)]
pub(crate) fn ipv6_udp_checksum(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> u16 {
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

/// IPv6 ICMPv6 checksum calculation.
#[allow(dead_code)]
pub(crate) fn ipv6_icmp_checksum(src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in src.octets().chunks(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    for chunk in dst.octets().chunks(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    let len = payload.len() as u32;
    sum += (len >> 16) & 0xffff;
    sum += len & 0xffff;
    sum += 58u32; // Next Header: ICMPv6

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

#[cfg(target_os = "linux")]
mod linux {
    use std::io;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::os::unix::fs::OpenOptionsExt;

    use socket2::{Domain, Socket, Type};
    use tokio::io::unix::AsyncFd;

    use super::{ROUTING_FWMARK, prefix_to_ipv4_netmask};

    // Linux UAPI if_tun.h: fail TUNSETIFF if the requested device exists.
    const IFF_TUN_EXCL: libc::c_int = 0x8000;

    fn interface_name_bytes(name: &str) -> io::Result<&[u8]> {
        let bytes = name.as_bytes();
        if bytes.is_empty() || bytes.len() >= libc::IFNAMSIZ || bytes.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "TUN interface name must be 1 to {} bytes with no NUL",
                    libc::IFNAMSIZ - 1
                ),
            ));
        }
        if bytes.contains(&b'%') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN requires a fixed interface name without a template",
            ));
        }
        Ok(bytes)
    }

    pub fn open_tun(
        name: &str,
        mtu: usize,
        v4_addrs: &[(Ipv4Addr, u8)],
        v6_addrs: &[(Ipv6Addr, u8)],
    ) -> io::Result<OwnedFd> {
        let name_bytes = interface_name_bytes(name)?;
        let tun: OwnedFd = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open("/dev/net/tun")?
            .into();
        let fd = tun.as_raw_fd();

        let mut ifreq: libc::ifreq = unsafe { std::mem::zeroed() };
        for (slot, &byte) in ifreq.ifr_name.iter_mut().zip(name_bytes) {
            *slot = byte as libc::c_char;
        }

        // Require the kernel to finish segmentation and checksums before
        // handing packets to the userspace IP stack.
        ifreq.ifr_ifru.ifru_flags =
            (libc::IFF_TUN | libc::IFF_NO_PI | IFF_TUN_EXCL) as libc::c_short;
        if unsafe { libc::ioctl(fd, libc::TUNSETIFF as _, &mut ifreq) } < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EBUSY) {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("TUN interface {name:?} already exists"),
                ));
            }
            return Err(error);
        }

        let sock = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
        let set = |operation: libc::c_ulong, ifreq: &mut libc::ifreq| {
            if unsafe { libc::ioctl(sock.as_raw_fd(), operation as _, ifreq) } < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        };

        ifreq.ifr_ifru.ifru_mtu = libc::c_int::try_from(mtu).map_err(io::Error::other)?;
        set(libc::SIOCSIFMTU as _, &mut ifreq)?;
        set(libc::SIOCGIFFLAGS as _, &mut ifreq)?;
        unsafe {
            ifreq.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
        }
        set(libc::SIOCSIFFLAGS as _, &mut ifreq)?;

        if let Some(&(ip, prefix)) = v4_addrs.first() {
            let sin = unsafe { &mut ifreq.ifr_ifru.ifru_addr as *mut _ as *mut libc::sockaddr_in };
            unsafe {
                (*sin).sin_family = libc::AF_INET as libc::sa_family_t;
                (*sin).sin_addr.s_addr = u32::from_ne_bytes(ip.octets());
            }
            set(libc::SIOCSIFADDR as _, &mut ifreq)?;

            let mask = prefix_to_ipv4_netmask(prefix);
            let sin =
                unsafe { &mut ifreq.ifr_ifru.ifru_netmask as *mut _ as *mut libc::sockaddr_in };
            unsafe {
                (*sin).sin_family = libc::AF_INET as libc::sa_family_t;
                (*sin).sin_addr.s_addr = u32::from_ne_bytes(mask.octets());
            }
            set(libc::SIOCSIFNETMASK as _, &mut ifreq)?;
        }

        for &(ip6, prefix) in v6_addrs {
            run_ip(&["-6", "addr", "add", &format!("{ip6}/{prefix}"), "dev", name])?;
        }
        Ok(tun)
    }

    // RTPROT is matched by both ip route del and ip rule del. An owned
    // cleanup must not match an administrator's entry just by table/pref.
    const TUN_ROUTE_PROTOCOL: &str = "242";

    struct RouteEntry {
        family: &'static str,
        kind: &'static str,
        selector: Vec<String>,
    }

    impl RouteEntry {
        fn args(&self, verb: &'static str) -> Vec<&str> {
            let mut args = vec![self.family, self.kind, verb];
            args.extend(self.selector.iter().map(String::as_str));
            args.extend([
                if self.kind == "route" {
                    "proto"
                } else {
                    "protocol"
                },
                TUN_ROUTE_PROTOCOL,
            ]);
            args
        }
    }

    pub(super) struct AutoRoute(OwnedRoutes);

    impl AutoRoute {
        pub(super) fn install(
            iface: &str,
            strict: bool,
            table: u32,
            pref: u32,
            has_v4: bool,
            has_v6: bool,
        ) -> io::Result<Self> {
            let mut state = Self(OwnedRoutes::default());
            state.0.apply(
                Self::entries(iface, strict, table, pref, has_v4, has_v6),
                run_ip,
            )?;
            Ok(state)
        }

        fn entries(
            iface: &str,
            strict: bool,
            table: u32,
            pref: u32,
            has_v4: bool,
            has_v6: bool,
        ) -> Vec<RouteEntry> {
            let table = table.to_string();
            let suppress_pref = pref.saturating_sub(1).to_string();
            let pref = pref.to_string();
            let fwmark = format!("0x{ROUTING_FWMARK:x}");
            let mut routes = Vec::new();
            let mut rules = Vec::new();
            for (family, enabled) in [("-4", has_v4), ("-6", has_v6)] {
                if !enabled {
                    continue;
                }
                let entry = |kind: &'static str, values: &[&str]| RouteEntry {
                    family,
                    kind,
                    selector: values.iter().map(|value| (*value).to_owned()).collect(),
                };
                // Build the alternate tables before any policy can select them.
                let mut default = vec!["default", "dev", iface, "table", &table];
                if family == "-6" {
                    // Linux uses 1024 for a userspace IPv6 route with no supplied metric.
                    default.extend(["metric", "1024"]);
                }
                routes.push(entry("route", &default));
                if strict {
                    let metric = if family == "-4" { "1024" } else { "32767" };
                    routes.push(entry(
                        "route",
                        &["blackhole", "default", "table", &table, "metric", metric],
                    ));
                }

                // Keep LAN/router local routes from main, but suppress its
                // default before selecting the TUN for unmarked traffic.
                rules.push(entry(
                    "rule",
                    &[
                        "table",
                        "main",
                        "suppress_prefixlength",
                        "0",
                        "pref",
                        &suppress_pref,
                    ],
                ));
                rules.push(entry(
                    "rule",
                    &["not", "fwmark", &fwmark, "lookup", &table, "pref", &pref],
                ));
            }
            routes.extend(rules);
            routes
        }
    }

    #[derive(Default)]
    struct OwnedRoutes {
        added: Vec<RouteEntry>,
    }

    impl OwnedRoutes {
        fn apply(
            &mut self,
            entries: impl IntoIterator<Item = RouteEntry>,
            mut run: impl FnMut(&[&str]) -> io::Result<()>,
        ) -> io::Result<()> {
            for entry in entries {
                // Add must fail rather than replace an existing route.
                if let Err(error) = run(&entry.args("add")) {
                    return match self.remove_with_retry(&mut run) {
                        Ok(()) => Err(error),
                        Err(cleanup) => Err(io::Error::new(
                            error.kind(),
                            format!("{error}. Auto-route rollback also failed: {cleanup}"),
                        )),
                    };
                }
                self.added.push(entry);
            }
            Ok(())
        }

        fn remove(&mut self, mut run: impl FnMut(&[&str]) -> io::Result<()>) -> io::Result<()> {
            let mut remaining = Vec::new();
            let mut errors = Vec::new();
            while let Some(entry) = self.added.pop() {
                if let Err(error) = run(&entry.args("del")) {
                    errors.push(error.to_string());
                    remaining.push(entry);
                }
            }
            self.added.extend(remaining.into_iter().rev());
            if errors.is_empty() {
                Ok(())
            } else {
                Err(io::Error::other(errors.join(" | ")))
            }
        }

        fn remove_with_retry(
            &mut self,
            mut run: impl FnMut(&[&str]) -> io::Result<()>,
        ) -> io::Result<()> {
            if let Err(error) = self.remove(&mut run) {
                crate::logging::warn(format_args!(
                    "inbound tun: retrying {} auto-route cleanup operations: {error}",
                    self.added.len()
                ));
                return self.remove(run);
            }
            Ok(())
        }
    }

    impl Drop for AutoRoute {
        fn drop(&mut self) {
            if let Err(error) = self.0.remove_with_retry(run_ip) {
                crate::logging::error(format_args!(
                    "inbound tun: {} auto-route entries could not be removed: {error}",
                    self.0.added.len()
                ));
            }
        }
    }

    fn run_ip(args: &[&str]) -> io::Result<()> {
        let output = std::process::Command::new("ip").args(args).output()?;
        if output.status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "ip {}: {}",
                args.join(" "),
                String::from_utf8_lossy(&output.stderr).trim()
            )))
        }
    }

    pub async fn read_packet(async_fd: &AsyncFd<OwnedFd>, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut guard = async_fd.readable().await?;
            match guard.try_io(|inner| {
                let n = unsafe {
                    libc::read(
                        inner.as_raw_fd(),
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                    )
                };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(res) => return res,
                Err(_would_block) => continue,
            }
        }
    }

    pub async fn write_packet(async_fd: &AsyncFd<OwnedFd>, data: &[u8]) -> io::Result<()> {
        loop {
            let mut guard = async_fd.writable().await?;
            match guard.try_io(|inner| {
                let n = unsafe {
                    libc::write(
                        inner.as_raw_fd(),
                        data.as_ptr() as *const libc::c_void,
                        data.len(),
                    )
                };
                match n {
                    n if n < 0 => Err(io::Error::last_os_error()),
                    n if n as usize == data.len() => Ok(()),
                    _ => Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "short TUN packet write",
                    )),
                }
            }) {
                Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => continue,
                Ok(res) => return res,
                Err(_would_block) => continue,
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn tun_interface_name_requires_an_exact_fixed_linux_name() {
            let longest = "é".repeat((libc::IFNAMSIZ - 1) / 2) + "a";
            assert_eq!(interface_name_bytes(&longest).unwrap(), longest.as_bytes());
            let too_long = longest + "b";
            for rejected in ["", "tun\0other", "tun%d", too_long.as_str()] {
                assert_eq!(
                    interface_name_bytes(rejected).unwrap_err().kind(),
                    io::ErrorKind::InvalidInput
                );
            }
        }

        #[test]
        fn auto_route_rolls_back_only_successful_exact_entries() {
            let entries = || AutoRoute::entries("tun-test", true, 2022, 9000, true, true);
            let render = |entry: &RouteEntry, verb| entry.args(verb).join(" ");
            let add = |entry: &RouteEntry| render(entry, "add");
            let del = |entry: &RouteEntry| render(entry, "del");
            let plan = entries();
            assert_eq!(plan.len(), 8);
            assert_eq!(
                add(&plan[0]),
                "-4 route add default dev tun-test table 2022 proto 242"
            );
            assert_eq!(
                add(&plan[1]),
                "-4 route add blackhole default table 2022 metric 1024 proto 242"
            );
            assert_eq!(
                add(&plan[2]),
                "-6 route add default dev tun-test table 2022 metric 1024 proto 242"
            );
            assert_eq!(
                add(&plan[3]),
                "-6 route add blackhole default table 2022 metric 32767 proto 242"
            );
            assert_eq!(
                add(&plan[7]),
                "-6 rule add not fwmark 0x2022 lookup 2022 pref 9000 protocol 242"
            );

            for fail_at in 0..plan.len() {
                let mut operations = Vec::new();
                let mut state = OwnedRoutes::default();
                assert!(
                    state
                        .apply(entries(), |args| {
                            let step = operations.len();
                            operations.push(args.join(" "));
                            if step == fail_at {
                                return Err(io::Error::new(
                                    io::ErrorKind::AlreadyExists,
                                    "occupied",
                                ));
                            }
                            Ok(())
                        })
                        .is_err()
                );
                let mut expected = plan[..=fail_at].iter().map(add).collect::<Vec<_>>();
                expected.extend(plan[..fail_at].iter().rev().map(del));
                assert_eq!(operations, expected);
            }

            let mut state = OwnedRoutes::default();
            state.apply(entries(), |_| Ok(())).unwrap();
            let mut removed = Vec::new();
            state
                .remove(|args| {
                    removed.push(args.join(" "));
                    Ok(())
                })
                .unwrap();
            assert_eq!(removed, plan.iter().rev().map(del).collect::<Vec<_>>());
        }

        #[test]
        fn auto_route_ipv6_only_keeps_ipv4_out_of_the_plan() {
            let plan = AutoRoute::entries("tun-test", true, 2022, 9000, false, true);
            assert_eq!(plan.len(), 4);
            assert!(plan.iter().all(|entry| entry.family == "-6"));
            assert_eq!(
                plan[0].args("add").join(" "),
                "-6 route add default dev tun-test table 2022 metric 1024 proto 242"
            );
            assert_eq!(
                plan[1].args("add").join(" "),
                "-6 route add blackhole default table 2022 metric 32767 proto 242"
            );
        }

        #[test]
        fn auto_route_retries_only_failed_deletions_after_partial_start() {
            let plan = AutoRoute::entries("tun-test", true, 2022, 9000, true, false);
            let initial_adds = plan
                .iter()
                .map(|entry| entry.args("add").join(" "))
                .collect::<Vec<_>>();
            let first_cleanup = plan[..3]
                .iter()
                .rev()
                .map(|entry| entry.args("del").join(" "))
                .collect::<Vec<_>>();
            let mut calls = Vec::new();
            let mut state = OwnedRoutes::default();
            let error = state
                .apply(plan, |args| {
                    let step = calls.len();
                    calls.push(args.join(" "));
                    match step {
                        3 => Err(io::Error::new(io::ErrorKind::AlreadyExists, "occupied")),
                        4 | 6 => Err(io::Error::other("temporary delete failure")),
                        _ => Ok(()),
                    }
                })
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
            let mut expected = initial_adds;
            expected.extend(first_cleanup.iter().cloned());
            expected.extend([first_cleanup[0].clone(), first_cleanup[2].clone()]);
            assert_eq!(calls, expected);
        }
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn partial_tcp_writes_and_errors_preserve_byte_order_until_eof() {
        let (sender, mut receiver) = mpsc::channel(2);
        sender.send(Bytes::from_static(b"abcdef")).await.unwrap();
        sender.send(Bytes::from_static(b"ghijk")).await.unwrap();
        drop(sender);
        let mut pending = None;
        assert_eq!(
            pump_tun_chunk(&mut pending, &mut receiver, |_| Err(
                smoltcp::socket::tcp::SendError::InvalidState
            )),
            TunPump::Blocked
        );
        let mut received = Vec::new();
        loop {
            let state = pump_tun_chunk(&mut pending, &mut receiver, |chunk| {
                let n = chunk.len().min(2);
                received.extend_from_slice(&chunk[..n]);
                Ok(n)
            });
            if state == TunPump::Closed {
                break;
            }
        }
        assert_eq!(received, b"abcdefghijk");
        assert!(pending.is_none());
    }

    #[tokio::test]
    async fn full_tun_channel_waits_then_writes_without_spinning() {
        use tokio::io::AsyncWriteExt;
        let (tx, mut receiver) = mpsc::channel(1);
        let (_, rx) = mpsc::channel(1);
        tx.send(Bytes::from_static(b"first")).await.unwrap();
        let mut stream = TunStream {
            rx,
            tx,
            notify: Arc::new(Notify::new()),
            current: None,
            reservation: None,
        };
        assert!(
            tokio::time::timeout(Duration::from_millis(20), stream.write_all(b"second"))
                .await
                .is_err()
        );
        assert!(stream.reservation.is_some());
        assert_eq!(receiver.recv().await.unwrap(), Bytes::from_static(b"first"));
        tokio::time::timeout(Duration::from_secs(1), stream.write_all(b"second"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            receiver.recv().await.unwrap(),
            Bytes::from_static(b"second")
        );
        drop(receiver);
        assert_eq!(
            stream.write_all(b"closed").await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    use super::*;

    #[test]
    fn parse_cidr_valid() {
        let (ip, prefix) = parse_ipv4_cidr("172.19.0.1/30").unwrap();
        assert_eq!(ip, Ipv4Addr::new(172, 19, 0, 1));
        assert_eq!(prefix, 30);
    }

    #[test]
    fn parse_cidr_invalid() {
        assert!(parse_ipv4_cidr("172.19.0.1").is_err());
        assert!(parse_ipv4_cidr("172.19.0.1/33").is_err());
    }

    #[test]
    fn parse_ipv6_cidr_valid() {
        let (ip, prefix) = parse_ipv6_cidr("fdfe:dcba:9876::1/64").unwrap();
        assert_eq!(ip, "fdfe:dcba:9876::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(prefix, 64);
    }

    #[test]
    fn prefix_to_netmask_calculation() {
        assert_eq!(
            prefix_to_ipv4_netmask(30),
            Ipv4Addr::new(255, 255, 255, 252)
        );
        assert_eq!(prefix_to_ipv4_netmask(24), Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(
            prefix_to_ipv4_netmask(32),
            Ipv4Addr::new(255, 255, 255, 255)
        );
        assert_eq!(prefix_to_ipv4_netmask(0), Ipv4Addr::new(0, 0, 0, 0));
    }

    #[test]
    fn ipv4_udp_packet_and_checksum() {
        let payload = b"ping test";
        let pkt = build_ipv4_udp(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            1234,
            5678,
            payload,
        );
        assert_eq!(pkt.len(), 20 + 8 + payload.len());
        assert_eq!(pkt[0], 0x45);
        assert_eq!(pkt[9], 17); // UDP
        let csum = ipv4_checksum(&pkt[..20]);
        assert_eq!(csum, 0); // Self-cancelling with embedded csum
    }

    #[test]
    fn ipv6_udp_packet_builder() {
        let src = "2001:db8::1".parse::<Ipv6Addr>().unwrap();
        let dst = "2001:db8::2".parse::<Ipv6Addr>().unwrap();
        let payload = b"ipv6 payload";
        let pkt = build_ipv6_udp(src, dst, 53, 54321, payload);
        assert_eq!(pkt.len(), 40 + 8 + payload.len());
        assert_eq!(pkt[0] >> 4, 6);
        assert_eq!(pkt[6], 17); // UDP
    }

    #[test]
    fn icmp_checksum_calc() {
        let header = [0x08, 0x00, 0x00, 0x00, 0x12, 0x34, 0x00, 0x01];
        let csum = ipv4_checksum(&header);
        assert_ne!(csum, 0);
    }

    #[test]
    fn tun_device_smoltcp_capabilities() {
        let dev = TunDevice::new(1500);
        let caps = dev.capabilities();
        assert_eq!(caps.medium, Medium::Ip);
        assert_eq!(caps.max_transmission_unit, 1500);
    }

    #[test]
    fn smoltcp_syn_ack_generation() {
        use smoltcp::wire::{
            IpAddress, IpCidr, IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr, TcpControl,
            TcpPacket, TcpRepr,
        };

        let mut device = TunDevice::new(1500);
        let mut iconfig = IfaceConfig::new(HardwareAddress::Ip);
        iconfig.random_seed = 12345678;
        let mut iface = Interface::new(iconfig, &mut device, SmolInstant::now());
        iface.set_any_ip(true);
        iface.update_ip_addrs(|list| {
            list.push(IpCidr::new(
                IpAddress::Ipv4(Ipv4Address::new(172, 19, 200, 1)),
                30,
            ))
            .unwrap();
        });

        let mut sockets = SocketSet::new(Vec::new());
        let rx_buf = TcpSocketBuffer::new(vec![0u8; 1024]);
        let tx_buf = TcpSocketBuffer::new(vec![0u8; 1024]);
        let mut sock = TcpSocket::new(rx_buf, tx_buf);
        let dest = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 200, 2)), 45000);
        assert!(sock.listen(dest).is_ok());
        sockets.add(sock);

        // Build TCP SYN packet
        let tcp_repr = TcpRepr {
            src_port: 12345,
            dst_port: 45000,
            control: TcpControl::Syn,
            seq_number: smoltcp::wire::TcpSeqNumber(100),
            ack_number: None,
            window_len: 65535,
            window_scale: None,
            max_seg_size: Some(1460),
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        };
        let ip_repr = Ipv4Repr {
            src_addr: Ipv4Address::new(172, 19, 200, 1),
            dst_addr: Ipv4Address::new(172, 19, 200, 2),
            next_header: IpProtocol::Tcp,
            payload_len: tcp_repr.header_len(),
            hop_limit: 64,
        };

        let mut pkt_bytes = vec![0u8; ip_repr.buffer_len() + tcp_repr.header_len()];
        let mut ip_packet = Ipv4Packet::new_unchecked(&mut pkt_bytes);
        ip_repr.emit(&mut ip_packet, &ChecksumCapabilities::ignored());
        let mut tcp_packet = TcpPacket::new_unchecked(ip_packet.payload_mut());
        tcp_repr.emit(
            &mut tcp_packet,
            &IpAddress::Ipv4(ip_repr.src_addr),
            &IpAddress::Ipv4(ip_repr.dst_addr),
            &ChecksumCapabilities::ignored(),
        );

        device.rx_queue.push_back(pkt_bytes);
        let now = SmolInstant::now();
        let polled = iface.poll(now, &mut device, &mut sockets);
        println!(
            "iface.poll returned: {polled:?}, tx_queue len: {}",
            device.tx_queue.len()
        );
        assert!(
            !device.tx_queue.is_empty(),
            "expected SYN-ACK packet in tx_queue"
        );
    }
}
