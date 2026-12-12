//! Shared UDP packet path for direct / tproxy inbounds: a small NAT-like
//! session table keyed by (source, destination) that either hijacks DNS
//! (one exchange per datagram) or forwards through a connected outbound UDP
//! socket with an idle-timeout reverse reader (reference `udpnat.Service`).

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant};

use portable_atomic::AtomicU64;

#[cfg(any(feature = "server-inbounds", test))]
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UdpSocket;

use crate::dns::QueryMeta;
#[cfg(any(feature = "server-inbounds", test))]
use crate::inbound::AnyWrite;
use crate::inbound::Target;
use crate::logging;
use crate::route::sniff_bittorrent::observe::UdpObservation;
use crate::route::{ConnContext, Decision, Router, RouterInner, RoutingGeneration};

/// Idle timeout for an outbound UDP flow (sing-box `C.UDPTimeout` family;
/// route-options `udp_timeout` is applied per-flow when present).
pub(crate) const DEFAULT_UDP_TIMEOUT: Duration = Duration::from_secs(120);

pub(super) fn effective_udp_timeout(timeout: Duration) -> Duration {
    if timeout.is_zero() {
        DEFAULT_UDP_TIMEOUT
    } else {
        timeout
    }
}
const SWEEP_INTERVAL: Duration = Duration::from_secs(30);

/// Open flows one hub keeps; a new flow past it closes the one idle the
/// longest. The same bound caps the flows opening at once. Reference
/// `udpnat.New`: a 1024-entry LRU that closes what it evicts.
pub(crate) const MAX_UDP_FLOWS: usize = 1024;

thread_local! {
    /// One 64 KiB receive buffer per worker thread for every flow's reader,
    /// so an idle flow keeps no buffer and a busy one only its datagrams.
    static RECV_SCRATCH: std::cell::RefCell<Vec<u8>> =
        std::cell::RefCell::new(vec![0u8; 64 * 1024]);
}

/// Receive one datagram on `sock` and hand its bytes to `take`, which must
/// not await or receive again.
pub(crate) async fn recv_with<R>(
    sock: &UdpSocket,
    mut take: impl FnMut(&[u8]) -> R,
) -> io::Result<R> {
    recv_in_scratch(sock, |buf| sock.try_recv(buf).map(|n| take(&buf[..n]))).await
}

/// Poll the socket using the worker's receive buffer. The callback runs
/// synchronously and returns an owned result before the next await.
pub(crate) async fn recv_in_scratch<R>(
    sock: &UdpSocket,
    mut receive: impl FnMut(&mut [u8]) -> io::Result<R>,
) -> io::Result<R> {
    loop {
        sock.readable().await?;
        let got = RECV_SCRATCH.with(|scratch| receive(&mut scratch.borrow_mut()));
        match got {
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
            other => return other,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct FlowKey {
    source: SocketAddr,
    dest: Target,
    scope: FlowScope,
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum FlowScope {
    Network,
    Socks(u64),
    #[cfg(any(feature = "server-inbounds", test))]
    Hy2(u64, u32, Arc<str>),
}

impl FlowKey {
    fn network(source: SocketAddr, dest: SocketAddr) -> Self {
        Self {
            source,
            dest: Target::Ip(dest),
            scope: FlowScope::Network,
        }
    }
}

/// Packets held back while the outbound socket is not writable. The old
/// code spent one `to_vec()` plus one `tokio::spawn` per packet here, which
/// turns a temporary full send buffer into a task-and-memory avalanche.
/// Now one writer task drains a bounded backlog and the newest packet is
/// dropped at the cap -- a UDP proxy loses datagrams under pressure anyway,
/// the difference is only whether it also loses its budget.
const UDP_BACKLOG_MAX: usize = 64;

/// How many datagrams a flow may hold while a QUIC ClientHello comes
/// together. A post-quantum hello takes two; past this it is not coming.
const MAX_SNIFF_DATAGRAMS: usize = 8;

/// Datagrams a flow may queue while its first datagram opens the outbound.
/// The opener sends them in arrival order once the flow is up; the ones past
/// the cap are dropped. A QUIC or DNS client sends a handful before it waits
/// for an answer, and a full 64 KiB datagram per slot keeps the worst case at
/// 1 MiB per opening flow (about 24 KiB at a 1500-byte MTU).
const MAX_OPENING_DATAGRAMS: usize = 16;

/// `hijack-dns` exchanges one hub runs at once; a query past it is dropped
/// and the client's resolver retries. Each holds a task and, toward a UDP
/// server, a socket and a 64 KiB buffer for up to the server timeout. Above
/// dnsmasq's default `dns-forward-max` (150), so a forwarder is not cut.
const MAX_DNS_HIJACKS: usize = 256;

/// What [`UdpHub::open_flow`] made of a flow's datagrams so far.
enum Opened {
    Flow(RoutedFlow),
    /// the sniff wants another datagram; route anyway after this long
    Wait(Duration),
}

/// DNS needs the generation that chose its action for this exchange. A
/// connected outbound socket has everything it needs to send on its own.
enum RoutedFlow {
    Dns(RoutingGeneration),
    Outbound(Arc<Flow>),
}

struct Flow {
    bittorrent: Option<Arc<UdpObservation>>,
    tracker: Option<Arc<crate::clash_state::ConnHandle>>,
    kind: FlowKind,
    last_ms: AtomicU64,
    timeout: Duration,
    /// datagrams `try_send` refused; drained in order by the writer task
    backlog: Mutex<VecDeque<Vec<u8>>>,
    /// exactly one writer task is (or will be) draining `backlog`
    writing: AtomicBool,
    fakeip: Option<FakeIpActivity>,
}

/// A flow remembers the identity it routed, not just its recyclable FakeIP.
/// Check the current DNS service so hot reload never leaves activity touching
/// an obsolete pool. Busy UDP streams take the DNS lock at most once a second.
struct FakeIpActivity {
    address: IpAddr,
    domain: String,
    next_touch_ms: AtomicU64,
}

impl FakeIpActivity {
    fn from_context(ctx: &ConnContext) -> Option<Self> {
        let Target::Ip(address) = ctx.origin_destination.as_ref()? else {
            return None;
        };
        Some(Self {
            address: address.ip(),
            domain: ctx.fakeip_domain.clone()?,
            next_touch_ms: AtomicU64::new(0),
        })
    }

    fn touch_at(&self, now: u64, service: impl FnOnce() -> Option<Arc<crate::dns::DnsService>>) {
        let next = self.next_touch_ms.load(Ordering::Relaxed);
        if now >= next
            && self
                .next_touch_ms
                .compare_exchange(
                    next,
                    now.saturating_add(1000),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok()
            && let Some(service) = service()
        {
            service.touch_fakeip(self.address, &self.domain);
        }
    }
}

enum FlowKind {
    /// `action: hijack-dns` â€” stateless per-query exchange.
    Dns {
        // A cached DNS verdict must not keep the retired generation alive.
        generation: Weak<RouterInner>,
    },
    /// Connected outbound socket + reverse pump to the client.
    Outbound { sock: Arc<UdpSocket> },
}

impl Flow {
    fn observe_request(&self, payload: &[u8]) {
        if let Some(observation) = &self.bittorrent {
            observation.request(payload);
        }
    }

    fn record_upload(&self, bytes: usize) {
        if let Some(tracker) = &self.tracker {
            tracker.add_upload(bytes as u64);
        }
    }

    fn touch(&self) {
        let now = now_ms();
        self.last_ms.store(now, Ordering::Relaxed);
        if let Some(fakeip) = &self.fakeip {
            fakeip.touch_at(now, crate::dns::current);
        }
    }

    fn idle(&self) -> Duration {
        let last = self.last_ms.load(Ordering::Relaxed);
        Duration::from_millis(now_ms().saturating_sub(last))
    }

    /// Hold a datagram the socket would not take and make sure one writer
    /// task will send it. The swap only wins when no writer is running, so
    /// there is never a second one; the writer's own re-check covers the
    /// race where it exits between this push and that swap.
    fn hold_back(self: &Arc<Self>, payload: &[u8]) {
        {
            let mut backlog = self.backlog.lock().expect("backlog");
            if backlog.len() < UDP_BACKLOG_MAX {
                backlog.push_back(payload.to_vec());
            }
        }
        if !self.writing.swap(true, Ordering::AcqRel) {
            let flow = Arc::clone(self);
            tokio::spawn(async move {
                flow.drain_backlog().await;
            });
        }
    }

    /// Send the backlog in order; release the flag once empty, re-checking
    /// once so a push that raced the release cannot be stranded with no
    /// writer looking at it.
    async fn drain_backlog(self: Arc<Self>) {
        let mut writing = WritingGuard(Some(&self));
        loop {
            loop {
                let next = self.backlog.lock().expect("backlog").pop_front();
                let Some(pkt) = next else {
                    break;
                };
                if let FlowKind::Outbound { sock } = &self.kind {
                    self.observe_request(&pkt);
                    let result = tokio::select! {
                        result = tokio::time::timeout(self.timeout, sock.send(&pkt)) => result,
                        _ = async {
                            if let Some(tracker) = &self.tracker { tracker.close_signal().wait().await; }
                            else { std::future::pending::<()>().await; }
                        } => return,
                    };
                    match result {
                        Ok(Ok(n)) => self.record_upload(n),
                        _ => {
                            self.backlog.lock().expect("backlog").clear();
                            if let Some(tracker) = &self.tracker {
                                crate::clash_state::close(tracker.id());
                            }
                            return;
                        }
                    }
                }
            }
            writing.0 = None;
            self.writing.store(false, Ordering::Release);
            if self.backlog.lock().expect("backlog").is_empty() {
                return;
            }
            if self.writing.swap(true, Ordering::AcqRel) {
                return;
            }
            writing.0 = Some(&self);
        }
    }
}

struct WritingGuard<'a>(Option<&'a Flow>);
impl Drop for WritingGuard<'_> {
    fn drop(&mut self) {
        if let Some(flow) = self.0 {
            flow.writing.store(false, Ordering::Release);
        }
    }
}

pub(crate) struct StopHub(pub(crate) Arc<UdpHub>);
impl Drop for StopHub {
    fn drop(&mut self) {
        self.0.stop();
    }
}

static START_EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();

pub(crate) fn now_ms() -> u64 {
    let epoch = START_EPOCH.get_or_init(Instant::now);
    epoch.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
}

/// How a reply datagram is framed before it goes back.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum DatagramFrame {
    /// the bare payload: direct and tproxy inbounds answer a socket
    Raw,
    /// a SOCKS5 UDP relay header in front of it (mixed inbound)
    Socks,
    /// `[len:u16][payload]`, which is what `vmess.Service`'s `serverPacketConn`
    /// reads and writes for the UDP command
    #[cfg(any(feature = "server-inbounds", test))]
    LengthPrefixed,
    /// `[len:u16][address][port][payload]` (PacketAddr mode in sing-box / v2fly)
    #[cfg(any(feature = "server-inbounds", test))]
    PacketAddr,
    /// Xray Mux.Cool Keep/Data reply, addressed by its session ID.
    #[cfg(any(feature = "server-inbounds", test))]
    Xudp(u16),
}

impl DatagramFrame {
    /// Frame `payload` for `dest` into `out` (cleared first).
    ///
    /// `Raw` needs no framing at all, so the send loops skip this entirely
    /// and hand `send` the recv-buffer slice â€” a `to_vec()` per datagram
    /// for a header of zero bytes.
    pub(crate) fn apply_into(self, dest: &Target, payload: &[u8], out: &mut Vec<u8>) {
        out.clear();
        match self {
            DatagramFrame::Raw => out.extend_from_slice(payload),
            DatagramFrame::Socks => socks_udp_datagram(dest, payload, out),
            #[cfg(any(feature = "server-inbounds", test))]
            DatagramFrame::LengthPrefixed => {
                out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                out.extend_from_slice(payload);
            }
            #[cfg(any(feature = "server-inbounds", test))]
            DatagramFrame::PacketAddr => {
                let mut body =
                    Vec::with_capacity(crate::outbound::packet::MAX_ADDR_PORT + payload.len());
                let _ = crate::outbound::packet::put_addr_port(&mut body, dest);
                body.extend_from_slice(payload);
                out.extend_from_slice(&(body.len() as u16).to_be_bytes());
                out.extend_from_slice(&body);
            }
            #[cfg(any(feature = "server-inbounds", test))]
            DatagramFrame::Xudp(id) => {
                let Target::Ip(dest) = dest else {
                    unreachable!("XUDP replies use an IP address");
                };
                let meta_len = if dest.is_ipv4() { 12u16 } else { 24u16 };
                out.extend_from_slice(&meta_len.to_be_bytes());
                out.extend_from_slice(&id.to_be_bytes());
                out.extend_from_slice(&[2, 1, 2]); // Keep, Data, UDP
                out.extend_from_slice(&dest.port().to_be_bytes());
                match dest.ip() {
                    IpAddr::V4(ip) => {
                        out.push(1);
                        out.extend_from_slice(&ip.octets());
                    }
                    IpAddr::V6(ip) => {
                        out.push(3);
                        out.extend_from_slice(&ip.octets());
                    }
                }
                out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                out.extend_from_slice(payload);
            }
        }
    }
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub(crate) struct TunReply {
    pub src: SocketAddr,
    pub dest: SocketAddr,
    pub payload: Vec<u8>,
}

#[cfg(any(feature = "server-inbounds", test))]
pub(crate) struct Hy2Reply {
    pub session_id: u32,
    pub src: Arc<str>,
    pub payload: Vec<u8>,
}

/// Where a reply datagram goes: back out of a socket the client is reading
/// from, down a stream it is reading a length-prefixed sequence off, or back to
/// a TUN interface or Hysteria2 session.
#[derive(Clone)]
pub(crate) enum Reply {
    /// Weak on purpose: a session task that outlives its inbound must not be
    /// what holds the listening socket open, or the next `bind` after a
    /// reload gets `EADDRINUSE` (issue #5). The inbound owns the only strong
    /// handle, so aborting `serve` closes the port.
    Socket(Weak<UdpSocket>),
    Socks {
        socket: Weak<UdpSocket>,
        association: u64,
        lifetime: Weak<()>,
    },
    #[cfg(any(feature = "server-inbounds", test))]
    Stream(Arc<tokio::sync::Mutex<AnyWrite>>),
    #[allow(dead_code)]
    Tun {
        sender: tokio::sync::mpsc::Sender<TunReply>,
    },
    #[cfg(any(feature = "server-inbounds", test))]
    Hy2 {
        connection_id: u64,
        session_id: u32,
        destination: Arc<str>,
        sender: tokio::sync::mpsc::Sender<Hy2Reply>,
    },
}

/// A weak reply handle that is still backed by a socket.
fn live(socket: &Weak<UdpSocket>) -> io::Result<Arc<UdpSocket>> {
    socket
        .upgrade()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "udp socket is gone"))
}

impl Reply {
    fn flow_key(&self, source: SocketAddr, dest: Target) -> FlowKey {
        let scope = match self {
            Self::Socks { association, .. } => FlowScope::Socks(*association),
            #[cfg(any(feature = "server-inbounds", test))]
            Self::Hy2 {
                connection_id,
                session_id,
                destination,
                ..
            } => FlowScope::Hy2(*connection_id, *session_id, Arc::clone(destination)),
            _ => FlowScope::Network,
        };
        FlowKey {
            source,
            dest,
            scope,
        }
    }

    fn check_association(&self) -> io::Result<()> {
        if let Self::Socks { lifetime, .. } = self
            && lifetime.strong_count() == 0
        {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "SOCKS UDP association closed",
            ));
        }
        Ok(())
    }

    async fn send(
        &self,
        framed: &[u8],
        source: SocketAddr,
        remote: &Target,
    ) -> std::io::Result<()> {
        match self {
            Reply::Socket(socket) => live(socket)?.send_to(framed, source).await.map(|_| ()),
            Reply::Socks { socket, .. } => {
                self.check_association()?;
                live(socket)?.send_to(framed, source).await.map(|_| ())
            }
            #[cfg(any(feature = "server-inbounds", test))]
            Reply::Stream(writer) => {
                let mut writer = writer.lock().await;
                writer.write_all(framed).await?;
                writer.flush().await
            }
            Reply::Tun { sender } => {
                let Target::Ip(remote) = remote else {
                    unreachable!("TUN replies use an IP address");
                };
                sender
                    .send(TunReply {
                        src: *remote,
                        dest: source,
                        payload: framed.to_vec(),
                    })
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::BrokenPipe, "tun reply channel closed")
                    })
            }
            #[cfg(any(feature = "server-inbounds", test))]
            Reply::Hy2 {
                session_id,
                sender,
                destination,
                ..
            } => sender
                .send(Hy2Reply {
                    session_id: *session_id,
                    src: Arc::clone(destination),
                    payload: framed.to_vec(),
                })
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::BrokenPipe, "hysteria2 reply channel closed")
                }),
        }
    }
}

/// One SOCKS control connection owns its relay and its flows, while all
/// associations on a listener share the hub's flow limit.
pub(crate) struct SocksAssociation<'a> {
    hub: &'a Arc<UdpHub>,
    id: u64,
    lifetime: Option<Arc<()>>,
    reply: Reply,
}

impl SocksAssociation<'_> {
    pub async fn forward(
        &self,
        source: SocketAddr,
        target: Target,
        payload: &[u8],
        tag: &str,
    ) -> io::Result<()> {
        let key = self.reply.flow_key(source, target);
        if self.hub.try_existing_key(&key, payload) {
            return Ok(());
        }
        self.hub
            .handle_key(self.reply.clone(), &key, payload, tag, &key.dest)
            .await
    }
}

impl Drop for SocksAssociation<'_> {
    fn drop(&mut self) {
        drop(self.lifetime.take());
        let scope = FlowScope::Socks(self.id);
        self.hub.flows.write().expect("flows").retain(|key, flow| {
            if key.scope != scope {
                return true;
            }
            if let Some(tracker) = &flow.tracker {
                tracker.close_signal().close();
            }
            false
        });
        self.hub
            .held
            .lock()
            .expect("held")
            .retain(|key, _| key.scope != scope);
    }
}

struct PendingFlow {
    id: u64,
    queue: VecDeque<Vec<u8>>,
}

impl PendingFlow {
    /// Keep the first datagrams, drop the rest: once the flow is up the
    /// client's retransmits get through on the fast path anyway.
    fn push(&mut self, payload: &[u8]) {
        if self.queue.len() < MAX_OPENING_DATAGRAMS {
            self.queue.push_back(payload.to_vec());
        }
    }
}

/// The single task allowed to open one flow. It routes and opens on the
/// first datagram, then sends what queued up meanwhile. On error or drop the
/// queue is discarded and the entry released, so the next datagram of the
/// tuple starts a fresh open.
pub(crate) struct FlowOpener {
    hub: Arc<UdpHub>,
    key: FlowKey,
    id: u64,
    first: Option<Vec<u8>>,
}

impl FlowOpener {
    pub async fn run(mut self, reply: Reply, tag: &str) -> io::Result<()> {
        let source = self.key.source;
        let mut next = self.first.take();
        loop {
            let payload = match next.take() {
                Some(payload) => payload,
                None => match self.hub.next_pending(&self.key, self.id) {
                    Some(payload) => payload,
                    None => return Ok(()),
                },
            };
            let Some(flow) = self
                .hub
                .flow_for(reply.clone(), &self.key, &payload, tag, &self.key.dest)
                .await?
            else {
                continue;
            };
            if let RoutedFlow::Dns(generation) = flow {
                // one exchange per query, as before: a slow answer must not
                // hold the next query of the same tuple
                let Ok(slot) = Arc::clone(&self.hub.dns_slots).try_acquire_owned() else {
                    logging::debug(format_args!("udp hijack-dns {tag} {source}: busy, dropped"));
                    continue;
                };
                let frame = self.hub.frame;
                let reply = reply.clone();
                let tag = tag.to_string();
                let key = self.key.clone();
                self.hub.spawn_task(async move {
                    let _slot = slot;
                    if let Err(err) =
                        UdpHub::hijack_one(frame, &generation, reply, &key, &payload, &tag).await
                    {
                        logging::debug(format_args!("udp hijack-dns {tag} {source}: {err}"));
                    }
                });
                continue;
            }
            self.hub
                .deliver(&flow, reply.clone(), &self.key, &payload, tag)
                .await?;
        }
    }
}

impl Drop for FlowOpener {
    fn drop(&mut self) {
        self.hub.release_pending(&self.key, self.id);
    }
}

pub(crate) struct UdpHub {
    router: Arc<Router>,
    flows: RwLock<HashMap<FlowKey, Arc<Flow>>>,
    /// First packets for one tuple share an initialization gate, so a burst
    /// cannot create multiple proxy sessions whose idle tasks race each other.
    opening: Mutex<HashMap<FlowKey, Weak<tokio::sync::Mutex<()>>>>,
    /// Datagrams of flows not routed yet because a packet sniff asked for
    /// more, in arrival order. Touched only under the flow's opening gate.
    held: Mutex<HashMap<FlowKey, Vec<Vec<u8>>>>,
    /// Flows a [`FlowOpener`] is opening, with the datagrams that came in
    /// meanwhile. One opener owns each entry, tagged by its id.
    pending: Mutex<HashMap<FlowKey, PendingFlow>>,
    /// `pending.len()`, readable without the lock on the fast path
    pending_count: AtomicUsize,
    /// [`MAX_DNS_HIJACKS`] permits, one per running `hijack-dns` exchange
    dns_slots: Arc<tokio::sync::Semaphore>,
    next_opener: AtomicU64,
    tasks: Mutex<Option<tokio::task::JoinSet<()>>>,
    timeout: Duration,
    /// [`MAX_UDP_FLOWS`] unless the inbound sets `udp_nat_max`
    max_flows: usize,
    /// how replies are framed before they go back
    frame: DatagramFrame,
}

impl UdpHub {
    pub fn new(router: Arc<Router>, timeout: Duration, frame: DatagramFrame) -> Arc<Self> {
        Self::with_max_flows(router, timeout, frame, MAX_UDP_FLOWS)
    }

    pub fn with_max_flows(
        router: Arc<Router>,
        timeout: Duration,
        frame: DatagramFrame,
        max_flows: usize,
    ) -> Arc<Self> {
        let hub = Arc::new(Self {
            router,
            flows: RwLock::new(HashMap::new()),
            opening: Mutex::new(HashMap::new()),
            held: Mutex::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
            pending_count: AtomicUsize::new(0),
            dns_slots: Arc::new(tokio::sync::Semaphore::new(MAX_DNS_HIJACKS)),
            next_opener: AtomicU64::new(0),
            tasks: Mutex::new(Some(tokio::task::JoinSet::new())),
            timeout: effective_udp_timeout(timeout),
            max_flows: max_flows.max(1),
            frame,
        });
        let sweeper = Arc::downgrade(&hub);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(SWEEP_INTERVAL).await;
                let Some(sweeper) = sweeper.upgrade() else {
                    return; // the connection this hub belongs to is gone
                };
                sweeper.sweep().await;
            }
        });
        hub
    }

    /// Release per-flow reply sockets and cancel pending DNS replies.
    pub fn stop(&self) {
        drop(self.tasks.lock().expect("UDP tasks").take());
        self.flows.write().expect("flows").clear();
        self.held.lock().expect("held").clear();
        let mut pending = self.pending.lock().expect("pending");
        pending.clear();
        self.pending_count.store(0, Ordering::Release);
    }

    pub fn socks_association(self: &Arc<Self>, socket: &Arc<UdpSocket>) -> SocksAssociation<'_> {
        static NEXT_ASSOCIATION: AtomicU64 = AtomicU64::new(0);
        let id = NEXT_ASSOCIATION.fetch_add(1, Ordering::Relaxed);
        let lifetime = Arc::new(());
        SocksAssociation {
            hub: self,
            id,
            reply: Reply::Socks {
                socket: Arc::downgrade(socket),
                association: id,
                lifetime: Arc::downgrade(&lifetime),
            },
            lifetime: Some(lifetime),
        }
    }

    fn spawn_task(&self, task: impl std::future::Future<Output = ()> + Send + 'static) {
        let mut tasks = self.tasks.lock().expect("UDP tasks");
        let Some(tasks) = tasks.as_mut() else { return };
        while tasks.try_join_next().is_some() {}
        tasks.spawn(task);
    }

    async fn sweep(&self) {
        let mut flows = self.flows.write().expect("flows");
        flows.retain(|_, flow| flow.idle() < flow.timeout);
    }

    /// Fast path for the receive loops: an already-open outbound flow is fed
    /// straight from the reader â€” `try_send` with no copy and no per-packet
    /// task. Returns `false` when the flow is unknown (or is a DNS hijack,
    /// which needs the async exchange), and the caller should fall back to
    /// spawning the full [`UdpHub::handle`].
    pub fn try_existing(&self, source: SocketAddr, dest: SocketAddr, payload: &[u8]) -> bool {
        self.try_existing_key(&FlowKey::network(source, dest), payload)
    }

    fn try_existing_key(&self, key: &FlowKey, payload: &[u8]) -> bool {
        let flow = self.flows.read().expect("flows").get(key).cloned();
        let Some(flow) = flow else {
            return false;
        };
        let FlowKind::Outbound { sock } = &flow.kind else {
            return false;
        };
        if flow
            .tracker
            .as_ref()
            .is_some_and(|tracker| tracker.is_closed())
        {
            self.remove_flow(key, sock);
            return false;
        }
        // while a writer is draining the backlog, new packets go behind it:
        // a lucky try_send must not overtake the queued datagrams
        if flow.writing.load(Ordering::Acquire) {
            flow.hold_back(payload);
            flow.touch();
            return true;
        }
        flow.observe_request(payload);
        match sock.try_send(payload) {
            Ok(n) => {
                flow.record_upload(n);
                flow.touch();
                true
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                flow.hold_back(payload);
                flow.touch();
                true
            }
            Err(err) => {
                logging::debug(format_args!("udp fast path send: {err}"));
                flow.touch();
                true
            }
        }
    }

    /// Entry point for receive loops that must not wait on an open. Sends
    /// the datagram on an open flow, queues it behind a flow that is still
    /// opening (bounded, see [`MAX_OPENING_DATAGRAMS`]), or returns the one
    /// [`FlowOpener`] for this tuple, which the caller runs in its own task.
    pub fn offer(
        self: &Arc<Self>,
        source: SocketAddr,
        dest: SocketAddr,
        payload: &[u8],
    ) -> Option<FlowOpener> {
        let key = FlowKey::network(source, dest);
        // a flow still draining its queue keeps later datagrams behind it
        if self.pending_count.load(Ordering::Acquire) != 0 && self.queue_pending(&key, payload) {
            return None;
        }
        if self.try_existing(source, dest, payload) {
            return None;
        }
        let mut pending = self.pending.lock().expect("pending");
        if let Some(entry) = pending.get_mut(&key) {
            entry.push(payload);
            return None;
        }
        if pending.len() >= self.max_flows {
            return None; // too many opening at once: drop, the client retries
        }
        let id = self.next_opener.fetch_add(1, Ordering::Relaxed);
        pending.insert(
            key.clone(),
            PendingFlow {
                id,
                queue: VecDeque::new(),
            },
        );
        self.pending_count.store(pending.len(), Ordering::Release);
        Some(FlowOpener {
            hub: Arc::clone(self),
            key,
            id,
            first: Some(payload.to_vec()),
        })
    }

    /// Queue behind an opening flow; `false` when the flow is not opening.
    fn queue_pending(&self, key: &FlowKey, payload: &[u8]) -> bool {
        match self.pending.lock().expect("pending").get_mut(key) {
            Some(entry) => {
                entry.push(payload);
                true
            }
            None => false,
        }
    }

    /// The next queued datagram of opener `id`, or release its entry when
    /// the queue is empty. Both happen under one lock, so a datagram either
    /// lands in the queue before the release or finds the flow open after it.
    fn next_pending(&self, key: &FlowKey, id: u64) -> Option<Vec<u8>> {
        let mut pending = self.pending.lock().expect("pending");
        let entry = pending.get_mut(key).filter(|entry| entry.id == id)?;
        if let Some(payload) = entry.queue.pop_front() {
            return Some(payload);
        }
        pending.remove(key);
        self.pending_count.store(pending.len(), Ordering::Release);
        None
    }

    fn release_pending(&self, key: &FlowKey, id: u64) {
        let mut pending = self.pending.lock().expect("pending");
        if pending.get(key).is_some_and(|entry| entry.id == id) {
            pending.remove(key);
            self.pending_count.store(pending.len(), Ordering::Release);
        }
    }

    #[cfg(test)]
    fn opening_flows(&self) -> usize {
        self.pending.lock().expect("pending").len()
    }

    /// Handle one datagram received from `source` toward `dest`, and answer it
    /// through `reply`.
    pub async fn handle(
        self: &Arc<Self>,
        reply: Reply,
        source: SocketAddr,
        dest: SocketAddr,
        payload: &[u8],
        tag: &str,
    ) -> std::io::Result<()> {
        self.handle_routed(reply, source, dest, payload, tag, &Target::Ip(dest))
            .await
    }

    /// Preserve a proxy destination in routing independently of the socket
    /// address used by transports that require IP framing.
    #[allow(clippy::too_many_arguments)]
    pub async fn handle_routed(
        self: &Arc<Self>,
        reply: Reply,
        source: SocketAddr,
        dest: SocketAddr,
        payload: &[u8],
        tag: &str,
        target: &Target,
    ) -> std::io::Result<()> {
        let key = reply.flow_key(source, Target::Ip(dest));
        self.handle_key(reply, &key, payload, tag, target).await
    }

    async fn handle_key(
        self: &Arc<Self>,
        reply: Reply,
        key: &FlowKey,
        payload: &[u8],
        tag: &str,
        target: &Target,
    ) -> io::Result<()> {
        let Some(flow) = self
            .flow_for(reply.clone(), key, payload, tag, target)
            .await?
        else {
            return Ok(());
        };
        self.deliver(&flow, reply, key, payload, tag).await
    }

    /// The live flow `payload` goes to, opening it if needed; datagrams a
    /// packet sniff held back are delivered before it returns. `None` means
    /// the sniff held `payload` too.
    async fn flow_for(
        self: &Arc<Self>,
        reply: Reply,
        key: &FlowKey,
        payload: &[u8],
        tag: &str,
        target: &Target,
    ) -> std::io::Result<Option<RoutedFlow>> {
        if let Some(flow) = self.live_flow(key) {
            return Ok(Some(flow));
        }
        let _gate = self.gate(key).lock_owned().await;
        if let Some(existing) = self.live_flow(key) {
            return Ok(Some(existing));
        }
        let mut held = self
            .held
            .lock()
            .expect("held")
            .remove(key)
            .unwrap_or_default();
        let first = held.is_empty();
        held.push(payload.to_vec());
        let force = held.len() >= MAX_SNIFF_DATAGRAMS;
        match self
            .open_flow(reply.clone(), key, tag, target, &held, force)
            .await?
        {
            Opened::Wait(timeout) => {
                {
                    let mut pending = self.held.lock().expect("held");
                    reply.check_association()?;
                    pending.insert(key.clone(), held);
                }
                if first {
                    self.route_held_after(key.clone(), timeout, reply, tag, target);
                }
                Ok(None)
            }
            Opened::Flow(flow) => {
                // the held ones go first; this datagram goes after them
                held.pop();
                for earlier in &held {
                    self.deliver(&flow, reply.clone(), key, earlier, tag)
                        .await?;
                }
                Ok(Some(flow))
            }
        }
    }

    fn live_flow(&self, key: &FlowKey) -> Option<RoutedFlow> {
        let flow = self.flows.read().expect("flows").get(key).cloned()?;
        match &flow.kind {
            FlowKind::Dns { generation } => {
                let current = self.router.generation();
                // A Weak keeps the old allocation from being reused, even
                // after the generation's last strong reference is dropped.
                if !std::ptr::eq(generation.as_ptr(), Arc::as_ptr(current.inner())) {
                    return None;
                }
                flow.touch();
                Some(RoutedFlow::Dns(current))
            }
            FlowKind::Outbound { .. } => {
                if flow
                    .tracker
                    .as_ref()
                    .is_some_and(|tracker| tracker.is_closed())
                {
                    return None;
                }
                flow.touch();
                Some(RoutedFlow::Outbound(flow))
            }
        }
    }

    /// The opening gate of one tuple: first datagrams share it, so a burst
    /// cannot create multiple proxy sessions whose idle tasks race each other.
    fn gate(&self, key: &FlowKey) -> Arc<tokio::sync::Mutex<()>> {
        let mut opening = self.opening.lock().expect("opening");
        opening.retain(|_, gate| gate.strong_count() != 0);
        match opening.get(key).and_then(Weak::upgrade) {
            Some(gate) => gate,
            None => {
                let gate = Arc::new(tokio::sync::Mutex::new(()));
                opening.insert(key.clone(), Arc::downgrade(&gate));
                gate
            }
        }
    }

    async fn deliver(
        &self,
        flow: &RoutedFlow,
        reply: Reply,
        key: &FlowKey,
        payload: &[u8],
        tag: &str,
    ) -> std::io::Result<()> {
        match flow {
            RoutedFlow::Dns(generation) => {
                Self::hijack_one(self.frame, generation, reply, key, payload, tag).await
            }
            RoutedFlow::Outbound(flow) => {
                let FlowKind::Outbound { sock } = &flow.kind else {
                    unreachable!("routed outbound flow must own a socket");
                };
                flow.observe_request(payload);
                let n = sock.send(payload).await?;
                flow.record_upload(n);
                Ok(())
            }
        }
    }

    /// The rest of a split ClientHello may never come: once the sniff
    /// timeout runs out, route the flow on what it has and send what it held.
    fn route_held_after(
        self: &Arc<Self>,
        key: FlowKey,
        timeout: Duration,
        reply: Reply,
        tag: &str,
        target: &Target,
    ) {
        let hub = Arc::downgrade(self);
        let tag = tag.to_string();
        let target = target.clone();
        tokio::spawn(async move {
            tokio::time::sleep(timeout).await;
            let Some(hub) = hub.upgrade() else {
                return;
            };
            let source = key.source;
            let _gate = hub.gate(&key).lock_owned().await;
            // a later datagram may have completed the sniff meanwhile
            let Some(held) = hub.held.lock().expect("held").remove(&key) else {
                return;
            };
            let flow = match hub
                .open_flow(reply.clone(), &key, &tag, &target, &held, true)
                .await
            {
                Ok(Opened::Flow(flow)) => flow,
                Ok(Opened::Wait(_)) => return,
                Err(err) => {
                    logging::debug(format_args!("udp {tag} {source}: {err}"));
                    return;
                }
            };
            for datagram in &held {
                if let Err(err) = hub
                    .deliver(&flow, reply.clone(), &key, datagram, &tag)
                    .await
                {
                    logging::debug(format_args!("udp {tag} {source}: {err}"));
                    return;
                }
            }
        });
    }

    /// Route a new flow by its datagrams so far and open it. `force` routes
    /// even when the sniff would rather see another datagram.
    async fn open_flow(
        self: &Arc<Self>,
        reply: Reply,
        key: &FlowKey,
        tag: &str,
        target: &Target,
        datagrams: &[Vec<u8>],
        force: bool,
    ) -> std::io::Result<Opened> {
        let generation = self.router.generation();
        generation
            .scope(self.open_flow_in_generation(
                &generation,
                reply,
                key,
                tag,
                target,
                datagrams,
                force,
            ))
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn open_flow_in_generation(
        self: &Arc<Self>,
        generation: &RoutingGeneration,
        reply: Reply,
        key: &FlowKey,
        tag: &str,
        target: &Target,
        datagrams: &[Vec<u8>],
        force: bool,
    ) -> std::io::Result<Opened> {
        reply.check_association()?;
        let source = key.source;
        let mut ctx = ConnContext::new(tag, source, target.clone(), "udp");
        let views: Vec<&[u8]> = datagrams.iter().map(Vec::as_slice).collect();
        let decision = self.router.route_datagrams(&mut ctx, &views).await?;
        if !force && ctx.sniff_error == Some(crate::route::SniffError::NeedMore) {
            return Ok(Opened::Wait(
                ctx.sniff_timeout
                    .unwrap_or(crate::route::rule::DEFAULT_SNIFF_TIMEOUT),
            ));
        }
        logging::debug(format_args!(
            "udp {tag} {source} -> {} => {:?}",
            ctx.destination, decision
        ));
        let mut reverse = None;
        let flow = match decision {
            Decision::HijackDns => Flow {
                bittorrent: None,
                tracker: None,
                kind: FlowKind::Dns {
                    generation: Arc::downgrade(generation.inner()),
                },
                last_ms: AtomicU64::new(now_ms()),
                timeout: self.timeout,
                backlog: Mutex::new(VecDeque::new()),
                writing: AtomicBool::new(false),
                fakeip: None,
            },
            Decision::Outbound(idx) => {
                let tracker = Arc::new(crate::clash_state::ConnHandle::open_with_context(
                    super::clash_meta(&ctx, &self.router, idx),
                    &ctx,
                    &self.router,
                ));
                let target = if ctx.udp_disable_domain_unmapping == Some(false)
                    && let Some(orig) = &ctx.origin_destination
                {
                    orig
                } else {
                    &ctx.destination
                };
                let timeout = ctx.udp_timeout.unwrap_or(self.timeout);
                // Outbound bridges read the per-flow idle policy before spawning
                // their pumps, including route-options overrides.
                let signal = tracker.close_signal();
                let policy = crate::outbound::packet::UdpBridgePolicy {
                    timeout,
                    flow_close: Some(signal.clone()),
                };
                let connection = tokio::select! {
                    biased;
                    _ = signal.wait() => return Err(super::closed_by_api()),
                    result = crate::outbound::packet::UDP_BRIDGE_POLICY
                        .scope(policy, self.router.connect_udp_with_destination(idx, target)) => result?,
                };
                let sock = Arc::new(connection.socket);
                let bittorrent = UdpObservation::new(
                    &ctx,
                    connection.destination,
                    &self.router.bittorrent_peers,
                );
                reverse = Some(reverse_flow(
                    Arc::clone(&sock),
                    reply.clone(),
                    self.frame,
                    tag.to_owned(),
                    timeout,
                    Arc::clone(self),
                    key.clone(),
                    Some(Arc::clone(&tracker)),
                    bittorrent.clone(),
                ));
                Flow {
                    bittorrent,
                    tracker: Some(tracker),
                    kind: FlowKind::Outbound { sock },
                    last_ms: AtomicU64::new(now_ms()),
                    timeout,
                    backlog: Mutex::new(VecDeque::new()),
                    writing: AtomicBool::new(false),
                    fakeip: FakeIpActivity::from_context(&ctx),
                }
            }
        };
        let flow = Arc::new(flow);
        let evicted = {
            let mut flows = self.flows.write().expect("flows");
            reply.check_association()?;
            let oldest = if flows.len() >= self.max_flows && !flows.contains_key(key) {
                flows
                    .iter()
                    .min_by_key(|(_, flow)| flow.last_ms.load(Ordering::Relaxed))
                    .map(|(oldest, _)| oldest.clone())
            } else {
                None
            };
            flows.insert(key.clone(), Arc::clone(&flow));
            oldest.and_then(|oldest| flows.remove(&oldest))
        };
        if let Some(reverse) = reverse {
            self.spawn_task(reverse);
        }
        // the close signal ends its reverse task and releases the socket
        if let Some(tracker) = evicted.as_ref().and_then(|old| old.tracker.as_ref()) {
            crate::clash_state::close(tracker.id());
        }
        let routed = match decision {
            Decision::HijackDns => RoutedFlow::Dns(generation.clone()),
            Decision::Outbound(_) => RoutedFlow::Outbound(flow),
        };
        Ok(Opened::Flow(routed))
    }

    async fn hijack_one(
        frame: DatagramFrame,
        generation: &RoutingGeneration,
        reply: Reply,
        key: &FlowKey,
        payload: &[u8],
        tag: &str,
    ) -> std::io::Result<()> {
        let FlowKey { source, dest, .. } = key;
        let meta = QueryMeta {
            inbound: Some(tag.to_string()),
            source: Some(source.ip()),
            network: Some("udp".to_string()),
        };
        let resp = generation
            .scope(async {
                let dns = crate::dns::current().ok_or_else(|| {
                    std::io::Error::other("hijack-dns: dns service not configured")
                })?;
                dns.exchange(&meta, payload, true).await
            })
            .await?;
        let resp = crate::dns::codec::udp_answer(payload, resp)?;
        logging::debug(format_args!(
            "udp hijack-dns {tag} {source} -> {dest}: {}B reply",
            resp.len()
        ));
        if frame == DatagramFrame::Raw {
            reply.send(&resp, *source, dest).await?;
        } else {
            let mut framed = Vec::new();
            frame.apply_into(dest, &resp, &mut framed);
            reply.send(&framed, *source, dest).await?;
        }
        Ok(())
    }

    fn touch_flow(&self, key: &FlowKey, socket: &Arc<UdpSocket>) -> bool {
        let flows = self.flows.read().expect("flows");
        let Some(flow) = flows.get(key) else {
            return false;
        };
        if let FlowKind::Outbound { sock } = &flow.kind
            && Arc::ptr_eq(sock, socket)
        {
            flow.touch();
            return true;
        }
        false
    }

    fn flow_is_active(&self, key: &FlowKey, socket: &Arc<UdpSocket>) -> bool {
        self.flows
            .read()
            .expect("flows")
            .get(key)
            .is_some_and(|flow| {
                matches!(&flow.kind, FlowKind::Outbound {sock} if Arc::ptr_eq(sock, socket))
                    && flow.idle() < flow.timeout
            })
    }

    pub fn has_active_flow(&self, source: SocketAddr, dest: SocketAddr) -> bool {
        self.flows
            .read()
            .expect("flows")
            .get(&FlowKey::network(source, dest))
            .is_some_and(|flow| flow.idle() < flow.timeout)
    }

    fn remove_flow(&self, key: &FlowKey, socket: &Arc<UdpSocket>) {
        let mut flows = self.flows.write().expect("flows");
        if flows.get(key).is_some_and(
            |flow| matches!(&flow.kind, FlowKind::Outbound {sock} if Arc::ptr_eq(sock, socket)),
        ) {
            flows.remove(key);
        }
    }
}

/// The UDP command of a proxy-protocol server inbound: `[len:u16][payload]` in
/// both directions over the connection the client already opened, with every
/// datagram going to the destination its request head named.
///
/// `vmess.Service`'s `serverPacketConn` byte for byte -- a length, the payload,
/// and no address in either direction, because the head carried it. The
/// reference's vless and trojan inbounds wrap this the same way, and their
/// inbounds listen on TCP only: there is no second socket to bind.
#[cfg(any(feature = "server-inbounds", test))]
pub(crate) async fn relay_stream_datagrams<S>(
    mut reader: S,
    writer: Arc<tokio::sync::Mutex<AnyWrite>>,
    source: SocketAddr,
    dest: SocketAddr,
    tag: &str,
    router: &Arc<Router>,
) -> std::io::Result<()>
where
    S: AsyncRead + Unpin,
{
    let hub = UdpHub::new(
        Arc::clone(router),
        Duration::ZERO,
        DatagramFrame::LengthPrefixed,
    );
    let _stop_hub = StopHub(Arc::clone(&hub));
    let reply = Reply::Stream(writer);
    let mut len = [0u8; 2];
    loop {
        if let Err(err) = reader.read_exact(&mut len).await {
            // a client that closes between datagrams has simply finished; only
            // a half-read length is a protocol error
            return match err.kind() {
                std::io::ErrorKind::UnexpectedEof if len == [0, 0] => Ok(()),
                _ => Err(err),
            };
        }
        let mut payload = vec![0u8; u16::from_be_bytes(len) as usize];
        reader.read_exact(&mut payload).await?;
        hub.handle(reply.clone(), source, dest, &payload, tag)
            .await?;
    }
}

/// The destination a UDP command's head has to name: an address, because the
/// datagrams that follow carry none.
#[cfg(any(feature = "server-inbounds", test))]
pub(crate) fn udp_destination(destination: &Target) -> std::io::Result<SocketAddr> {
    match destination {
        Target::Ip(addr) => Ok(*addr),
        Target::Domain(host, port) => {
            if let Ok(ip) = host.parse::<IpAddr>() {
                Ok(SocketAddr::new(ip, *port))
            } else {
                Err(std::io::Error::other(format!(
                    "the udp command names the destination in its head, and {host:?} is not an address"
                )))
            }
        }
    }
}

/// SOCKS5 UDP datagram header `[RSV][RSV][FRAG][ATYP][ADDR][PORT]` + payload,
/// appended to `out` (cleared by the caller through `apply_into`).
fn socks_udp_datagram(dest: &Target, payload: &[u8], out: &mut Vec<u8>) {
    out.reserve(10 + payload.len());
    out.extend_from_slice(&[0, 0, 0]);
    match dest {
        Target::Ip(SocketAddr::V4(addr)) => {
            out.push(0x01);
            out.extend_from_slice(&addr.ip().octets());
        }
        Target::Ip(SocketAddr::V6(addr)) => {
            out.push(0x04);
            out.extend_from_slice(&addr.ip().octets());
        }
        Target::Domain(host, _) => {
            // The input SOCKS header already bounded the name by one byte.
            out.extend_from_slice(&[0x03, host.len() as u8]);
            out.extend_from_slice(host.as_bytes());
        }
    }
    out.extend_from_slice(&dest.port().to_be_bytes());
    out.extend_from_slice(payload);
}

#[allow(clippy::too_many_arguments)]
async fn reverse_flow(
    outbound: Arc<UdpSocket>,
    reply: Reply,
    frame: DatagramFrame,
    tag: String,
    idle: Duration,
    hub: Arc<UdpHub>,
    key: FlowKey,
    tracker: Option<Arc<crate::clash_state::ConnHandle>>,
    bittorrent: Option<Arc<UdpObservation>>,
) {
    let FlowKey { source, dest, .. } = &key;
    // the datagram being replied, as large as the largest so far
    let mut datagram = Vec::new();
    // framing buffer for non-Raw frames, kept across datagrams so the
    // capacity survives; Raw replies borrow `datagram` directly and never
    // touch it
    let mut out = Vec::new();
    loop {
        let recv = tokio::select! {
            result = tokio::time::timeout(idle, recv_with(&outbound, |bytes| {
                datagram.clear();
                datagram.extend_from_slice(bytes);
                bytes.len()
            })) => result,
            _ = async {
                if let Some(tracker) = &tracker { tracker.close_signal().wait().await; }
                else { std::future::pending::<()>().await; }
            } => {
                hub.remove_flow(&key, &outbound);
                return;
            }
        };
        match recv {
            Ok(Ok(n)) => {
                // Both directions count as activity. A receive-only media
                // flow must keep its established proxy/NAT session.
                if !hub.touch_flow(&key, &outbound) {
                    return;
                }
                if let Some(tracker) = &tracker {
                    tracker.add_download(n as u64);
                }
                if let Some(observation) = &bittorrent {
                    observation.response(&datagram);
                }
                let framed: &[u8] = if frame == DatagramFrame::Raw {
                    &datagram
                } else {
                    frame.apply_into(dest, &datagram, &mut out);
                    &out
                };
                if let Err(err) = reply.send(framed, *source, dest).await {
                    logging::debug(format_args!("udp reverse {tag} {source}: {err}"));
                    hub.remove_flow(&key, &outbound);
                    return;
                }
            }
            Ok(Err(err)) => {
                logging::debug(format_args!("udp reverse {tag} {source}: {err}"));
                hub.remove_flow(&key, &outbound);
                return;
            }
            Err(_) => {
                // Sending without replies is also a live UDP session.
                if hub.flow_is_active(&key, &outbound) {
                    continue;
                }
                // Idle timeout â€” drop the flow (reference udpnat purge).
                hub.remove_flow(&key, &outbound);
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn socks_relay_keys_and_reply_addresses_preserve_the_association_and_domain() {
        let lifetime = Arc::new(());
        let reply = |association| Reply::Socks {
            socket: Weak::new(),
            association,
            lifetime: Arc::downgrade(&lifetime),
        };
        let source = "127.0.0.1:12345".parse().unwrap();
        let one = Target::Domain("one.test".to_owned(), 53);
        let two = Target::Domain("two.test".to_owned(), 53);
        assert!(reply(1).flow_key(source, one.clone()) != reply(1).flow_key(source, two));
        assert!(reply(1).flow_key(source, one.clone()) != reply(2).flow_key(source, one.clone()));

        let mut framed = Vec::new();
        DatagramFrame::Socks.apply_into(&one, b"answer", &mut framed);
        assert_eq!(&framed, b"\x00\x00\x00\x03\x08one.test\x00\x35answer");
        let reply = reply(1);
        drop(lifetime);
        assert!(reply.check_association().is_err());
    }

    #[tokio::test]
    async fn hy2_named_destinations_share_a_session_but_keep_distinct_keys_and_reply_addresses() {
        let (sender, mut replies) = tokio::sync::mpsc::channel(2);
        let reply = |destination| Reply::Hy2 {
            connection_id: 1,
            session_id: 2,
            destination: Arc::from(destination),
            sender: sender.clone(),
        };
        let peer = "127.0.0.1:12345".parse().unwrap();
        let socket_address = Target::Ip("0.0.0.0:443".parse().unwrap());
        let first = reply("one.invalid:443");
        let second = reply("two.invalid:443");
        assert!(
            first.flow_key(peer, socket_address.clone())
                != second.flow_key(peer, socket_address.clone())
        );
        for (route, expected) in [(first, "one.invalid:443"), (second, "two.invalid:443")] {
            route.send(b"answer", peer, &socket_address).await.unwrap();
            let received = replies.recv().await.unwrap();
            assert_eq!(&*received.src, expected);
            assert_eq!(received.session_id, 2);
        }
    }

    #[test]
    fn fakeip_activity_refreshes_the_current_pool_with_a_bounded_lock_rate() {
        let service = crate::dns::DnsService::build(&serde_json::json!({
            "dns": {"servers": [{"type":"fakeip", "tag":"fake", "inet4_range":"198.18.0.0/15"}]}
        }))
        .unwrap()
        .unwrap();
        let store = service.server("fake").unwrap().store.clone().unwrap();
        let address = store.create("active.example", false).unwrap();
        for i in 1..16384 {
            store.create(&format!("idle-{i}.example"), false).unwrap();
        }
        let activity = FakeIpActivity {
            address,
            domain: "active.example".into(),
            next_touch_ms: AtomicU64::new(0),
        };
        let calls = AtomicU64::new(0);
        for now in 0..1000 {
            activity.touch_at(now, || {
                calls.fetch_add(1, Ordering::Relaxed);
                Some(service.clone())
            });
        }
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        store.create("new.example", false).unwrap();
        assert_eq!(
            store.lookup_domain(address).as_deref(),
            Some("active.example")
        );
        let reloaded = crate::dns::DnsService::build(&serde_json::json!({
            "dns": {"servers": [{"type":"fakeip", "tag":"fake", "inet4_range":"198.18.0.0/15"}]}
        }))
        .unwrap()
        .unwrap();
        reloaded.migrate_from(&service);
        for i in 1..16384 {
            reloaded
                .server("fake")
                .unwrap()
                .store
                .as_ref()
                .unwrap()
                .create(&format!("second-{i}.example"), false)
                .unwrap();
        }
        activity.touch_at(1000, || Some(reloaded.clone()));
        let pool = reloaded.server("fake").unwrap().store.clone().unwrap();
        pool.create("after-reload.example", false).unwrap();
        assert_eq!(
            pool.lookup_domain(address).as_deref(),
            Some("active.example")
        );
    }
    #[tokio::test]
    async fn selector_switch_closes_udp_flow_and_next_packet_reopens_it() {
        let router = Router::new(&serde_json::json!({"outbounds":[
            {"type":"direct","tag":"a"}, {"type":"direct","tag":"b"},
            {"type":"selector","tag":"group","outbounds":["a","b"],"interrupt_exist_connections":true}
        ],"route":{"final":"group"}})).unwrap();
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let reply = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let source = reply.local_addr().unwrap();
        let dest = server.local_addr().unwrap();
        let hub = UdpHub::new(router.clone(), Duration::from_secs(60), DatagramFrame::Raw);
        hub.handle(
            Reply::Socket(Arc::downgrade(&reply)),
            source,
            dest,
            b"old",
            "test",
        )
        .await
        .unwrap();
        let old = hub
            .flows
            .read()
            .unwrap()
            .get(&FlowKey::network(source, dest))
            .unwrap()
            .tracker
            .as_ref()
            .unwrap()
            .id();
        router.select_member("group", "b").unwrap();
        hub.handle(
            Reply::Socket(Arc::downgrade(&reply)),
            source,
            dest,
            b"new",
            "test",
        )
        .await
        .unwrap();
        let flows = hub.flows.read().unwrap();
        let fresh = flows
            .get(&FlowKey::network(source, dest))
            .unwrap()
            .tracker
            .as_ref()
            .unwrap();
        assert_ne!(old, fresh.id());
        assert!(!fresh.is_closed());
        drop(flows);
        hub.stop();
    }

    #[tokio::test]
    async fn stream_eof_releases_the_dedicated_udp_hub() {
        use tokio::io::AsyncWriteExt;
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dest = server.local_addr().unwrap();
        let (mut caller, reader) = tokio::io::duplex(1024);
        let writer = Arc::new(tokio::sync::Mutex::new(
            Box::new(tokio::io::sink()) as AnyWrite
        ));
        let router = direct_test_router();
        let relay = tokio::spawn(async move {
            relay_stream_datagrams(
                reader,
                writer,
                "127.0.0.1:12345".parse().unwrap(),
                dest,
                "test",
                &router,
            )
            .await
        });
        caller.write_all(b"\x00\x04ping").await.unwrap();
        let mut bytes = [0; 16];
        let (_, peer) = tokio::time::timeout(Duration::from_secs(2), server.recv_from(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        drop(caller);
        let _ = tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if UdpSocket::bind(peer).await.is_ok() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("UDP socket leaked after stream EOF");
    }

    use super::*;

    #[tokio::test]
    async fn udp_tracker_counts_first_fast_queued_and_reverse_payloads() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let reply = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let source = reply.local_addr().unwrap();
        let dest = server.local_addr().unwrap();
        let hub = UdpHub::new(
            direct_test_router(),
            Duration::from_secs(60),
            DatagramFrame::Raw,
        );
        hub.handle(
            Reply::Socket(Arc::downgrade(&reply)),
            source,
            dest,
            b"first",
            "test",
        )
        .await
        .unwrap();
        let mut buffer = [0u8; 128];
        let (_, peer) = tokio::time::timeout(Duration::from_secs(2), server.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert!(hub.try_existing(source, dest, b"fast"));
        tokio::time::timeout(Duration::from_secs(2), server.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        let flow = hub
            .flows
            .read()
            .unwrap()
            .get(&FlowKey::network(source, dest))
            .unwrap()
            .clone();
        flow.hold_back(b"queued");
        tokio::time::timeout(Duration::from_secs(2), server.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        server.send_to(b"reply", peer).await.unwrap();
        let count = tokio::time::timeout(Duration::from_secs(2), reply.recv(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..count], b"reply");
        let id = flow.tracker.as_ref().unwrap().id();
        let (views, _, _) = crate::clash_state::snapshot();
        let view = views.iter().find(|view| view.id == id.to_string()).unwrap();
        assert_eq!(view.upload, 5 + 4 + 6);
        assert_eq!(view.download, 5);
        hub.stop();
    }

    fn direct_test_router() -> Arc<Router> {
        Router::new(&serde_json::json!({
            "outbounds": [{"type": "direct", "tag": "out"}],
            "route": {"final": "out"}
        }))
        .expect("direct router")
    }

    #[tokio::test]
    async fn pending_udp_route_keeps_its_outbounds_across_reload() {
        use crate::dns::codec;
        use serde_json::json;
        use std::net::Ipv4Addr;

        let wait = Duration::from_secs(5);
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let reply = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let source = reply.local_addr().unwrap();
        let dest = server.local_addr().unwrap();
        let root = json!({
            "dns": {"servers": [{"type":"udp","tag":"gate","server":"127.0.0.1",
                "server_port":dns.local_addr().unwrap().port()}], "strategy":"ipv4_only"},
            "outbounds": [
                {"type":"direct","tag":"leaf"},
                {"type":"selector","tag":"group","outbounds":["leaf"]},
                {"type":"block","tag":"deny"}
            ],
            "route": {"rules":[{"action":"resolve","server":"gate","strategy":"ipv4_only"}],
                "final":"group"}
        });
        let mut instance = crate::start(&root).await.unwrap();
        let hub = UdpHub::new(instance.router(), wait, DatagramFrame::Raw);
        let opening = {
            let hub = Arc::clone(&hub);
            let reply = Reply::Socket(Arc::downgrade(&reply));
            tokio::spawn(async move {
                let target = Target::Domain("udp.route.test".into(), dest.port());
                hub.handle_routed(reply, source, dest, b"datagram", "test", &target)
                    .await
            })
        };

        let mut query = [0; 512];
        let (size, from) = tokio::time::timeout(wait, dns.recv_from(&mut query))
            .await
            .unwrap()
            .unwrap();
        let query = codec::parse_message(&query[..size]).unwrap();
        let mut next = root.clone();
        next["outbounds"] = json!([
            {"type":"direct","tag":"leaf"},
            {"type":"block","tag":"deny"},
            {"type":"selector","tag":"group","outbounds":["deny"]}
        ]);
        instance.reload_in_place(&next).await.unwrap();
        let answer = codec::synth_address(&query, Ipv4Addr::LOCALHOST.into(), 60).unwrap();
        dns.send_to(&answer, from).await.unwrap();
        tokio::time::timeout(wait, opening)
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        let mut raw = [0; 32];
        let (size, _) = tokio::time::timeout(wait, server.recv_from(&mut raw))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&raw[..size], b"datagram");
        let (connections, _, _) = crate::clash_state::snapshot();
        let source = source.to_string();
        let connection = connections
            .iter()
            .find(|conn| conn.meta.source == source)
            .unwrap();
        assert_eq!(connection.meta.chains, ["group", "leaf"]);
        hub.stop();
        instance.shutdown_wait().await;
    }

    #[tokio::test]
    async fn udp_dns_hijack_finishes_in_its_generation_and_reroutes_later_queries() {
        use crate::dns::codec;
        use hickory_proto::rr::RecordType;
        use serde_json::json;

        let wait = Duration::from_secs(2);
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let source = client.local_addr().unwrap();
        let dest = target.local_addr().unwrap();
        let reply = Reply::Socket(Arc::downgrade(&client));
        let query = codec::build_query(1, "generation.test", RecordType::A).unwrap();
        let root = json!({
            "dns": {"servers":[{"type":"hosts","tag":"hosts",
                "predefined":{"generation.test":"192.0.2.10"}}]},
            "outbounds": [{"type":"direct","tag":"direct"}],
            "route": {"final":"direct","rules":[{"action":"hijack-dns"}]}
        });
        let mut instance = crate::start(&root).await.unwrap();
        let router = instance.router();
        let retired = Arc::downgrade(&router.inner());
        let hub = UdpHub::new(router, wait, DatagramFrame::Raw);
        let key = FlowKey::network(source, dest);
        // Suspend a normal first packet at the boundary where the opener
        // has chosen DNS but has yet to dispatch the exchange.
        let first = hub
            .flow_for(reply.clone(), &key, &query, "test", &key.dest)
            .await
            .unwrap()
            .unwrap();

        let mut next = root.clone();
        next["dns"]["servers"][0]["predefined"]["generation.test"] = json!("192.0.2.20");
        next["route"]["rules"] = json!([]);
        instance.reload_in_place(&next).await.unwrap();

        hub.deliver(&first, reply.clone(), &key, &query, "test")
            .await
            .unwrap();
        drop(first);
        assert!(
            retired.upgrade().is_none(),
            "a cached verdict must not keep its router alive"
        );
        let mut raw = [0; 512];
        let size = tokio::time::timeout(wait, client.recv(&mut raw))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            codec::answer_ips(&raw[..size]).unwrap(),
            [IpAddr::from([192, 0, 2, 10])]
        );

        hub.handle(reply, source, dest, &query, "test")
            .await
            .unwrap();
        let (size, _) = tokio::time::timeout(wait, target.recv_from(&mut raw))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&raw[..size], &query);
        hub.stop();
        instance.shutdown_wait().await;
    }

    #[tokio::test]
    async fn removed_udp_rule_closes_flow_and_next_datagram_is_rerouted() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let reply = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let source = reply.local_addr().unwrap();
        let dest = server.local_addr().unwrap();
        let root = serde_json::json!({"outbounds":[{"type":"direct","tag":"chosen"},{"type":"direct","tag":"fallback"}],"route":{"final":"fallback","rules":[{"ip_cidr":["127.0.0.1/32"],"outbound":"chosen"}]}});
        let mut instance = crate::start(&root).await.unwrap();
        let router = instance.router();
        let hub = UdpHub::new(
            Arc::clone(&router),
            Duration::from_secs(60),
            DatagramFrame::Raw,
        );
        hub.handle(
            Reply::Socket(Arc::downgrade(&reply)),
            source,
            dest,
            b"old",
            "test",
        )
        .await
        .unwrap();
        let original = hub
            .flows
            .read()
            .unwrap()
            .get(&FlowKey::network(source, dest))
            .unwrap()
            .tracker
            .as_ref()
            .unwrap()
            .id();
        let mut next = root.clone();
        next["route"]["rules"] = serde_json::json!([]);
        instance.reload_in_place(&next).await.unwrap();
        let result = crate::clash_state::close_invalid_routes(&router).await;
        assert!(result["closed"].as_u64().unwrap() > 0);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !hub.flows
                .read()
                .unwrap()
                .contains_key(&FlowKey::network(source, dest))
        );
        hub.handle(
            Reply::Socket(Arc::downgrade(&reply)),
            source,
            dest,
            b"new",
            "test",
        )
        .await
        .unwrap();
        let tracker = hub
            .flows
            .read()
            .unwrap()
            .get(&FlowKey::network(source, dest))
            .unwrap()
            .tracker
            .as_ref()
            .unwrap()
            .id();
        assert_ne!(original, tracker);
        hub.stop();
        instance.shutdown_wait().await;
    }
    #[tokio::test]
    async fn reverse_traffic_keeps_a_receive_only_udp_flow_alive() {
        let server = UdpSocket::bind("127.0.0.1:0").await.expect("server");
        let client = UdpSocket::bind("127.0.0.1:0").await.expect("client");
        let reply = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("reply"));
        let source = client.local_addr().expect("source");
        let dest = server.local_addr().expect("dest");
        let hub = UdpHub::new(
            direct_test_router(),
            Duration::from_millis(100),
            DatagramFrame::Raw,
        );
        hub.handle(
            Reply::Socket(Arc::downgrade(&reply)),
            source,
            dest,
            b"start",
            "test",
        )
        .await
        .expect("open flow");
        let mut buf = [0; 64];
        let (_, upstream) = server.recv_from(&mut buf).await.expect("first packet");
        // The client does not transmit again, while the server remains active.
        for sequence in 0..12u8 {
            server
                .send_to(&[sequence], upstream)
                .await
                .expect("server reply");
            let n = tokio::time::timeout(Duration::from_secs(1), client.recv(&mut buf))
                .await
                .expect("reply deadline")
                .expect("reply");
            assert_eq!(&buf[..n], &[sequence]);
            hub.sweep().await;
            assert!(
                hub.flows
                    .read()
                    .expect("flows")
                    .contains_key(&FlowKey::network(source, dest)),
                "active receive-only flow was swept at packet {sequence}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        hub.stop();
    }

    #[tokio::test]
    async fn an_old_reverse_task_cannot_remove_a_replacement_udp_flow() {
        let old = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("old"));
        let replacement = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("replacement"));
        let reply = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("reply"));
        let hub = UdpHub::new(
            direct_test_router(),
            Duration::from_secs(1),
            DatagramFrame::Raw,
        );
        let key = FlowKey::network(
            "127.0.0.1:30000".parse().expect("source"),
            "127.0.0.1:30001".parse().expect("dest"),
        );
        hub.flows.write().expect("flows").insert(
            key.clone(),
            Arc::new(Flow {
                bittorrent: None,
                tracker: None,
                kind: FlowKind::Outbound { sock: replacement },
                last_ms: AtomicU64::new(now_ms()),
                timeout: Duration::from_secs(1),
                backlog: Mutex::new(VecDeque::new()),
                writing: AtomicBool::new(false),
                fakeip: None,
            }),
        );
        let reverse = reverse_flow(
            old,
            Reply::Socket(Arc::downgrade(&reply)),
            DatagramFrame::Raw,
            "test".to_owned(),
            Duration::from_millis(20),
            Arc::clone(&hub),
            key.clone(),
            None,
            None,
        );
        tokio::time::timeout(Duration::from_secs(1), reverse)
            .await
            .expect("old reverse task must finish");
        assert!(
            hub.flows.read().expect("flows").contains_key(&key),
            "old timeout removed a newer flow with the same tuple"
        );
        hub.stop();
    }

    #[tokio::test]
    async fn sending_without_replies_keeps_the_same_udp_session() {
        let server = UdpSocket::bind("127.0.0.1:0").await.expect("server");
        let reply = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("reply"));
        let source = reply.local_addr().expect("source");
        let dest = server.local_addr().expect("dest");
        let hub = UdpHub::new(
            direct_test_router(),
            Duration::from_millis(100),
            DatagramFrame::Raw,
        );
        let mut first_peer = None;
        let mut buf = [0; 64];
        for sequence in 0..12u8 {
            hub.handle(
                Reply::Socket(Arc::downgrade(&reply)),
                source,
                dest,
                &[sequence],
                "test",
            )
            .await
            .expect("send");
            let (_, peer) =
                tokio::time::timeout(Duration::from_secs(1), server.recv_from(&mut buf))
                    .await
                    .expect("receive deadline")
                    .expect("receive");
            assert_eq!(
                peer,
                *first_peer.get_or_insert(peer),
                "active sender's NAT session changed"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        hub.stop();
    }

    #[tokio::test]
    async fn concurrent_first_datagrams_open_one_proxy_udp_session() {
        use std::sync::atomic::AtomicUsize;
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("proxy");
        let proxy = listener.local_addr().expect("proxy addr");
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&accepted);
        let server = tokio::spawn(async move {
            let mut streams = Vec::new();
            loop {
                let (mut stream, _) = listener.accept().await.expect("accept");
                count.fetch_add(1, Ordering::Relaxed);
                let mut header = [0; 19];
                stream
                    .read_exact(&mut header)
                    .await
                    .expect("VLESS Mux header");
                assert_eq!(header[18], crate::outbound::packet::CMD_MUX);
                stream.write_all(&[0, 0]).await.expect("VLESS response");
                streams.push(stream);
            }
        });
        let router = Router::new(&serde_json::json!({
            "outbounds": [{"type":"vless", "tag":"out", "server":"127.0.0.1",
                "server_port":proxy.port(), "uuid":"b831381d-6324-4d53-ad4f-8cda48b30811"}],
            "route":{"final":"out"}
        }))
        .expect("router");
        let hub = UdpHub::new(router, Duration::from_secs(1), DatagramFrame::Raw);
        let reply = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("reply"));
        let barrier = Arc::new(tokio::sync::Barrier::new(17));
        let mut requests = tokio::task::JoinSet::new();
        for sequence in 0..16u8 {
            let hub = Arc::clone(&hub);
            let reply = Arc::clone(&reply);
            let barrier = Arc::clone(&barrier);
            requests.spawn(async move {
                barrier.wait().await;
                hub.handle(
                    Reply::Socket(Arc::downgrade(&reply)),
                    "127.0.0.1:30000".parse().expect("source"),
                    "192.0.2.1:50000".parse().expect("dest"),
                    &[sequence],
                    "test",
                )
                .await
            });
        }
        barrier.wait().await;
        while let Some(request) = requests.join_next().await {
            request.expect("task").expect("send");
        }
        // connect_udp returns before the proxy's accept loop has drained its
        // listen backlog. Observe the sockets after that loop gets scheduled.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            accepted.load(Ordering::Relaxed),
            1,
            "first-packet burst opened duplicate proxy UDP sessions"
        );
        hub.stop();
        server.abort();
    }

    /// The datagrams of a UDP command carry no address, so the head has to name
    /// one. A name cannot be sent to, and a session that accepted one would
    /// answer nothing for as long as the client waited -- so it is refused with
    /// the name in the message instead.
    #[test]
    fn a_udp_command_destination_has_to_be_an_address() {
        assert_eq!(
            udp_destination(&Target::Ip("10.0.0.1:53".parse().expect("addr"))).expect("ip"),
            "10.0.0.1:53".parse::<SocketAddr>().expect("addr")
        );
        assert_eq!(
            udp_destination(&Target::Ip("[::1]:5353".parse().expect("addr"))).expect("v6"),
            "[::1]:5353".parse::<SocketAddr>().expect("addr")
        );
        let err = udp_destination(&Target::Domain("dns.example.com".into(), 53))
            .expect_err("a name was accepted");
        assert!(err.to_string().contains("dns.example.com"), "{err}");
    }

    /// The framing is the reference's `serverPacketConn`: a length and the
    /// payload, with the address nowhere in it.
    #[test]
    fn length_prefixed_frames_carry_no_address() {
        let dest = Target::Ip("10.0.0.1:53".parse().expect("addr"));
        let mut out = Vec::new();
        DatagramFrame::LengthPrefixed.apply_into(&dest, b"hello", &mut out);
        assert_eq!(out, b"\x00\x05hello".to_vec());
        DatagramFrame::Raw.apply_into(&dest, b"hello", &mut out);
        assert_eq!(out, b"hello".to_vec());
        DatagramFrame::Socks.apply_into(&dest, b"hello", &mut out);
        assert_eq!(&out[..3], &[0, 0, 0]);
        assert_eq!(&out[3..], b"\x01\x0a\x00\x00\x01\x00\x35hello");
    }

    /// A datagram the length describes has to arrive whole and nothing else:
    /// the relay reads exactly that many bytes, so a frame that is one byte
    /// short would eat the next frame's length.
    #[test]
    fn a_length_prefix_covers_its_whole_payload() {
        let dest = Target::Ip("10.0.0.1:53".parse().expect("addr"));
        for len in [1usize, 2, 255, 1400, 65_535] {
            let payload = vec![(len % 251) as u8; len];
            let mut framed = Vec::new();
            DatagramFrame::LengthPrefixed.apply_into(&dest, &payload, &mut framed);
            assert_eq!(framed.len(), len + 2, "{len}");
            assert_eq!(
                u16::from_be_bytes([framed[0], framed[1]]) as usize,
                len,
                "{len}"
            );
            assert_eq!(&framed[2..], &payload[..], "{len}");
        }
    }

    #[test]
    fn packetaddr_frame_roundtrip() {
        let dest = Target::Ip("1.2.3.4:53".parse().expect("addr"));
        let payload = b"dns-packet";
        let mut framed = Vec::new();
        DatagramFrame::PacketAddr.apply_into(&dest, payload, &mut framed);
        assert!(framed.len() > 2);
        let len = u16::from_be_bytes([framed[0], framed[1]]) as usize;
        assert_eq!(len, framed.len() - 2);
        let (got_target, got_payload) =
            crate::outbound::packet::take_addr_port(&framed[2..]).expect("take addr port");
        assert_eq!(got_target, dest);
        assert_eq!(got_payload, payload);
    }

    /// VLESS-over-WebSocket server that holds every upgrade until the test
    /// answers it: `true` opens the flow, `false` closes the connection,
    /// which fails the open.
    struct HeldProxy {
        port: u16,
        requests: tokio::sync::mpsc::UnboundedReceiver<tokio::sync::oneshot::Sender<bool>>,
        datagrams: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
    }

    impl HeldProxy {
        async fn start() -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("proxy");
            let port = listener.local_addr().expect("proxy addr").port();
            let (request_tx, requests) = tokio::sync::mpsc::unbounded_channel();
            let (datagram_tx, datagrams) = tokio::sync::mpsc::unbounded_channel();
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    tokio::spawn(serve_held(stream, request_tx.clone(), datagram_tx.clone()));
                }
            });
            Self {
                port,
                requests,
                datagrams,
            }
        }

        fn router(&self) -> Arc<Router> {
            Router::new(&serde_json::json!({
                "outbounds": [{"type": "vless", "tag": "out", "server": "127.0.0.1",
                    "server_port": self.port, "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
                    "packet_encoding": "", "transport": {"type": "ws", "path": "/"}}],
                "route": {"final": "out"}
            }))
            .expect("proxy router")
        }

        async fn next_request(&mut self) -> tokio::sync::oneshot::Sender<bool> {
            tokio::time::timeout(Duration::from_secs(5), self.requests.recv())
                .await
                .expect("dial deadline")
                .expect("proxy server")
        }

        /// No further dial shows up within a short window.
        async fn assert_no_request(&mut self) {
            let next = tokio::time::timeout(Duration::from_millis(200), self.requests.recv()).await;
            assert!(next.is_err(), "an unexpected extra dial reached the proxy");
        }

        /// Payloads that reached the server within `window`.
        async fn received(&mut self, window: Duration) -> Vec<Vec<u8>> {
            let mut out = Vec::new();
            let deadline = tokio::time::Instant::now() + window;
            while let Ok(Some(payload)) =
                tokio::time::timeout_at(deadline, self.datagrams.recv()).await
            {
                out.push(payload);
            }
            out
        }
    }

    /// One VLESS-over-WebSocket connection: hold the upgrade until the test
    /// decides, then forward the `[len][payload]` datagrams it carries.
    async fn serve_held(
        mut stream: tokio::net::TcpStream,
        requests: tokio::sync::mpsc::UnboundedSender<tokio::sync::oneshot::Sender<bool>>,
        datagrams: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    ) -> Option<()> {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).await.ok()?;
            head.push(byte[0]);
        }
        let head = String::from_utf8(head).ok()?;
        let key = head.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("sec-websocket-key")
                .then(|| value.trim().to_string())
        })?;
        let (answer, decided) = tokio::sync::oneshot::channel();
        requests.send(answer).ok()?;
        if decided.await != Ok(true) {
            return None; // closing before the upgrade fails the open
        }
        crate::ws::accept(&mut stream, &key).await.ok()?;
        let mut data = Vec::new();
        // VLESS head for an IPv4 target: version, uuid, addons, command, port,
        // address type, address
        let mut head_left = 26;
        loop {
            let mut frame = [0u8; 2];
            stream.read_exact(&mut frame).await.ok()?;
            let len = match frame[1] & 0x7f {
                126 => {
                    let mut len = [0u8; 2];
                    stream.read_exact(&mut len).await.ok()?;
                    u64::from(u16::from_be_bytes(len))
                }
                127 => {
                    let mut len = [0u8; 8];
                    stream.read_exact(&mut len).await.ok()?;
                    u64::from_be_bytes(len)
                }
                len => u64::from(len),
            };
            let mut mask = [0u8; 4];
            if frame[1] & 0x80 != 0 {
                stream.read_exact(&mut mask).await.ok()?;
            }
            let mut payload = vec![0u8; usize::try_from(len).ok()?];
            stream.read_exact(&mut payload).await.ok()?;
            for (i, byte) in payload.iter_mut().enumerate() {
                *byte ^= mask[i % 4];
            }
            match frame[0] & 0x0f {
                0..=2 => data.extend_from_slice(&payload),
                8 => return None,
                _ => continue,
            }
            let skip = head_left.min(data.len());
            data.drain(..skip);
            head_left -= skip;
            while data.len() >= 2 {
                let n = usize::from(u16::from_be_bytes([data[0], data[1]]));
                if data.len() < 2 + n {
                    break;
                }
                datagrams.send(data[2..2 + n].to_vec()).ok()?;
                data.drain(..2 + n);
            }
        }
    }

    fn opener_flow(port: u16) -> (SocketAddr, SocketAddr) {
        (
            SocketAddr::from(([127, 0, 0, 1], port)),
            "192.0.2.1:9".parse().expect("dest"),
        )
    }

    async fn reply_socket() -> Arc<UdpSocket> {
        Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("reply"))
    }

    #[tokio::test]
    async fn datagrams_of_an_opening_flow_queue_behind_its_one_opener() {
        let mut proxy = HeldProxy::start().await;
        let hub = UdpHub::new(proxy.router(), Duration::from_secs(60), DatagramFrame::Raw);
        let reply = reply_socket().await;
        let (source, dest) = opener_flow(31000);
        let mut openers = Vec::new();
        for sequence in 0..200u8 {
            openers.extend(hub.offer(source, dest, &[sequence]));
        }
        assert_eq!(openers.len(), 1, "one opener for the whole burst");
        assert_eq!(hub.opening_flows(), 1);
        let opener = openers.pop().expect("opener");
        let run = tokio::spawn(async move {
            opener
                .run(Reply::Socket(Arc::downgrade(&reply)), "test")
                .await
        });
        let open = proxy.next_request().await;
        assert!(hub.offer(source, dest, &[200]).is_none());
        open.send(true).expect("accept");
        run.await.expect("opener task").expect("opened");
        let expected: Vec<Vec<u8>> = (0..=MAX_OPENING_DATAGRAMS as u8).map(|s| vec![s]).collect();
        assert_eq!(proxy.received(Duration::from_millis(300)).await, expected);
        assert_eq!(hub.opening_flows(), 0, "the entry is released once drained");
        assert_eq!(hub.pending_count.load(Ordering::Acquire), 0);
        assert!(
            hub.offer(source, dest, b"late").is_none(),
            "open flow, fast path"
        );
        assert_eq!(
            proxy.received(Duration::from_millis(300)).await,
            vec![b"late".to_vec()]
        );
        proxy.assert_no_request().await;
        hub.stop();
    }

    #[tokio::test]
    async fn a_slow_opening_flow_does_not_hold_back_another_flow() {
        let mut proxy = HeldProxy::start().await;
        let hub = UdpHub::new(proxy.router(), Duration::from_secs(60), DatagramFrame::Raw);
        let reply = reply_socket().await;
        let (slow_source, dest) = opener_flow(31001);
        let (fast_source, _) = opener_flow(31002);
        let slow = hub.offer(slow_source, dest, b"slow").expect("slow opener");
        let slow_reply = Reply::Socket(Arc::downgrade(&reply));
        let slow_run = tokio::spawn(async move { slow.run(slow_reply, "test").await });
        let slow_open = proxy.next_request().await;

        let fast = hub.offer(fast_source, dest, b"fast").expect("fast opener");
        let fast_reply = Reply::Socket(Arc::downgrade(&reply));
        let fast_run = tokio::spawn(async move { fast.run(fast_reply, "test").await });
        proxy.next_request().await.send(true).expect("accept fast");
        fast_run.await.expect("fast task").expect("fast opened");
        assert_eq!(
            proxy.received(Duration::from_millis(300)).await,
            vec![b"fast".to_vec()]
        );
        assert_eq!(
            hub.opening_flows(),
            1,
            "only the slow flow is still opening"
        );

        slow_open.send(false).expect("reject slow");
        assert!(slow_run.await.expect("slow task").is_err());
        assert_eq!(hub.opening_flows(), 0);
        hub.stop();
    }

    #[tokio::test]
    async fn a_failed_open_drops_its_queue_and_the_next_datagram_retries() {
        let mut proxy = HeldProxy::start().await;
        let hub = UdpHub::new(proxy.router(), Duration::from_secs(60), DatagramFrame::Raw);
        let reply = reply_socket().await;
        let (source, dest) = opener_flow(31003);
        let opener = hub.offer(source, dest, b"first").expect("opener");
        for _ in 0..50 {
            assert!(hub.offer(source, dest, b"queued").is_none());
        }
        let first_reply = Reply::Socket(Arc::downgrade(&reply));
        let run = tokio::spawn(async move { opener.run(first_reply, "test").await });
        proxy.next_request().await.send(false).expect("reject");
        assert!(run.await.expect("opener task").is_err());
        assert_eq!(hub.opening_flows(), 0, "a failed open leaves no entry");
        assert_eq!(hub.pending_count.load(Ordering::Acquire), 0);
        proxy.assert_no_request().await;
        assert!(proxy.received(Duration::from_millis(100)).await.is_empty());

        let retry = hub.offer(source, dest, b"retry").expect("fresh opener");
        let retry_reply = Reply::Socket(Arc::downgrade(&reply));
        let run = tokio::spawn(async move { retry.run(retry_reply, "test").await });
        proxy.next_request().await.send(true).expect("accept");
        run.await.expect("retry task").expect("opened");
        assert_eq!(
            proxy.received(Duration::from_millis(300)).await,
            vec![b"retry".to_vec()]
        );
        assert_eq!(hub.opening_flows(), 0);
        hub.stop();
    }

    #[tokio::test]
    async fn a_dropped_opener_releases_its_flow() {
        let hub = UdpHub::new(
            direct_test_router(),
            Duration::from_secs(60),
            DatagramFrame::Raw,
        );
        let (source, dest) = opener_flow(31004);
        let opener = hub.offer(source, dest, b"one").expect("opener");
        assert!(hub.offer(source, dest, b"two").is_none());
        drop(opener);
        assert_eq!(hub.opening_flows(), 0);
        assert!(hub.offer(source, dest, b"three").is_some());
        assert_eq!(hub.opening_flows(), 0, "and so does the second one");
        hub.stop();
    }
}
