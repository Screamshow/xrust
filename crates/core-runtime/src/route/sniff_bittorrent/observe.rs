//! Passive observations. Nothing in this module can set a protocol or an outbound.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::ops::Range;
use std::pin::Pin;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use lru::LruCache;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{Bencode, DHT_BYTES, DHT_ITEMS, dht, field, http_query, string_value};
use crate::inbound::{AnyStream, Conn, Target};
use crate::route::ConnContext;

const PEER_TTL: Duration = Duration::from_secs(300);
const QUERY_TTL: Duration = Duration::from_secs(15);
const HTTP_LIMIT: usize = 16 * 1024;
const HTTP_HEAD_LIMIT: usize = 4096;
const HTTP_ITEMS: usize = 2048;

#[derive(Clone, Eq, Hash, PartialEq)]
struct Client {
    inbound: Arc<str>,
    address: IpAddr,
}

impl Client {
    fn from_context(ctx: &ConnContext) -> Option<Self> {
        ctx.sniffer_names
            .iter()
            .any(|name| name == "bittorrent-extended")
            .then(|| Self {
                inbound: Arc::from(ctx.inbound.as_deref().unwrap_or_default()),
                address: ctx.source.ip().to_canonical(),
            })
    }
}

type PeerEntries = LruCache<(Client, SocketAddr), Instant>;

#[derive(Clone, Default)]
pub(crate) struct SharedPeers(Arc<Mutex<Option<PeerEntries>>>);

impl SharedPeers {
    fn remember(&self, client: &Client, peers: Vec<SocketAddr>, origin: &str) {
        let peers = peers.into_iter().filter(|peer| {
            peer.port() != 0
                && !peer.ip().is_unspecified()
                && !peer.ip().is_multicast()
                && !peer.ip().is_loopback()
        });
        let mut entries = self.0.lock().unwrap();
        let mut count = 0;
        for peer in peers {
            entries
                .get_or_insert_with(|| {
                    let mut cache = LruCache::unbounded();
                    cache.resize(NonZeroUsize::new(4096).unwrap());
                    cache
                })
                .put((client.clone(), peer), Instant::now() + PEER_TTL);
            count += 1;
        }
        drop(entries);
        if count != 0 {
            crate::logging::debug(format_args!(
                "bittorrent observation: {origin} returned {count} peer endpoints"
            ));
        }
    }

    fn contains(&self, client: &Client, peer: SocketAddr) -> bool {
        let mut entries = self.0.lock().unwrap();
        let Some(entries) = entries.as_mut() else {
            return false;
        };
        let key = (
            client.clone(),
            SocketAddr::new(peer.ip().to_canonical(), peer.port()),
        );
        match entries.get(&key) {
            Some(expiry) if *expiry > Instant::now() => true,
            Some(_) => {
                entries.pop(&key);
                false
            }
            None => false,
        }
    }
}

fn bencode(data: &[u8]) -> Bencode<'_> {
    Bencode {
        data,
        pos: 0,
        items: DHT_ITEMS,
    }
}

fn compact(data: &[u8], ipv6: bool) -> Option<impl Iterator<Item = SocketAddr> + '_> {
    let width = if ipv6 { 18 } else { 6 };
    data.len().is_multiple_of(width).then(|| {
        data.chunks_exact(width).map(move |entry| {
            let port = u16::from_be_bytes(entry[width - 2..].try_into().unwrap());
            let address = if ipv6 {
                IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&entry[..16]).unwrap()))
            } else {
                IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&entry[..4]).unwrap()))
            };
            SocketAddr::new(address.to_canonical(), port)
        })
    })
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Transaction {
    Dht { id: [u8; 64], len: usize },
    Tracker([u8; 4]),
}

fn dht_transaction(packet: &[u8], kind: &[u8]) -> Option<Transaction> {
    if !dht(packet) {
        return None;
    }
    let fields = bencode(packet).fields()?;
    if string_value(field(&fields, b"y")?)? != kind
        || (kind == b"q" && string_value(field(&fields, b"q")?)? != b"get_peers")
    {
        return None;
    }
    let value = string_value(field(&fields, b"t")?)?;
    let mut id = [0; 64];
    id[..value.len()].copy_from_slice(value);
    Some(Transaction::Dht {
        id,
        len: value.len(),
    })
}

fn dht_peers(packet: &[u8]) -> Option<Vec<SocketAddr>> {
    let fields = bencode(packet).fields()?;
    let reply = bencode(field(&fields, b"r")?).fields()?;
    let mut values = bencode(field(&reply, b"values")?);
    if values.data.first() != Some(&b'l') {
        return None;
    }
    values.pos = 1;
    let mut peers = Vec::new();
    while values.data.get(values.pos) != Some(&b'e') {
        let entry = values.string()?;
        if !matches!(entry.len(), 6 | 18) {
            return None;
        }
        peers.extend(compact(entry, entry.len() == 18)?);
    }
    Some(peers)
}

pub(crate) struct UdpObservation {
    client: Client,
    peers: SharedPeers,
    tracker_ipv6: Option<bool>,
    pending: Mutex<Vec<(Transaction, Instant)>>,
}

impl UdpObservation {
    pub(crate) fn new(
        ctx: &ConnContext,
        destination: Option<SocketAddr>,
        peers: &SharedPeers,
    ) -> Option<Arc<Self>> {
        if ctx.protocol.as_deref() != Some("bittorrent") {
            return None;
        }
        Some(Arc::new(Self {
            client: Client::from_context(ctx)?,
            peers: peers.clone(),
            tracker_ipv6: destination.map(|remote| remote.ip().to_canonical().is_ipv6()),
            pending: Mutex::default(),
        }))
    }

    pub(crate) fn request(&self, packet: &[u8]) {
        let transaction = if packet.first() == Some(&b'd') {
            dht_transaction(packet, b"q")
        } else if packet.len() >= 98 && packet[8..12] == [0, 0, 0, 1] {
            Some(Transaction::Tracker(packet[12..16].try_into().unwrap()))
        } else {
            None
        };
        let Some(transaction) = transaction else {
            return;
        };
        let now = Instant::now();
        let mut pending = self.pending.lock().unwrap();
        pending.retain(|(id, expiry)| *id != transaction && *expiry > now);
        if pending.len() == 8 {
            pending.remove(0);
        }
        pending.push((transaction, now + QUERY_TTL));
    }

    pub(crate) fn response(&self, packet: &[u8]) {
        if packet.len() > DHT_BYTES {
            return;
        }
        let transaction = if packet.first() == Some(&b'd') {
            dht_transaction(packet, b"r")
        } else if packet.len() >= 20 && packet[..4] == [0, 0, 0, 1] {
            Some(Transaction::Tracker(packet[4..8].try_into().unwrap()))
        } else {
            None
        };
        let Some(transaction) = transaction else {
            return;
        };
        let mut pending = self.pending.lock().unwrap();
        let now = Instant::now();
        let Some(index) = pending
            .iter()
            .position(|(id, expiry)| *id == transaction && *expiry > now)
        else {
            return;
        };
        pending.swap_remove(index);
        drop(pending);
        let (peers, origin) = match transaction {
            Transaction::Dht { .. } => (dht_peers(packet), "DHT"),
            Transaction::Tracker(_) => {
                let entries = &packet[20..];
                // A remote proxy may hide the destination family. Six-byte
                // entries are certain only when 18-byte entries cannot fit.
                let ipv6 = self
                    .tracker_ipv6
                    .or_else(|| (!entries.len().is_multiple_of(18)).then_some(false));
                (
                    ipv6.and_then(|ipv6| compact(entries, ipv6))
                        .map(Iterator::collect),
                    "UDP tracker",
                )
            }
        };
        if let Some(peers) = peers {
            self.peers.remember(&self.client, peers, origin);
        }
    }
}

fn http_announce(prefix: &[u8]) -> Option<usize> {
    let end = prefix.windows(4).position(|part| part == b"\r\n\r\n")?;
    let line = std::str::from_utf8(prefix[..end].split(|&byte| byte == b'\n').next()?).ok()?;
    let mut parts = line.split_ascii_whitespace();
    if parts.next()? != "GET" {
        return None;
    }
    let (_, query) = parts.next()?.split_once('?')?;
    (http_query(query) && query.split('&').any(|part| part.starts_with("peer_id=")))
        .then_some(end + 4)
}

fn http_body_range(input: &[u8]) -> Result<Option<Range<usize>>, ()> {
    let head = &input[..input.len().min(HTTP_HEAD_LIMIT)];
    let Some(end) = head.windows(4).position(|part| part == b"\r\n\r\n") else {
        return if input.len() >= HTTP_HEAD_LIMIT {
            Err(())
        } else {
            Ok(None)
        };
    };
    let head = std::str::from_utf8(&input[..end]).map_err(|_| ())?;
    let mut lines = head.split("\r\n");
    let mut status = lines.next().ok_or(())?.split_ascii_whitespace();
    if !matches!(status.next(), Some("HTTP/1.0" | "HTTP/1.1")) || status.next() != Some("200") {
        return Err(());
    }
    let mut length = None;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(())?;
        if name.eq_ignore_ascii_case("Content-Length") {
            let parsed: usize = value.trim().parse().map_err(|_| ())?;
            if length.replace(parsed).is_some() {
                return Err(());
            }
        }
        if name.eq_ignore_ascii_case("Transfer-Encoding")
            || (name.eq_ignore_ascii_case("Content-Encoding")
                && !value.trim().eq_ignore_ascii_case("identity"))
        {
            return Err(());
        }
    }
    let length = length.ok_or(())?;
    let start = end + 4;
    let end = start
        .checked_add(length)
        .filter(|&n| n <= HTTP_LIMIT)
        .ok_or(())?;
    Ok(Some(start..end))
}

#[derive(Default)]
struct HttpReply {
    input: Vec<u8>,
    body: Option<Range<usize>>,
    request_remaining: usize,
}

impl HttpReply {
    fn read(&mut self, bytes: &[u8]) -> Result<Option<&[u8]>, ()> {
        if self.request_remaining != 0 {
            return Err(());
        }
        let remaining = HTTP_LIMIT - self.input.len();
        self.input
            .extend_from_slice(&bytes[..bytes.len().min(remaining)]);
        if self.body.is_none() {
            self.body = http_body_range(&self.input)?;
        }
        Ok(self.body.clone().and_then(|body| self.input.get(body)))
    }
}

fn http_peers(body: &[u8]) -> Option<Vec<SocketAddr>> {
    let mut parser = bencode(body);
    parser.items = HTTP_ITEMS;
    let fields = parser.fields()?;
    if parser.pos != body.len() || field(&fields, b"failure reason").is_some() {
        return None;
    }
    let mut peers = Vec::new();
    for (key, ipv6) in [(b"peers".as_slice(), false), (b"peers6".as_slice(), true)] {
        let Some(value) = field(&fields, key) else {
            continue;
        };
        if value.first() == Some(&b'l') && !ipv6 {
            let mut list = bencode(value);
            list.pos = 1;
            list.items = HTTP_ITEMS;
            while list.data.get(list.pos) != Some(&b'e') {
                let entry = list.fields()?;
                let address: IpAddr = std::str::from_utf8(string_value(field(&entry, b"ip")?)?)
                    .ok()?
                    .parse()
                    .ok()?;
                let port = u16::try_from(super::integer_value(field(&entry, b"port")?)?).ok()?;
                peers.push(SocketAddr::new(address.to_canonical(), port));
            }
        } else {
            peers.extend(compact(string_value(value)?, ipv6)?);
        }
    }
    Some(peers)
}

fn key_like(bytes: &[u8]) -> bool {
    let mut seen = [false; 256];
    bytes
        .iter()
        .take(96)
        .filter(|&&byte| !std::mem::replace(&mut seen[byte as usize], true))
        .count()
        >= 60
}

#[derive(Default)]
struct Mse {
    first: usize,
    initiator_key: Vec<u8>,
    answer: Vec<u8>,
    third: usize,
}

impl Mse {
    // None means the shape is still possible. The verdict is only an observation.
    fn write(&mut self, bytes: &[u8]) -> Option<bool> {
        if self.answer.is_empty() {
            self.first += bytes.len();
            if self.first > 608 {
                return Some(false);
            }
            let remaining = 96 - self.initiator_key.len();
            self.initiator_key
                .extend_from_slice(&bytes[..remaining.min(bytes.len())]);
            return None;
        }
        if self.answer.len() < 96 || !key_like(&self.answer) {
            return Some(false);
        }
        self.third += bytes.len();
        if self.third > 636 {
            Some(false)
        } else {
            (self.third >= 56).then_some(true)
        }
    }

    fn read(&mut self, bytes: &[u8]) -> bool {
        if self.first < 96
            || (self.answer.is_empty() && !key_like(&self.initiator_key))
            || self.third != 0
            || bytes.len() > 608 - self.answer.len()
        {
            return false;
        }
        self.answer.extend_from_slice(bytes);
        true
    }
}

enum TcpMode {
    Http(HttpReply),
    Mse(Mse),
}

pub(crate) struct ObservedStream {
    inner: AnyStream,
    peers: SharedPeers,
    client: Client,
    mode: Option<TcpMode>,
    cached: bool,
    deadline: Instant,
    #[cfg(target_os = "linux")]
    finished: Arc<AtomicBool>,
}

impl ObservedStream {
    fn finish(&mut self) {
        self.mode = None;
        #[cfg(target_os = "linux")]
        self.finished.store(true, Ordering::Relaxed);
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn completion(&self) -> (Arc<AtomicBool>, tokio::time::Instant) {
        (Arc::clone(&self.finished), self.deadline.into())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn into_inner(stream: AnyStream) -> AnyStream {
        let erased: Box<dyn std::any::Any + Send> = stream;
        erased.downcast::<Self>().expect("observed stream").inner
    }
}

pub(crate) fn observe_tcp(conn: Conn, ctx: &ConnContext, peers: &SharedPeers) -> Conn {
    let prefix = &ctx.sniff_prefix;
    let mode = if ctx.protocol.as_deref() == Some("bittorrent")
        && let Some(request_remaining) = http_announce(prefix)
    {
        TcpMode::Http(HttpReply {
            request_remaining,
            ..Default::default()
        })
    } else if crate::logging::passes(crate::logging::Level::Debug)
        && ctx.protocol.is_none()
        && (1..=608).contains(&prefix.len())
        // The first sniff read can stop before the whole initiator key.
        && (prefix.len() < 96 || key_like(prefix))
    {
        TcpMode::Mse(Mse::default())
    } else {
        return conn;
    };
    let Some(client) = Client::from_context(ctx) else {
        return conn;
    };
    let cached = matches!(mode, TcpMode::Mse(_))
        && match ctx.origin_destination.as_ref().unwrap_or(&ctx.destination) {
            Target::Ip(remote) => peers.contains(&client, *remote),
            Target::Domain(..) => false,
        };
    let Conn::Plain(inner) = conn;
    Conn::Plain(Box::new(ObservedStream {
        inner,
        peers: peers.clone(),
        client,
        mode: Some(mode),
        cached,
        deadline: Instant::now() + QUERY_TTL,
        #[cfg(target_os = "linux")]
        finished: Arc::new(AtomicBool::new(false)),
    }))
}

impl AsyncRead for ObservedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let start = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(()))) {
            let bytes = &buf.filled()[start..];
            if bytes.is_empty() || Instant::now() > self.deadline {
                self.finish();
            } else if let Some(mode) = self.mode.take() {
                self.mode = match mode {
                    TcpMode::Http(mut response) => match response.read(bytes) {
                        Ok(Some(body)) => {
                            if let Some(addresses) = http_peers(body) {
                                self.peers.remember(&self.client, addresses, "HTTP tracker");
                            }
                            None
                        }
                        Ok(None) => Some(TcpMode::Http(response)),
                        _ => None,
                    },
                    TcpMode::Mse(mut mse) => mse.read(bytes).then_some(TcpMode::Mse(mse)),
                };
                if self.mode.is_none() {
                    self.finish();
                }
            }
        }
        result
    }
}

impl AsyncWrite for ObservedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, bytes);
        if let Poll::Ready(Ok(n)) = result {
            if Instant::now() > self.deadline {
                self.finish();
            } else if let Some(TcpMode::Http(http)) = &mut self.mode {
                http.request_remaining = http.request_remaining.saturating_sub(n);
            } else if n != 0
                && let Some(TcpMode::Mse(mse)) = &mut self.mode
                && let Some(likely) = mse.write(&bytes[..n])
            {
                if likely {
                    crate::logging::debug(format_args!(
                        "bittorrent observation: possible MSE, tracker/DHT peer cache hit={}",
                        self.cached
                    ));
                }
                self.finish();
            }
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inbound::udp::{DatagramFrame, Reply, UdpHub};
    use crate::route::{Decision, Router};
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio::net::UdpSocket;

    fn context(source: &str, remote: &str, network: &'static str) -> ConnContext {
        let mut ctx = ConnContext::new(
            "lan",
            source.parse().unwrap(),
            Target::Ip(remote.parse().unwrap()),
            network,
        );
        ctx.sniffer_names = vec!["bittorrent-extended".into()];
        ctx.protocol = Some("bittorrent".into());
        ctx
    }

    #[test]
    fn bittorrent_observation_pairs_dht_request_and_response() {
        let cache = SharedPeers::default();
        let ctx = context("192.0.2.2:5000", "192.0.2.1:6881", "udp");
        let observer = UdpObservation::new(&ctx, None, &cache).unwrap();
        let client = Client::from_context(&ctx).unwrap();
        let peer: SocketAddr = "198.51.100.1:6881".parse().unwrap();
        let query = b"d1:ad2:id20:abcdefghijklmnopqrst9:info_hash20:abcdefghijklmnopqrste1:q9:get_peers1:t2:aa1:y1:qe";
        let response =
            b"d1:rd2:id20:abcdefghijklmnopqrst6:valuesl6:\xc6\x33\x64\x01\x1a\xe1ee1:t2:aa1:y1:re";
        observer.response(response);
        assert!(!cache.contains(&client, peer));
        observer.request(query);
        let mut wrong_transaction = response.to_vec();
        let offset = response
            .windows(4)
            .position(|window| window == b"2:aa")
            .unwrap();
        wrong_transaction[offset + 3] = b'b';
        observer.response(&wrong_transaction);
        assert!(!cache.contains(&client, peer));
        observer.response(response);
        assert!(cache.contains(&client, peer));
        assert!(!cache.contains(&client, "198.51.100.1:443".parse().unwrap()));
        let mut other_client = client.clone();
        other_client.address = "192.0.2.3".parse().unwrap();
        assert!(!cache.contains(&other_client, peer));

        let ipv6_ctx = context("[2001:db8::2]:5001", "[2001:db8::1]:6881", "udp");
        let ipv6 = UdpObservation::new(&ipv6_ctx, None, &cache).unwrap();
        ipv6.request(query);
        let mut response6 = b"d1:rd2:id20:abcdefghijklmnopqrst6:valuesl18:".to_vec();
        response6.extend("2001:db8::42".parse::<Ipv6Addr>().unwrap().octets());
        response6.extend(6881u16.to_be_bytes());
        response6.extend(b"ee1:t2:aa1:y1:re");
        ipv6.response(&response6);
        assert!(cache.contains(
            &Client::from_context(&ipv6_ctx).unwrap(),
            "[2001:db8::42]:6881".parse().unwrap(),
        ));
    }

    #[test]
    fn bittorrent_observation_udp_announce_uses_the_address_family() {
        for (remote, peer, recognized) in [
            (Some("192.0.2.1:6969"), "198.51.100.5:6881", true),
            (Some("[2001:db8::1]:6969"), "[2001:db8::5]:6881", true),
            (None, "198.51.100.5:6881", true),
            (None, "[2001:db8::5]:6881", false),
        ] {
            let cache = SharedPeers::default();
            let mut ctx = context("192.0.2.2:5000", "198.18.0.1:6969", "udp");
            ctx.destination = Target::Domain("tracker.test".into(), 6969);
            let destination = remote.map(|address| address.parse().unwrap());
            let observer = UdpObservation::new(&ctx, destination, &cache).unwrap();
            let peer = peer.parse().unwrap();
            let (request, response) = tracker_announce(peer);
            observer.response(&response);
            assert!(!cache.contains(&Client::from_context(&ctx).unwrap(), peer));
            observer.request(&request);
            observer.response(&response);
            assert_eq!(
                cache.contains(&Client::from_context(&ctx).unwrap(), peer),
                recognized
            );
        }
    }

    fn tracker_announce(peer: SocketAddr) -> ([u8; 98], Vec<u8>) {
        let mut request = [0; 98];
        request[11] = 1;
        request[12..16].copy_from_slice(b"test");
        let mut response = vec![0; 20];
        response[3] = 1;
        response[4..8].copy_from_slice(b"test");
        match peer.ip() {
            IpAddr::V4(address) => response.extend(address.octets()),
            IpAddr::V6(address) => response.extend(address.octets()),
        }
        response.extend(peer.port().to_be_bytes());
        (request, response)
    }

    #[test]
    fn bittorrent_observation_ignores_incomplete_or_ambiguous_http_replies() {
        let mut reply = HttpReply {
            request_remaining: 1,
            ..Default::default()
        };
        assert!(reply.read(b"HTTP/1.1 200 OK\r\n").is_err());
        assert!(
            HttpReply::default()
                .read(b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nd5:peers")
                .unwrap()
                .is_none()
        );
        for header in [
            b"HTTP/1.1 302 Found\r\nContent-Length: 5\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 20\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n",
        ] {
            assert!(HttpReply::default().read(header).is_err());
        }
    }

    #[tokio::test]
    async fn bittorrent_observation_reads_tracker_replies_on_the_udp_relay() {
        let router = Router::new(&json!({
            "outbounds": [{"type":"direct","tag":"direct"}],
            "route":{"rules":[{"action":"sniff","sniffer":["bittorrent-extended"]}],"final":"direct"}
        }))
        .unwrap();
        let tracker = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let source = client.local_addr().unwrap();
        let remote = tracker.local_addr().unwrap();
        let hub = UdpHub::new(router.clone(), Duration::from_secs(60), DatagramFrame::Raw);
        let first = [0, 0, 4, 23, 39, 16, 25, 128, 0, 0, 0, 0, 0, 0, 0, 1];
        let peer = "198.51.100.5:6881".parse().unwrap();
        let (announce, response) = tracker_announce(peer);
        tokio::time::timeout(Duration::from_secs(2), async {
            let mut bytes = [0; 128];
            hub.handle(
                Reply::Socket(Arc::downgrade(&client)),
                source,
                remote,
                &first,
                "lan",
            )
            .await
            .unwrap();
            let (n, upstream) = tracker.recv_from(&mut bytes).await.unwrap();
            assert_eq!(&bytes[..n], &first);
            assert!(hub.try_existing(source, remote, &announce));
            let (n, from) = tracker.recv_from(&mut bytes).await.unwrap();
            assert_eq!(from, upstream);
            assert_eq!(&bytes[..n], &announce);
            tracker.send_to(&response, upstream).await.unwrap();
            let (n, _) = client.recv_from(&mut bytes).await.unwrap();
            assert_eq!(&bytes[..n], &response);
        })
        .await
        .unwrap();
        hub.stop();
        let ctx = context(&source.to_string(), &remote.to_string(), "udp");
        assert!(
            router
                .bittorrent_peers
                .contains(&Client::from_context(&ctx).unwrap(), peer,)
        );
    }

    #[tokio::test]
    async fn bittorrent_observation_http_reply_learns_peers_without_changing_bytes_or_route() {
        let router = Router::new(&json!({
            "outbounds": [{"type":"direct","tag":"direct"},{"type":"block","tag":"regular"}],
            "route":{"rules":[
                {"action":"sniff","sniffer":["bittorrent-extended","tls","http"]},
                {"protocol":"bittorrent","outbound":"direct"}
            ],"final":"regular"}
        }))
        .unwrap();
        let mut tracker = context("192.0.2.2:5000", "192.0.2.1:80", "tcp");
        tracker.sniff_prefix = b"GET /announce?info_hash=abcdefghijklmnopqrst&peer_id=abcdefghijklmnopqrst&port=6881 HTTP/1.1\r\nHost: test\r\n\r\n".to_vec();
        let (mut server, client) = duplex(1024);
        let Conn::Plain(mut observed) = observe_tcp(
            Conn::Plain(Box::new(client)),
            &tracker,
            &router.bittorrent_peers,
        );
        observed.write_all(&tracker.sniff_prefix).await.unwrap();
        let mut forwarded = vec![0; tracker.sniff_prefix.len()];
        server.read_exact(&mut forwarded).await.unwrap();
        assert_eq!(forwarded, tracker.sniff_prefix);
        let body = b"d5:peers6:\xc6\x33\x64\x01\x1a\xe1e";
        let mut reply =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        reply.extend(body);
        for part in reply.chunks(7) {
            server.write_all(part).await.unwrap();
            let mut actual = vec![0; part.len()];
            observed.read_exact(&mut actual).await.unwrap();
            assert_eq!(actual, part);
        }
        let cache = &router.bittorrent_peers;
        let peer = "198.51.100.1:6881";
        assert!(cache.contains(
            &Client::from_context(&tracker).unwrap(),
            peer.parse().unwrap()
        ));
        let mse_key: Vec<u8> = (0x80..0xe0).collect();
        assert!(key_like(&mse_key));
        for bytes in [
            b"GET / HTTP/1.1\r\nHost: ordinary\r\n\r\n".as_slice(),
            &mse_key,
        ] {
            let (mut tx, mut rx) = duplex(1024);
            tx.write_all(bytes).await.unwrap();
            tx.shutdown().await.unwrap();
            let mut ctx = context("192.0.2.2:5001", peer, "tcp");
            ctx.protocol = None;
            assert_eq!(
                router.route(&mut rx, &mut ctx).await.unwrap(),
                Decision::Outbound(1)
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn bittorrent_observation_tcp_handoff_preserves_data_and_half_close() {
        async fn tcp_pair() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let client = tokio::net::TcpStream::connect(listener.local_addr().unwrap());
            let (client, server) = tokio::join!(client, listener.accept());
            (client.unwrap(), server.unwrap().0)
        }

        let (mut app, inbound) = tcp_pair().await;
        let (outbound, mut server) = tcp_pair().await;
        let peers = SharedPeers::default();
        let mut tracker = context("192.0.2.2:5000", "192.0.2.1:80", "tcp");
        tracker.sniff_prefix =
            b"GET /announce?info_hash=abcdefghijklmnopqrst&peer_id=abcdefghijklmnopqrst&port=6881 HTTP/1.1\r\nHost: test\r\n\r\n"
                .to_vec();
        let conn = observe_tcp(Conn::Plain(Box::new(outbound)), &tracker, &peers);
        let relay = crate::inbound::pump_conn_tracked(inbound, conn, &tracker.sniff_prefix, None);
        let exchange = async {
            let mut forwarded = vec![0; tracker.sniff_prefix.len()];
            server.read_exact(&mut forwarded).await.unwrap();
            assert_eq!(forwarded, tracker.sniff_prefix);
            let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nde";
            server.write_all(reply).await.unwrap();
            let mut received = vec![0; reply.len()];
            app.read_exact(&mut received).await.unwrap();
            assert_eq!(received, reply);

            app.write_all(b"after observation").await.unwrap();
            app.shutdown().await.unwrap();
            received.clear();
            server.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, b"after observation");
            server.write_all(b"reply after FIN").await.unwrap();
            server.shutdown().await.unwrap();
            received.clear();
            app.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, b"reply after FIN");
        };
        let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            tokio::join!(relay, exchange)
        })
        .await
        .expect("observed TCP relay stalled");
        result.unwrap();
    }

    #[test]
    fn bittorrent_observation_mse_requires_both_keys_and_a_third_message() {
        let answer: Vec<u8> = (0..96).collect();
        let mut mse = Mse::default();
        assert_eq!(mse.write(&answer[..32]), None);
        assert_eq!(mse.write(&answer[32..]), None);
        assert!(mse.read(&answer[..42]));
        assert!(mse.read(&answer[42..]));
        assert_eq!(mse.write(&answer[..55]), None);
        assert_eq!(mse.write(&answer[55..56]), Some(true));

        let mut mse = Mse::default();
        assert_eq!(mse.write(&answer), None);
        assert!(mse.read(&[b'a'; 96]));
        assert_eq!(mse.write(&answer[..56]), Some(false));

        let mut mse = Mse::default();
        assert_eq!(mse.write(&[b'a'; 96]), None);
        assert!(!mse.read(&answer));
    }
}
