//! DNS server transports: udp / tcp / tls (DoT) / https (DoH) / quic (DoQ) /
//! h3 (DoH over HTTP/3) / fakeip — one exchange per query.

use portable_atomic::AtomicU64;
use std::borrow::Cow;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use std::sync::Mutex;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use crate::cache_file::{FAKEIP_ADDRESS_BUCKET, FAKEIP_METADATA_KEY, SharedCacheFile};
use crate::inbound::AnyStream;
use crate::outbound::transport::h2io::{H2Io, H2Stream};
use crate::outbound::urltest::parse_duration;
use crate::tls_client::TlsOptions;

pub(crate) const DEFAULT_DNS_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Udp,
    Tcp,
    Tls,
    Https,
    /// DNS over QUIC (RFC 9250), ALPN `doq`
    #[cfg(not(feature = "forkop-client-lite"))]
    Quic,
    /// DNS over HTTP/3 (DoH with `h3`), ALPN `h3`
    #[cfg(not(feature = "forkop-client-lite"))]
    H3,
    Fakeip,
    /// the system resolver
    Local,
    /// the hosts file(s) plus inline `predefined` entries
    Hosts,
    /// mDNS: one multicast query per interface, answers merged
    Mdns,
    /// lx `group`: several member servers behind one tag
    Group,
    /// DHCP-provided DNS resolver
    Dhcp,
    /// systemd-resolved local stub resolver
    Resolved,
    /// MagicDNS answers from a configured Tailscale endpoint's live netmap.
    #[cfg(not(feature = "forkop-client-lite"))]
    Tailscale,
}

pub struct ServerConfig {
    pub tag: String,
    pub kind: Kind,
    pub server: String,
    pub port: u16,
    pub tls: Option<TlsOptions>,
    pub path: String,
    pub domain_resolver: Option<String>,
    pub timeout: Duration,
    pub inet4: Option<IpPrefix>,
    pub inet6: Option<IpPrefix>,
    pub store: Option<Arc<FakeIpStore>>,
    /// Outbound tag the transport is dialed through (`dns.server.detour`).
    pub detour: Option<String>,
    /// `type: hosts` — files to read and inline `predefined` entries
    pub hosts: Option<Hosts>,
    /// `dns.headers` for https / h3: sent with every request
    pub headers: Vec<(String, String)>,
    /// `type: group`: the lx group this tag stands for, with its members'
    /// tags and its own budget. Present only for a group.
    pub group: Option<Arc<super::group::Group>>,
    /// `type: local` with `neighbor_domain`: the suffixes a `<host><suffix>`
    /// name is answered from the neighbour tables under.
    pub neighbor_domain: Vec<String>,
    /// `type: mdns`: the interfaces to query, empty for all of them
    pub mdns_interfaces: Vec<String>,
    #[cfg(not(feature = "forkop-client-lite"))]
    pub tailscale_endpoint: Option<String>,
    #[cfg(not(feature = "forkop-client-lite"))]
    pub tailscale_search_domain: bool,
    doh_h2: Mutex<Option<Arc<DohH2Conn>>>,
}

/// The `hosts` server's sources: the files it reads and the inline entries,
/// which take precedence (reference `dns/transport/hosts`).
#[derive(Debug, Clone, Default)]
pub struct Hosts {
    pub paths: Vec<String>,
    pub predefined: Vec<(String, Vec<std::net::IpAddr>)>,
}

impl Hosts {
    /// `mDNS.CanonicalName`: the name lower-cased with a trailing dot.
    fn canonical(name: &str) -> String {
        super::codec::normalize_name(&name.to_ascii_lowercase())
    }

    /// The reference caches a parsed file for five seconds and reloads it when
    /// the size or mtime changed; a lookup goes straight to disk here, which is
    /// the same answer without the bookkeeping.
    pub fn lookup(&self, name: &str) -> Vec<std::net::IpAddr> {
        let canonical = Self::canonical(name);
        for (key, addrs) in &self.predefined {
            if Self::canonical(key) == canonical {
                return addrs.clone();
            }
        }
        for path in &self.paths {
            if let Ok(text) = std::fs::read_to_string(path) {
                for (name, addrs) in parse_hosts(&text) {
                    if name == canonical {
                        return addrs;
                    }
                }
            }
        }
        Vec::new()
    }

    /// `Transport.PreferredDomain`: the transport claims the name when it knows
    /// it, which keeps a hosts server ahead of a real one.
    pub fn knows(&self, name: &str) -> bool {
        !self.lookup(name).is_empty()
    }
}

/// The platform's hosts file.
pub(super) fn default_hosts_path() -> String {
    if cfg!(windows) {
        "C:\\Windows\\System32\\drivers\\etc\\hosts".to_string()
    } else {
        "/etc/hosts".to_string()
    }
}

pub(super) fn hosts_paths(path: Option<&Value>) -> anyhow::Result<Vec<String>> {
    match path {
        Some(Value::String(path)) => Ok(vec![path.clone()]),
        Some(Value::Array(paths)) => Ok(paths
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect()),
        None => Ok(vec![default_hosts_path()]),
        Some(_) => anyhow::bail!("must be a string or a list"),
    }
}

/// One hosts file: `[addr][name...]` per line, `#` starts a comment.
pub fn parse_hosts(text: &str) -> Vec<(String, Vec<std::net::IpAddr>)> {
    let mut by_name: Vec<(String, Vec<std::net::IpAddr>)> = Vec::new();
    for line in text.lines() {
        let line = match line.find('#') {
            Some(at) => &line[..at],
            None => line,
        };
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 2 {
            continue;
        }
        let Ok(addr) = fields[0].parse::<std::net::IpAddr>() else {
            continue;
        };
        for name in &fields[1..] {
            let canonical = Hosts::canonical(name);
            match by_name.iter_mut().find(|(key, _)| *key == canonical) {
                Some((_, addrs)) => addrs.push(addr),
                None => by_name.push((canonical, vec![addr])),
            }
        }
    }
    by_name
}

/// Minimal CIDR prefix (host bits masked off).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpPrefix {
    addr: IpAddr,
    bits: u8,
}

impl IpPrefix {
    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        let (addr, bits) = raw
            .split_once('/')
            .ok_or_else(|| anyhow::anyhow!("missing /prefix length"))?;
        let addr = IpAddr::from_str(addr)?;
        let bits: u8 = bits
            .parse()
            .map_err(|_| anyhow::anyhow!("bad prefix length"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if bits > max {
            anyhow::bail!("prefix length {bits} exceeds {max}");
        }
        Ok(Self { addr, bits })
    }

    /// `addr/prefix` rendering (Clash rule payloads, log lines).
    pub fn to_cidr(&self) -> String {
        format!("{}/{}", self.addr, self.bits)
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                mask_v4(u32::from(net), self.bits) == mask_v4(u32::from(ip), self.bits)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                mask_v6(u128::from(net), self.bits) == mask_v6(u128::from(ip), self.bits)
            }
            _ => false,
        }
    }

    pub fn is_v4(&self) -> bool {
        self.addr.is_ipv4()
    }

    fn masked(self) -> Self {
        let addr = match self.addr {
            IpAddr::V4(ip) => Ipv4Addr::from_bits(mask_v4(ip.to_bits(), self.bits)).into(),
            IpAddr::V6(ip) => Ipv6Addr::from_bits(mask_v6(ip.to_bits(), self.bits)).into(),
        };
        Self { addr, ..self }
    }
}

fn mask_v4(addr: u32, bits: u8) -> u32 {
    if bits == 0 {
        0
    } else {
        addr & u32::MAX << (32 - bits)
    }
}

fn mask_v6(addr: u128, bits: u8) -> u128 {
    if bits == 0 {
        0
    } else {
        addr & u128::MAX << (128 - bits)
    }
}

fn host_mask_v4(bits: u8) -> u32 {
    if bits == 0 {
        u32::MAX
    } else {
        !(u32::MAX << (32 - bits))
    }
}

fn host_mask_v6(bits: u8) -> u128 {
    if bits == 0 {
        u128::MAX
    } else {
        !(u128::MAX << (128 - bits))
    }
}

fn broadcast_v4(net: Ipv4Addr, bits: u8) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(net) | host_mask_v4(bits))
}

fn broadcast_v6(net: Ipv6Addr, bits: u8) -> Ipv6Addr {
    Ipv6Addr::from(u128::from(net) | host_mask_v6(bits))
}

/// In-memory fakeip address pool, mirroring sing-box's store: domain-address
/// maps both ways, sequential allocation starting at network+2 with wrap.
pub struct FakeIpStore {
    v4: Option<IpPrefix>,
    v6: Option<IpPrefix>,
    prefix_metadata: Vec<u8>,
    state: Mutex<FakeIpState>,
}

/// Fake-ip maps are keyed by things that never stop arriving (names) or get
/// overwritten on a pool wrap (addresses): capped, oldest first out, with the
/// paired record dropped on either side so forward and reverse never disagree.
const FAKEIP_MAP_CAPACITY: usize = 16384;

struct FakeIpState {
    cur4: Option<Ipv4Addr>,
    cur6: Option<Ipv6Addr>,
    addr_to_domain: std::collections::HashMap<IpAddr, String>,
    domain_to_v4: lru::LruCache<String, Ipv4Addr>,
    domain_to_v6: lru::LruCache<String, Ipv6Addr>,
    cache: Option<FakeIpCache>,
}

#[derive(PartialEq, Eq)]
struct FakeIpBuckets {
    address: Cow<'static, str>,
    domain4: Cow<'static, str>,
    domain6: Cow<'static, str>,
}

const LEGACY_FAKEIP_BUCKETS: FakeIpBuckets = FakeIpBuckets {
    address: Cow::Borrowed(FAKEIP_ADDRESS_BUCKET),
    domain4: Cow::Borrowed("fakeip_domain4"),
    domain6: Cow::Borrowed("fakeip_domain6"),
};

impl FakeIpBuckets {
    fn scoped(v4: Option<IpPrefix>, v6: Option<IpPrefix>) -> Self {
        let cidr = |prefix: Option<IpPrefix>| prefix.map_or_else(|| "-".into(), |p| p.to_cidr());
        let suffix = format!("{}:{}", cidr(v4), cidr(v6));
        Self {
            address: format!("xrust_fakeip_v1_address:{suffix}").into(),
            domain4: format!("xrust_fakeip_v1_domain4:{suffix}").into(),
            domain6: format!("xrust_fakeip_v1_domain6:{suffix}").into(),
        }
    }

    fn domain(&self, v6: bool) -> &str {
        if v6 { &self.domain6 } else { &self.domain4 }
    }

    fn names(&self) -> [&str; 3] {
        [&self.address, &self.domain4, &self.domain6]
    }
}

struct FakeIpCache {
    file: SharedCacheFile,
    buckets: FakeIpBuckets,
    prefix_metadata: Vec<u8>,
}

impl FakeIpCache {
    fn owns(&self, file: &crate::cache_file::CacheFile) -> bool {
        self.buckets != LEGACY_FAKEIP_BUCKETS
            || file.fakeip_legacy_owner_matches(&self.prefix_metadata)
    }
}

impl FakeIpStore {
    pub fn new(v4: Option<IpPrefix>, v6: Option<IpPrefix>) -> Self {
        let v4 = v4.filter(|p| p.is_v4() && p.bits <= 30);
        let v6 = v6.filter(|p| !p.is_v4() && p.bits <= 126);
        let prefix_metadata = Self::encode_prefixes(v4, v6);
        let v4 = v4.map(IpPrefix::masked);
        let v6 = v6.map(IpPrefix::masked);
        let cur4 = v4.and_then(|prefix| match prefix.addr {
            IpAddr::V4(net) => Some(Ipv4Addr::from_bits(net.to_bits() + 1)),
            _ => None,
        });
        let cur6 = v6.and_then(|prefix| match prefix.addr {
            IpAddr::V6(net) => Some(Ipv6Addr::from_bits(net.to_bits() + 1)),
            _ => None,
        });
        Self {
            v4,
            v6,
            prefix_metadata,
            state: Mutex::new(FakeIpState {
                cur4,
                cur6,
                addr_to_domain: std::collections::HashMap::new(),
                domain_to_v4: super::cache::growing_lru(
                    std::num::NonZeroUsize::new(FAKEIP_MAP_CAPACITY).expect("nonzero"),
                ),
                domain_to_v6: super::cache::growing_lru(
                    std::num::NonZeroUsize::new(FAKEIP_MAP_CAPACITY).expect("nonzero"),
                ),
                cache: None,
            }),
        }
    }

    pub fn prefixes(&self) -> (Option<IpPrefix>, Option<IpPrefix>) {
        (self.v4, self.v6)
    }

    /// The domain/address buckets use the reference Go cache representation.
    /// Metadata is four big-endian length-prefixed netip binary fields.
    pub fn attach_cache(&self, cache: Option<SharedCacheFile>) {
        self.attach_cache_layout(cache, false, None);
    }

    pub(super) fn attach_cache_layout(
        &self,
        file: Option<SharedCacheFile>,
        multiple: bool,
        declared: Option<(Option<IpPrefix>, Option<IpPrefix>)>,
    ) {
        let mut state = self.state.lock().expect("fakeip state");
        let Some(file) = file else {
            state.cache = None;
            return;
        };
        let legacy = LEGACY_FAKEIP_BUCKETS;
        let scoped = FakeIpBuckets::scoped(self.v4, self.v6);
        let target = if multiple { &scoped } else { &legacy };
        // Go compares configured prefixes byte-for-byte, including host bits.
        // A live pool can retain its masked ranges while this spelling changes.
        let prefix_metadata = declared.map_or_else(
            || self.prefix_metadata.clone(),
            |(v4, v6)| Self::encode_prefixes(v4, v6),
        );
        {
            let mut cache = file.lock().expect("cache");
            if !cache.options().store_fakeip {
                state.cache = None;
                return;
            }
            if state.cache.as_ref().is_some_and(|attached| {
                Arc::ptr_eq(&attached.file, &file)
                    && attached.buckets == *target
                    && attached.prefix_metadata == prefix_metadata
                    && attached.owns(&cache)
            }) {
                return;
            }

            // A scoped snapshot takes precedence over older legacy records.
            // Its metadata also records an empty scope, so a deleted mapping
            // cannot reappear from a previous import.
            let source = if cache.get(&scoped.address, FAKEIP_METADATA_KEY).is_some() {
                &scoped
            } else {
                &legacy
            };
            let mut changes = Vec::new();

            for v6 in [false, true] {
                let bucket = source.domain(v6);
                for domain in cache.keys(bucket) {
                    let Some(ip) = cache
                        .get(bucket, domain.as_bytes())
                        .and_then(|raw| cached_ip(&raw))
                        .filter(|ip| ip.is_ipv6() == v6 && self.contains(*ip))
                    else {
                        // Purge invalid/out-of-subnet forward record
                        changes.push((bucket, domain.into_bytes(), None));
                        continue;
                    };

                    let rev = cache
                        .get(&source.address, &ip_bytes(ip))
                        .and_then(|raw| String::from_utf8(raw).ok());
                    if let Some(rev_domain) = rev {
                        if rev_domain != domain {
                            // Asymmetry on disk: IP claimed by another domain. Prune stale forward record.
                            changes.push((bucket, domain.into_bytes(), None));
                            continue;
                        }
                    } else {
                        // Reverse record is missing on disk: heal it guaranteed!
                        changes.push((
                            source.address.as_ref(),
                            ip_bytes(ip),
                            Some(domain.as_bytes().to_vec()),
                        ));
                    }

                    match ip {
                        IpAddr::V4(ip) if !v6 => {
                            state.cur4 = Some(state.cur4.map_or(ip, |cur| cur.max(ip)))
                        }
                        IpAddr::V6(ip) if v6 => {
                            state.cur6 = Some(state.cur6.map_or(ip, |cur| cur.max(ip)))
                        }
                        _ => {}
                    }
                    // A warm reload already migrated these pairs in LRU order.
                    // Replaying them in cache-key order would mark old entries
                    // as recently used and evict active mappings.
                    if state.addr_to_domain.get(&ip) == Some(&domain) {
                        continue;
                    }
                    let (evicted, superseded) = Self::remember(&mut state, ip, &domain);
                    if let Some((ev_d, ev_ip)) = evicted {
                        changes.push((source.domain(ev_ip.is_ipv6()), ev_d.into_bytes(), None));
                        changes.push((source.address.as_ref(), ip_bytes(ev_ip), None));
                    }
                    if let Some(prev) = superseded {
                        changes.push((bucket, prev.into_bytes(), None));
                    }
                }
            }

            if let Some(raw) = cache.get(&source.address, FAKEIP_METADATA_KEY)
                && let Some((cur4, cur6)) = self.decode_metadata(&raw)
            {
                state.cur4 = cur4;
                state.cur6 = cur6;
            }
            if source == target {
                // Inspect the repaired RAM map before applying pending disk edits.
                for bytes in cache.raw_keys(&source.address) {
                    if bytes != FAKEIP_METADATA_KEY
                        && !cached_ip(&bytes)
                            .is_some_and(|ip| state.addr_to_domain.contains_key(&ip))
                    {
                        changes.push((source.address.as_ref(), bytes, None));
                    }
                }
            } else {
                // One atomic transfer of the live pairs and allocator cursors.
                // During expansion leave the Go buckets intact for other pools
                // to import. Promotion to a single pool consumes its scope so
                // the next expansion imports the updated legacy snapshot.
                changes.clear();
                for bucket in target.names() {
                    changes.extend(
                        cache
                            .raw_keys(bucket)
                            .into_iter()
                            .map(|key| (bucket, key, None)),
                    );
                }
                if target == &legacy {
                    for bucket in source.names() {
                        changes.extend(
                            cache
                                .raw_keys(bucket)
                                .into_iter()
                                .map(|key| (bucket, key, None)),
                        );
                    }
                }
                for (&ip, domain) in &state.addr_to_domain {
                    let address = ip_bytes(ip);
                    let domain = domain.as_bytes();
                    changes.push((
                        target.domain(ip.is_ipv6()),
                        domain.to_vec(),
                        Some(address.clone()),
                    ));
                    changes.push((target.address.as_ref(), address, Some(domain.to_vec())));
                }
            }
            let needs_legacy_owner =
                target == &legacy && !cache.fakeip_legacy_owner_matches(&prefix_metadata);
            if source != target || !changes.is_empty() || needs_legacy_owner {
                changes.push((
                    target.address.as_ref(),
                    FAKEIP_METADATA_KEY.to_vec(),
                    Some(Self::encode_metadata(&state, &prefix_metadata)),
                ));
                cache.apply_changes(changes);
            }
        }
        state.cache = Some(FakeIpCache {
            file,
            buckets: if multiple { scoped } else { legacy },
            prefix_metadata,
        });
    }

    /// One paired insert into both maps: the LRU recency push, the reverse
    /// record, and the cleanup on whichever side the insert evicts. What a
    /// fresh allocation in `create` does, replayed for records found on disk.
    /// Returns (evicted_pair, superseded_domain).
    fn remember(
        state: &mut FakeIpState,
        ip: IpAddr,
        domain: &str,
    ) -> (Option<(String, IpAddr)>, Option<String>) {
        let pushed = match ip {
            IpAddr::V4(addr) => state
                .domain_to_v4
                .push(domain.to_string(), addr)
                .map(|(d, a)| (d, IpAddr::V4(a))),
            IpAddr::V6(addr) => state
                .domain_to_v6
                .push(domain.to_string(), addr)
                .map(|(d, a)| (d, IpAddr::V6(a))),
        };
        // `push` also returns the old value when the name was already cached.
        // That is a replacement, not an eviction: the name keeps its records,
        // only a different old address loses its reverse entry.
        let evicted = match pushed {
            Some((name, old)) if name == domain => {
                if old != ip && state.addr_to_domain.get(&old).is_some_and(|d| d == domain) {
                    state.addr_to_domain.remove(&old);
                }
                None
            }
            other => other,
        };
        if let Some((_, evicted_addr)) = &evicted {
            state.addr_to_domain.remove(evicted_addr);
        }
        let superseded = if let Some(previous) = state.addr_to_domain.insert(ip, domain.to_string())
            && previous != domain
        {
            // a pool wrap reissues an address an earlier domain still claims;
            // drop that claim or forward and reverse disagree
            match ip {
                IpAddr::V4(_) => {
                    state.domain_to_v4.pop(&previous);
                }
                IpAddr::V6(_) => {
                    state.domain_to_v6.pop(&previous);
                }
            }
            Some(previous)
        } else {
            None
        };
        (evicted, superseded)
    }

    fn persist(
        &self,
        state: &FakeIpState,
        ip: IpAddr,
        domain: &str,
        evicted: Option<(String, IpAddr)>,
        superseded: Option<String>,
    ) {
        let Some(attached) = &state.cache else { return };
        let mut cache = attached.file.lock().expect("cache");
        if !attached.owns(&cache) {
            return;
        }
        let buckets = &attached.buckets;
        let address = ip_bytes(ip);
        let bucket = buckets.domain(ip.is_ipv6());
        let address_bucket = buckets.address.as_ref();
        // Router flash protection: if the exact pair already lives on disk and nothing was evicted, skip!
        let already_fwd = cache.get(bucket, domain.as_bytes()).as_deref() == Some(&address);
        let already_rev = cache.get(address_bucket, &address).as_deref() == Some(domain.as_bytes());
        if already_fwd && already_rev && evicted.is_none() && superseded.is_none() {
            return;
        }

        let mut changes = Vec::new();
        // 1. Evicted pair must be atomically deleted from both maps on disk:
        if let Some((ev_domain, ev_ip)) = evicted {
            let ev_bucket = buckets.domain(ev_ip.is_ipv6());
            changes.push((ev_bucket, ev_domain.into_bytes(), None));
            changes.push((address_bucket, ip_bytes(ev_ip), None));
        }
        // 2. Superseded domain previously had this IP address:
        if let Some(prev) = superseded {
            changes.push((bucket, prev.into_bytes(), None));
        }
        // 3. Any previous domain associated with this IP on disk:
        if let Some(previous) = cache.get(address_bucket, &address)
            && previous != domain.as_bytes()
        {
            changes.push((bucket, previous, None));
        }
        // 4. Any previous IP associated with this domain on disk:
        if let Some(old_ip_bytes) = cache.get(bucket, domain.as_bytes())
            && old_ip_bytes != address
        {
            changes.push((address_bucket, old_ip_bytes, None));
        }
        // 5. Store both forward and reverse atomically:
        if !already_rev {
            changes.push((
                address_bucket,
                address.clone(),
                Some(domain.as_bytes().to_vec()),
            ));
        }
        if !already_fwd {
            changes.push((bucket, domain.as_bytes().to_vec(), Some(address)));
        }
        changes.push((
            address_bucket,
            FAKEIP_METADATA_KEY.to_vec(),
            Some(Self::encode_metadata(state, &attached.prefix_metadata)),
        ));
        cache.apply_changes(changes);
    }

    fn prefix_bytes(prefix: Option<IpPrefix>) -> Vec<u8> {
        match prefix {
            Some(prefix) => {
                let mut bytes = ip_bytes(prefix.addr);
                bytes.push(prefix.bits);
                bytes
            }
            None => vec![255],
        }
    }

    fn append_metadata_field(output: &mut Vec<u8>, field: &[u8]) {
        output.extend_from_slice(&(field.len() as u16).to_be_bytes());
        output.extend_from_slice(field);
    }

    fn encode_prefixes(v4: Option<IpPrefix>, v6: Option<IpPrefix>) -> Vec<u8> {
        let mut output = Vec::new();
        for field in [Self::prefix_bytes(v4), Self::prefix_bytes(v6)] {
            Self::append_metadata_field(&mut output, &field);
        }
        output
    }

    fn encode_metadata(state: &FakeIpState, prefix_metadata: &[u8]) -> Vec<u8> {
        let mut output = prefix_metadata.to_vec();
        let v4 = state.cur4.map(|ip| ip.octets());
        let v6 = state.cur6.map(|ip| ip.octets());
        Self::append_metadata_field(&mut output, v4.as_ref().map_or(&[][..], |bytes| bytes));
        Self::append_metadata_field(&mut output, v6.as_ref().map_or(&[][..], |bytes| bytes));
        output
    }

    fn decode_metadata(&self, mut raw: &[u8]) -> Option<(Option<Ipv4Addr>, Option<Ipv6Addr>)> {
        let mut fields = Vec::new();
        for _ in 0..4 {
            let len = u16::from_be_bytes(raw.get(..2)?.try_into().ok()?) as usize;
            fields.push(raw.get(2..2 + len)?);
            raw = raw.get(2 + len..)?;
        }
        if !raw.is_empty() || Self::decode_prefixes(fields[0], fields[1])? != self.prefixes() {
            return None;
        }
        let cur4 = match cached_ip(fields[2]) {
            Some(IpAddr::V4(ip)) if self.contains(IpAddr::V4(ip)) => Some(ip),
            None if fields[2].is_empty() && self.v4.is_none() => None,
            _ => return None,
        };
        let cur6 = match cached_ip(fields[3]) {
            Some(IpAddr::V6(ip)) if self.contains(IpAddr::V6(ip)) => Some(ip),
            None if fields[3].is_empty() && self.v6.is_none() => None,
            _ => return None,
        };
        Some((cur4, cur6))
    }

    fn decode_prefixes(v4: &[u8], v6: &[u8]) -> Option<(Option<IpPrefix>, Option<IpPrefix>)> {
        fn prefix(raw: &[u8], v4: bool) -> Option<Option<IpPrefix>> {
            if raw == [255] {
                return Some(None);
            }
            let (&bits, raw) = raw.split_last()?;
            let addr = cached_ip(raw)?;
            let max = if v4 { 30 } else { 126 };
            if addr.is_ipv4() != v4 || bits > max {
                return None;
            }
            Some(Some(IpPrefix { addr, bits }.masked()))
        }
        Some((prefix(v4, true)?, prefix(v6, false)?))
    }

    /// Migrate active FakeIP state from an earlier pool if the prefixes match.
    pub fn migrate_from(&self, old: &FakeIpStore) {
        if std::ptr::eq(self, old) || self.prefixes() != old.prefixes() {
            return;
        }
        let old_state = old.state.lock().expect("old fakeip state");
        let mut new_state = self.state.lock().expect("new fakeip state");
        new_state.cur4 = old_state.cur4;
        new_state.cur6 = old_state.cur6;
        new_state.addr_to_domain = old_state.addr_to_domain.clone();
        for (d, ip) in old_state.domain_to_v4.iter().rev() {
            new_state.domain_to_v4.put(d.clone(), *ip);
        }
        for (d, ip) in old_state.domain_to_v6.iter().rev() {
            new_state.domain_to_v6.put(d.clone(), *ip);
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        self.v4.is_some_and(|p| p.contains(ip)) || self.v6.is_some_and(|p| p.contains(ip))
    }

    pub fn has_v4(&self) -> bool {
        self.v4.is_some()
    }

    pub fn has_v6(&self) -> bool {
        self.v6.is_some()
    }

    pub fn lookup_domain(&self, ip: IpAddr) -> Option<String> {
        if !self.contains(ip) {
            return None;
        }
        let mut state = self.state.lock().expect("fakeip state");
        if let Some(domain) = state.addr_to_domain.get(&ip).cloned() {
            Self::touch_record(&mut state, ip, &domain);
            return Some(domain);
        }
        let value = {
            let attached = state.cache.as_ref()?;
            let cache = attached.file.lock().expect("cache");
            if !attached.owns(&cache) {
                return None;
            }
            cache.get(&attached.buckets.address, &ip_bytes(ip))?
        };
        let domain = String::from_utf8(value)
            .ok()
            .filter(|domain| !domain.is_empty())?;
        // A record that only lives on disk is one flush failure away from a
        // TPROXY connection reset; mirror it into memory and heal persistence while we are here.
        let (evicted, superseded) = Self::remember(&mut state, ip, &domain);
        if evicted.is_some() || superseded.is_some() {
            self.persist(&state, ip, &domain, evicted, superseded);
        }
        Some(domain)
    }

    /// Activity must not revive an evicted mapping or touch another domain
    /// which has since received the same address after a pool wrap/reload.
    pub(crate) fn touch(&self, ip: IpAddr, domain: &str) -> bool {
        if !self.contains(ip) {
            return false;
        }
        let mut state = self.state.lock().expect("fakeip state");
        if state
            .addr_to_domain
            .get(&ip)
            .is_none_or(|known| known != domain)
        {
            return false;
        }
        Self::touch_record(&mut state, ip, domain)
    }

    fn touch_record(state: &mut FakeIpState, ip: IpAddr, domain: &str) -> bool {
        match ip {
            IpAddr::V4(ip) => state.domain_to_v4.get(domain) == Some(&ip),
            IpAddr::V6(ip) => state.domain_to_v6.get(domain) == Some(&ip),
        }
    }

    pub fn lookup_address(&self, domain: &str, v6: bool) -> Option<IpAddr> {
        let mut state = self.state.lock().expect("fakeip state");
        self.lookup_address_locked(&mut state, domain, v6)
    }

    fn lookup_address_locked(
        &self,
        state: &mut FakeIpState,
        domain: &str,
        v6: bool,
    ) -> Option<IpAddr> {
        let memory = if v6 {
            state.domain_to_v6.get(domain).map(|a| IpAddr::V6(*a))
        } else {
            state.domain_to_v4.get(domain).map(|a| IpAddr::V4(*a))
        };
        memory.or_else(|| {
            let attached = state.cache.as_ref()?;
            let cache = attached.file.lock().expect("cache");
            if !attached.owns(&cache) {
                return None;
            }
            let value = cache.get(attached.buckets.domain(v6), domain.as_bytes())?;
            cached_ip(&value).filter(|ip| ip.is_ipv6() == v6 && self.contains(*ip))
        })
    }

    pub fn create(&self, domain: &str, v6: bool) -> io::Result<IpAddr> {
        let mut state = self.state.lock().expect("fakeip state");
        if let Some(ip) = self.lookup_address_locked(&mut state, domain, v6) {
            let in_memory_ok = state
                .addr_to_domain
                .get(&ip)
                .is_some_and(|known| known == domain);
            if !in_memory_ok {
                let (evicted, superseded) = Self::remember(&mut state, ip, domain);
                self.persist(&state, ip, domain, evicted, superseded);
            }
            return Ok(ip);
        }
        if v6 {
            let prefix = self
                .v6
                .ok_or_else(|| io::Error::other("fakeip: inet6_range not configured"))?;
            let cur = state
                .cur6
                .ok_or_else(|| io::Error::other("fakeip: no inet6 range"))?;
            let next = next_v6(cur, prefix);
            state.cur6 = Some(next);
            let ip = IpAddr::V6(next);
            let (evicted, superseded) = Self::remember(&mut state, ip, domain);
            self.persist(&state, ip, domain, evicted, superseded);
            Ok(ip)
        } else {
            let prefix = self
                .v4
                .ok_or_else(|| io::Error::other("fakeip: inet4_range not configured"))?;
            let cur = state
                .cur4
                .ok_or_else(|| io::Error::other("fakeip: no inet4 range"))?;
            let next = next_v4(cur, prefix);
            state.cur4 = Some(next);
            let ip = IpAddr::V4(next);
            let (evicted, superseded) = Self::remember(&mut state, ip, domain);
            self.persist(&state, ip, domain, evicted, superseded);
            Ok(ip)
        }
    }
}

fn ip_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    }
}

fn cached_ip(raw: &[u8]) -> Option<IpAddr> {
    match raw.len() {
        4 => Some(IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(raw).ok()?))),
        16 => Some(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(raw).ok()?))),
        _ => None,
    }
}

fn next_v4(cur: Ipv4Addr, prefix: IpPrefix) -> Ipv4Addr {
    let IpAddr::V4(net) = prefix.addr else {
        return cur;
    };
    let last = broadcast_v4(net, prefix.bits);
    let next = Ipv4Addr::from(u32::from(cur).wrapping_add(1));
    if next == last || !prefix.contains(IpAddr::V4(next)) {
        Ipv4Addr::from(u32::from(net) + 2)
    } else {
        next
    }
}

fn next_v6(cur: Ipv6Addr, prefix: IpPrefix) -> Ipv6Addr {
    let IpAddr::V6(net) = prefix.addr else {
        return cur;
    };
    let last = broadcast_v6(net, prefix.bits);
    let next = Ipv6Addr::from(u128::from(cur).wrapping_add(1));
    if next == last || !prefix.contains(IpAddr::V6(next)) {
        Ipv6Addr::from(u128::from(net) + 2)
    } else {
        next
    }
}

impl ServerConfig {
    pub fn build(obj: &Value, at: &str) -> anyhow::Result<Self> {
        let map = obj
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("{at}: must be an object"))?;
        let kind_raw = map
            .get("type")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("{at}: missing type"))?;
        let kind = match kind_raw {
            "udp" => Kind::Udp,
            "tcp" => Kind::Tcp,
            "tls" => Kind::Tls,
            "https" => Kind::Https,
            #[cfg(not(feature = "forkop-client-lite"))]
            "quic" => Kind::Quic,
            #[cfg(not(feature = "forkop-client-lite"))]
            "h3" => Kind::H3,
            "fakeip" => Kind::Fakeip,
            "local" => Kind::Local,
            "hosts" => Kind::Hosts,
            "mdns" => Kind::Mdns,
            "group" => Kind::Group,
            "dhcp" => Kind::Dhcp,
            "resolved" => Kind::Resolved,
            #[cfg(not(feature = "forkop-client-lite"))]
            "tailscale" => Kind::Tailscale,
            other => anyhow::bail!("{at}: dns server type {other:?} not implemented yet"),
        };
        #[cfg(not(feature = "forkop-client-lite"))]
        let tailscale_endpoint = if kind == Kind::Tailscale {
            if map.get("accept_default_resolvers").and_then(Value::as_bool) == Some(true) {
                anyhow::bail!("{at}: external Tailscale default resolvers are not supported");
            }
            let endpoint = map
                .get("endpoint")
                .and_then(Value::as_str)
                .filter(|tag| !tag.is_empty())
                .ok_or_else(|| anyhow::anyhow!("{at}: missing tailscale endpoint tag"))?;
            Some(endpoint.to_owned())
        } else {
            None
        };
        #[cfg(not(feature = "forkop-client-lite"))]
        let tailscale_search_domain = kind == Kind::Tailscale
            && map.get("accept_search_domain").and_then(Value::as_bool) == Some(true);
        let hosts = match kind {
            Kind::Hosts => {
                let mut sources = Hosts {
                    paths: hosts_paths(map.get("path"))
                        .map_err(|error| anyhow::anyhow!("{at}.path: {error}"))?,
                    predefined: Vec::new(),
                };
                if let Some(Value::Object(entries)) = map.get("predefined") {
                    for (name, value) in entries {
                        let addrs = match value {
                            Value::String(text) => match text.parse() {
                                Ok(addr) => vec![addr],
                                Err(_) => continue,
                            },
                            Value::Array(list) => list
                                .iter()
                                .filter_map(Value::as_str)
                                .filter_map(|t| t.parse().ok())
                                .collect(),
                            _ => continue,
                        };
                        sources.predefined.push((name.clone(), addrs));
                    }
                }
                Some(sources)
            }
            _ => None,
        };
        let tag = map
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let server = map
            .get("server")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let port = map
            .get("server_port")
            .and_then(Value::as_u64)
            .map(|p| p as u16)
            .unwrap_or(match kind {
                Kind::Udp | Kind::Tcp | Kind::Tls | Kind::Resolved => 53,
                Kind::Https => 443,
                #[cfg(not(feature = "forkop-client-lite"))]
                Kind::H3 => 443,
                #[cfg(not(feature = "forkop-client-lite"))]
                Kind::Quic => 853,
                Kind::Fakeip
                | Kind::Local
                | Kind::Hosts
                | Kind::Mdns
                | Kind::Group
                | Kind::Dhcp => 0,
                #[cfg(not(feature = "forkop-client-lite"))]
                Kind::Tailscale => 0,
            });
        // dns tls/https/quic/h3 servers implicitly use TLS: the reference
        // forces `enabled` on when the key is absent, and builds a client with
        // the system roots and the server name when there is no `tls` block at
        // all. Synthesising the block here gives us exactly that.
        let owned;
        let uses_tls = match kind {
            Kind::Tls | Kind::Https => true,
            #[cfg(not(feature = "forkop-client-lite"))]
            Kind::Quic | Kind::H3 => true,
            _ => false,
        };
        let map_ref: &serde_json::Map<String, Value> = if uses_tls {
            let mut m = map.clone();
            let entry = m
                .entry("tls")
                .or_insert_with(|| Value::Object(Default::default()));
            if let Value::Object(t) = entry
                && !t.contains_key("enabled")
            {
                t.insert("enabled".to_string(), Value::Bool(true));
            }
            // Older Forkop configs put the HTTP authority in the TLS name.
            // rustls expects an unbracketed IP even when SNI is disabled.
            if matches!(kind, Kind::Https)
                && let Some(Value::String(name)) = entry.get_mut("server_name")
                && let Some(ip) = name.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
                && ip.parse::<std::net::Ipv6Addr>().is_ok()
            {
                *name = ip.to_owned();
            }
            owned = m;
            &owned
        } else {
            map
        };
        let tls = TlsOptions::from_outbound(map_ref, &server, at)?;
        #[cfg(not(feature = "forkop-client-lite"))]
        if matches!(kind, Kind::Quic | Kind::H3)
            && let Some(tls) = &tls
        {
            tls.require_quic_tls_version()
                .map_err(|error| anyhow::anyhow!("{at}.tls.max_version: {error}"))?;
        }
        let path = map
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or("/dns-query")
            .to_string();
        let domain_resolver = map
            .get("domain_resolver")
            .and_then(Value::as_str)
            .map(str::to_string);
        let timeout = parse_duration(
            map.get("timeout"),
            DEFAULT_DNS_TIMEOUT,
            &format!("{at}: timeout"),
        )?;

        let (inet4, inet6) = if kind == Kind::Fakeip {
            let parse = |field, v4| {
                core_config::validate::parse_fakeip_range(map.get(field), v4)
                    .map(|range| range.map(|(addr, bits)| IpPrefix { addr, bits }))
                    .map_err(|error| anyhow::anyhow!("{at}.{field}: {error}"))
            };
            let inet4 = parse("inet4_range", true)?;
            let inet6 = parse("inet6_range", false)?;
            if inet4.is_none() && inet6.is_none() {
                anyhow::bail!("{at}: at least one of inet4_range or inet6_range must be set");
            }
            (inet4, inet6)
        } else {
            (None, None)
        };
        // fakeip, local, hosts, mdns and group never dial a server, so they need no
        // address
        let needs_server = match kind {
            Kind::Fakeip
            | Kind::Local
            | Kind::Hosts
            | Kind::Mdns
            | Kind::Group
            | Kind::Dhcp
            | Kind::Resolved => false,
            #[cfg(not(feature = "forkop-client-lite"))]
            Kind::Tailscale => false,
            _ => true,
        };
        if needs_server && server.is_empty() {
            anyhow::bail!("{at}: missing server");
        }
        let detour = map
            .get("detour")
            .and_then(Value::as_str)
            .filter(|tag| !tag.is_empty())
            .map(str::to_string);

        let store = if kind == Kind::Fakeip {
            Some(Arc::new(FakeIpStore::new(inet4, inet6)))
        } else {
            None
        };

        let headers = match map.get("headers") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Object(entries)) => {
                let mut out = Vec::with_capacity(entries.len());
                for (name, value) in entries {
                    let value = value
                        .as_str()
                        .ok_or_else(|| anyhow::anyhow!("{at}.headers.{name}: must be a string"))?;
                    // the h1 transport writes the head by hand, so a CR or LF
                    // in a name or value would inject headers of its own
                    if name.is_empty()
                        || name.contains('\r')
                        || name.contains('\n')
                        || name.contains(':')
                        || value.contains('\r')
                        || value.contains('\n')
                    {
                        anyhow::bail!("{at}.headers.{name}: invalid header name or value");
                    }
                    out.push((name.clone(), value.to_string()));
                }
                out
            }
            Some(_) => anyhow::bail!("{at}.headers: must be an object"),
        };
        let group = match kind {
            Kind::Group => {
                let members = match map.get("servers") {
                    Some(Value::String(tag)) => vec![tag.clone()],
                    Some(Value::Array(list)) => list
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect(),
                    None | Some(Value::Null) => Vec::new(),
                    Some(_) => anyhow::bail!("{at}.servers: must be a string or a list"),
                };
                if members.is_empty() {
                    anyhow::bail!("{at}: servers is required and must not be empty");
                }
                let mode_raw = map.get("mode").and_then(Value::as_str).unwrap_or("");
                let mode = super::group::Mode::parse(mode_raw).ok_or_else(|| {
                    anyhow::anyhow!(
                        "unknown mode: {mode_raw} (expected stable, fastest or parallel)"
                    )
                })?;
                Some(super::group::Group::new(
                    tag.clone(),
                    members,
                    mode,
                    parse_duration(
                        map.get("error_ttl"),
                        Duration::ZERO,
                        &format!("{at}: error_ttl"),
                    )?,
                    parse_duration(
                        map.get("win_ttl"),
                        Duration::ZERO,
                        &format!("{at}: win_ttl"),
                    )?,
                    timeout,
                ))
            }
            _ => None,
        };
        let neighbor_domain = match map.get("neighbor_domain") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::String(entry)) => vec![entry.clone()],
            Some(Value::Array(list)) => list
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect(),
            Some(_) => anyhow::bail!("{at}.neighbor_domain: must be a string or a list"),
        };
        let mdns_interfaces = match map.get("interface") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::String(entry)) => vec![entry.clone()],
            Some(Value::Array(list)) => list
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect(),
            Some(_) => anyhow::bail!("{at}.interface: must be a string or a list"),
        };
        Ok(Self {
            tag,
            kind,
            server,
            port,
            tls,
            path,
            domain_resolver,
            timeout,
            inet4,
            inet6,
            store,
            detour,
            headers,
            hosts,
            group,
            neighbor_domain,
            mdns_interfaces,
            #[cfg(not(feature = "forkop-client-lite"))]
            tailscale_endpoint,
            #[cfg(not(feature = "forkop-client-lite"))]
            tailscale_search_domain,
            doh_h2: Mutex::new(None),
        })
    }

    pub fn is_fakeip(&self) -> bool {
        self.kind == Kind::Fakeip
    }
}

/// How a transport reaches the wire: a detour outbound when the config set
/// `detour`, otherwise a direct dial to the resolved address.
#[derive(Clone, Default)]
pub struct Dialer {
    pub router: Option<Arc<crate::route::Router>>,
}

impl Dialer {
    async fn tcp(&self, cfg: &ServerConfig, addr: SocketAddr) -> io::Result<AnyStream> {
        let Some(router) = &self.router else {
            let tcp = TcpStream::connect(addr).await?;
            let _ = tcp.set_nodelay(true);
            return Ok(Box::new(tcp));
        };
        let target = crate::inbound::Target::Ip(addr);
        match &cfg.detour {
            Some(tag) => {
                router
                    .generation()
                    .scope(async {
                        let index = router.index_of(tag).ok_or_else(|| {
                            io::Error::other(format!("dns: detour {tag:?} not found"))
                        })?;
                        router.connect_index(index, &target).await?.into_plain()
                    })
                    .await
            }
            None => {
                if addr.ip().is_loopback() {
                    let tcp = TcpStream::connect(addr).await?;
                    let _ = tcp.set_nodelay(true);
                    return Ok(Box::new(tcp));
                }
                router.connect(&target).await?.into_plain()
            }
        }
    }

    /// TLS over the dialed stream (the detour may be a proxy outbound, so the
    /// socket is not necessarily a `TcpStream`).
    async fn tls(
        &self,
        cfg: &ServerConfig,
        addr: SocketAddr,
        tls: &TlsOptions,
        alpn: &[&[u8]],
    ) -> io::Result<(AnyStream, Option<Vec<u8>>)> {
        let stream = self.tcp(cfg, addr).await?;
        let connected = tls.connect_stream(stream, alpn).await?;
        let negotiated = connected.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
        Ok((Box::new(connected), negotiated))
    }

    async fn udp(&self, cfg: &ServerConfig, addr: SocketAddr) -> io::Result<UdpSocket> {
        let Some(router) = &self.router else {
            let bind: SocketAddr = if addr.is_ipv4() {
                "0.0.0.0:0".parse().unwrap()
            } else {
                "[::]:0".parse().unwrap()
            };
            let socket = UdpSocket::bind(bind).await?;
            socket.connect(addr).await?;
            return Ok(socket);
        };
        let target = crate::inbound::Target::Ip(addr);
        match &cfg.detour {
            Some(tag) => {
                router
                    .generation()
                    .scope(async {
                        let index = router.index_of(tag).ok_or_else(|| {
                            io::Error::other(format!("dns: detour {tag:?} not found"))
                        })?;
                        router.connect_udp_index(index, &target).await
                    })
                    .await
            }
            None => {
                if addr.ip().is_loopback() {
                    let bind: SocketAddr = if addr.is_ipv4() {
                        "0.0.0.0:0".parse().unwrap()
                    } else {
                        "[::]:0".parse().unwrap()
                    };
                    let sock = UdpSocket::bind(bind).await?;
                    sock.connect(addr).await?;
                    return Ok(sock);
                }
                router
                    .generation()
                    .scope(async {
                        router
                            .connect_udp_index(router.default_index(), &target)
                            .await
                    })
                    .await
            }
        }
    }
}

/// Run one query against a resolved server address.
///
/// Plain udp / tcp / tls go out under a fresh random ID; https / quic / h3
/// send ID 0. The answer must be a reply to the same question (and to the
/// same ID where one was sent), and it comes back with the caller's ID.
pub async fn exchange(
    cfg: &ServerConfig,
    addr: SocketAddr,
    query: &[u8],
    dialer: &Dialer,
) -> io::Result<Vec<u8>> {
    if query.len() < DNS_HEADER_LEN {
        return Err(io::Error::other("dns: short query"));
    }
    let caller_id = [query[0], query[1]];
    let check_id = matches!(cfg.kind, Kind::Udp | Kind::Tcp | Kind::Tls);
    let mut wire = query.to_vec();
    if check_id {
        wire[..2].copy_from_slice(&random_id()?.to_be_bytes());
    }
    let query = wire.as_slice();
    let fut = async {
        match cfg.kind {
            // mdns has no server address: the router runs it before it gets here
            Kind::Mdns => Err(io::Error::other("dns: mdns server has no address")),
            Kind::Udp => {
                let response = exchange_udp(dialer, cfg, addr, query).await?;
                if !is_truncated(&response) {
                    return Ok(response);
                }
                // reference `UDPTransport.Exchange`: a truncated answer is
                // asked again over TCP, within the same timeout
                crate::logging::debug(format_args!(
                    "dns: {:?} response truncated, retrying with tcp",
                    cfg.tag
                ));
                let stream = dialer.tcp(cfg, addr).await?;
                exchange_stream(stream, query).await
            }
            Kind::Tcp => {
                let stream = dialer.tcp(cfg, addr).await?;
                exchange_stream(stream, query).await
            }
            Kind::Tls => {
                let tls = cfg
                    .tls
                    .as_ref()
                    .ok_or_else(|| io::Error::other("dns: tls server without tls options"))?;
                let (stream, _) = dialer.tls(cfg, addr, tls, &[]).await?;
                exchange_stream(stream, query).await
            }
            Kind::Https => exchange_doh(cfg, addr, query, dialer).await,
            #[cfg(not(feature = "forkop-client-lite"))]
            Kind::Quic => exchange_doq(cfg, addr, query, dialer).await,
            #[cfg(not(feature = "forkop-client-lite"))]
            Kind::H3 => exchange_h3(cfg, addr, query, dialer).await,
            Kind::Fakeip
            | Kind::Local
            | Kind::Hosts
            | Kind::Group
            | Kind::Dhcp
            | Kind::Resolved => Err(io::Error::other(
                "dns: this transport answers without reaching the wire",
            )),
            #[cfg(not(feature = "forkop-client-lite"))]
            Kind::Tailscale => Err(io::Error::other(
                "dns: this transport answers without reaching the wire",
            )),
        }
    };
    let mut response = tokio::time::timeout(cfg.timeout, fut)
        .await
        .map_err(|_| io::Error::other(format!("dns: timeout after {:?}", cfg.timeout)))??;
    // udp and tcp/tls already skip strangers; this gates the one-shot streams
    if !response_matches(query, &response, check_id) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "dns: response does not match the query",
        ));
    }
    response[..2].copy_from_slice(&caller_id);
    Ok(response)
}

const DNS_HEADER_LEN: usize = 12;

/// The TC bit of a DNS header.
pub(crate) fn is_truncated(msg: &[u8]) -> bool {
    msg.get(2).is_some_and(|flags| flags & 0x02 != 0)
}

/// A random DNS ID for one upstream query.
pub(crate) fn random_id() -> io::Result<u16> {
    let mut id = [0u8; 2];
    getrandom::fill(&mut id).map_err(|e| io::Error::other(format!("dns: rng: {e}")))?;
    Ok(u16::from_be_bytes(id))
}

/// The first question of a message: wire name, type and class.
fn first_question(msg: &[u8]) -> Option<(&[u8], u16, u16)> {
    if msg.len() < DNS_HEADER_LEN || u16::from_be_bytes([msg[4], msg[5]]) == 0 {
        return None;
    }
    let mut pos = DNS_HEADER_LEN;
    loop {
        let len = *msg.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        // nothing precedes the first name, so a pointer here is bogus
        if len > 63 {
            return None;
        }
        pos += len;
        if pos - DNS_HEADER_LEN > 255 {
            return None;
        }
    }
    let name = msg.get(DNS_HEADER_LEN..pos)?;
    let tail = msg.get(pos..pos + 4)?;
    Some((
        name,
        u16::from_be_bytes([tail[0], tail[1]]),
        u16::from_be_bytes([tail[2], tail[3]]),
    ))
}

/// Whether `response` is a reply to `query`: QR set, the same first question
/// (name compared ASCII case-insensitively, so 0x20 randomisation passes) and,
/// with `check_id`, the same ID.
fn response_matches(query: &[u8], response: &[u8], check_id: bool) -> bool {
    if response.len() < DNS_HEADER_LEN || response[2] & 0x80 == 0 {
        return false;
    }
    if check_id && query.get(..2) != response.get(..2) {
        return false;
    }
    match (first_question(query), first_question(response)) {
        (Some((q_name, q_type, q_class)), Some((r_name, r_type, r_class))) => {
            q_type == r_type && q_class == r_class && q_name.eq_ignore_ascii_case(r_name)
        }
        // a query without a readable question leaves only the ID to compare
        (None, _) => true,
        (Some(_), None) => false,
    }
}

async fn exchange_udp(
    dialer: &Dialer,
    cfg: &ServerConfig,
    addr: SocketAddr,
    query: &[u8],
) -> io::Result<Vec<u8>> {
    let socket = dialer.udp(cfg, addr).await?;
    let send_query = || async {
        match socket.send(query).await {
            Ok(_) => Ok(()),
            Err(e) if e.raw_os_error() == Some(107) || e.raw_os_error() == Some(10057) => {
                socket.send_to(query, addr).await.map(|_| ())
            }
            Err(e) => Err(e),
        }
    };
    send_query().await?;

    let retransmit_interval = Duration::from_millis(1500);
    const MAX_UDP_RETRIES: usize = 2; // 1 initial + 2 retries = 3 attempts total (~4.5s)
    let mut retries = 0;
    // a dropped datagram must not push the next retransmit back
    let mut retransmit_at = tokio::time::Instant::now() + retransmit_interval;
    loop {
        let recv_fut = crate::inbound::udp::recv_in_scratch(&socket, |buf| {
            let n = match socket.try_recv(buf) {
                Err(e) if e.raw_os_error() == Some(107) || e.raw_os_error() == Some(10057) => {
                    socket.try_recv_from(buf).map(|(n, _)| n)
                }
                result => result,
            }?;
            let response = &buf[..n];
            // Validate before allocating. The scratch is shared per worker, so
            // concurrent exchanges only keep their accepted response bytes.
            Ok(response_matches(query, response, true).then(|| response.to_vec()))
        });
        match tokio::time::timeout_at(retransmit_at, recv_fut).await {
            Ok(Ok(Some(response))) => return Ok(response),
            Ok(Ok(None)) => {
                // anyone who knows the port can send here: keep waiting for
                // the reply to this ID and question
                crate::logging::debug(format_args!(
                    "dns: dropped a udp datagram that does not answer the query to {:?}",
                    cfg.tag
                ));
            }
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                retries += 1;
                if retries > MAX_UDP_RETRIES {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "dns: udp exchange timed out after maximum retries",
                    ));
                }
                let _ = send_query().await;
                retransmit_at = tokio::time::Instant::now() + retransmit_interval;
            }
        }
    }
}

async fn exchange_stream(
    mut stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    query: &[u8],
) -> io::Result<Vec<u8>> {
    if query.len() > u16::MAX as usize {
        return Err(io::Error::other("dns: query too large for tcp framing"));
    }
    let mut framed = Vec::with_capacity(2 + query.len());
    framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
    framed.extend_from_slice(query);
    stream.write_all(&framed).await?;
    stream.flush().await?;
    // skip messages that answer something else, as the reference multiplexer
    // drops unknown IDs; the exchange timeout bounds the wait
    loop {
        let mut len = [0u8; 2];
        stream.read_exact(&mut len).await?;
        let len = u16::from_be_bytes(len) as usize;
        let mut resp = vec![0u8; len];
        stream.read_exact(&mut resp).await?;
        if response_matches(query, &resp, true) {
            return Ok(resp);
        }
    }
}

async fn exchange_doh(
    cfg: &ServerConfig,
    addr: SocketAddr,
    query: &[u8],
    dialer: &Dialer,
) -> io::Result<Vec<u8>> {
    // the reference posts these with `Id = 0`, as RFC 8484/9250 allow
    let wire = wire_query(query);
    let query = wire.as_slice();

    // Reuse the pooled h2 connection the way the reference hands requests to
    // its shared http2.Transport (dns/transport/https_transport.go): a full
    // TLS + h2 handshake per query burned the router's CPU and filled
    // TIME_WAIT against one DoH server until nothing resolved at all.
    if let Some(conn) = doh_h2_checkout(cfg, addr) {
        let send = conn.send.clone();
        match doh_h2_exchange_guarded(cfg, conn, send, query).await {
            Ok(body) => return Ok(body),
            Err(e) => {
                crate::logging::debug(format_args!(
                    "dns: DoH h2 connection for {:?} dropped after error: {e}",
                    cfg.tag
                ));
            }
        }
    }

    let tls = cfg
        .tls
        .as_ref()
        .ok_or_else(|| io::Error::other("dns: https server without tls options"))?;
    let (tls, negotiated) = dialer
        .tls(cfg, addr, tls, &[b"h2"])
        .await
        .map_err(|e| io::Error::other(format!("dns: DoH tls: {e}")))?;

    match negotiated.as_deref() {
        Some(b"h2") => {
            let (send, conn) = h2::client::handshake(tls)
                .await
                .map_err(|e| io::Error::other(format!("dns: DoH h2 handshake: {e}")))?;
            let task = tokio::spawn(async move {
                let _ = conn.await;
            });
            let conn = Arc::new(DohH2Conn {
                id: DOH_H2_NEXT.fetch_add(1, Ordering::Relaxed),
                addr,
                send: send.clone(),
                task,
            });
            let send = send
                .ready()
                .await
                .map_err(|e| io::Error::other(format!("dns: DoH h2 ready: {e}")))?;
            // A concurrent first query may have won. Each request keeps its
            // own driver alive even if the pool no longer references it.
            {
                let mut pool = cfg.doh_h2.lock().unwrap_or_else(|e| e.into_inner());
                if pool.as_ref().is_none_or(|conn| conn.addr != addr) {
                    *pool = Some(Arc::clone(&conn));
                }
            }
            doh_h2_exchange_guarded(cfg, conn, send, query).await
        }
        _ => exchange_doh_h1(cfg, tls, query).await,
    }
}

/// One pooled DoH h2 connection: a send handle for new streams plus the
/// driver task that must outlive every stream on it.
struct DohH2Conn {
    id: u64,
    addr: SocketAddr,
    send: h2::client::SendRequest<bytes::Bytes>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for DohH2Conn {
    fn drop(&mut self) {
        self.task.abort();
    }
}

static DOH_H2_NEXT: AtomicU64 = AtomicU64::new(1);

fn doh_h2_checkout(cfg: &ServerConfig, addr: SocketAddr) -> Option<Arc<DohH2Conn>> {
    let pool = cfg.doh_h2.lock().ok()?;
    pool.as_ref().filter(|conn| conn.addr == addr).cloned()
}

fn doh_h2_discard(cfg: &ServerConfig, id: u64) {
    let mut pool = cfg.doh_h2.lock().unwrap_or_else(|e| e.into_inner());
    if pool.as_ref().is_some_and(|conn| conn.id == id) {
        *pool = None;
    }
}

/// A deadline drops the exchange future instead of returning through its error
/// branch. Evict the connection on cancellation too, but never a replacement
/// installed by another query. Successful requests leave the pool reusable.
struct DohH2ExchangeGuard<'a> {
    cfg: &'a ServerConfig,
    conn: Arc<DohH2Conn>,
    completed: bool,
}

impl Drop for DohH2ExchangeGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            doh_h2_discard(self.cfg, self.conn.id);
        }
    }
}

async fn doh_h2_exchange_guarded(
    cfg: &ServerConfig,
    conn: Arc<DohH2Conn>,
    send: h2::client::SendRequest<bytes::Bytes>,
    query: &[u8],
) -> io::Result<Vec<u8>> {
    let mut guard = DohH2ExchangeGuard {
        cfg,
        conn,
        completed: false,
    };
    let result = doh_h2_exchange(cfg, send, query).await;
    guard.completed = result.is_ok();
    result
}

/// One DoH request/response stream over an h2 connection, pooled or fresh.
async fn doh_h2_exchange(
    cfg: &ServerConfig,
    send_request: h2::client::SendRequest<bytes::Bytes>,
    query: &[u8],
) -> io::Result<Vec<u8>> {
    let mut send_request = send_request
        .ready()
        .await
        .map_err(|e| io::Error::other(format!("dns: DoH h2 ready: {e}")))?;
    let authority = doh_authority(cfg);
    let request = doh_request(cfg, &authority, query.len())?;
    let (response, send) = send_request
        .send_request(request, false)
        .map_err(|e| io::Error::other(format!("dns: DoH send: {e}")))?;

    let mut io = H2Io {
        // `shared`: the connection outlives the stream — the pool owns it
        h2: H2Stream::shared(response, send),
    };
    io.write_all(query).await?;
    io.shutdown().await?;
    let mut body = Vec::new();
    io.read_to_end(&mut body).await?;
    if body.is_empty() {
        return Err(io::Error::other("dns: empty DoH response"));
    }
    Ok(body)
}

/// The per-query h2 path: the stream owns the connection and takes the
/// driver down with it on drop. Kept for tests; production goes through the
/// pooled [`doh_h2_exchange`].
#[cfg(test)]
async fn exchange_doh_h2(
    cfg: &ServerConfig,
    stream: AnyStream,
    query: &[u8],
) -> io::Result<Vec<u8>> {
    let authority = doh_authority(cfg);
    let (send_request, connection) = h2::client::handshake(stream)
        .await
        .map_err(|e| io::Error::other(format!("dns: DoH h2 handshake: {e}")))?;
    let conn_task = tokio::spawn(async move {
        let _ = connection.await;
    });
    let mut send_request = send_request
        .ready()
        .await
        .map_err(|e| io::Error::other(format!("dns: DoH h2 ready: {e}")))?;

    let request = doh_request(cfg, &authority, query.len())?;
    let (response, send) = send_request
        .send_request(request, false)
        .map_err(|e| io::Error::other(format!("dns: DoH send: {e}")))?;

    let mut io = H2Io {
        h2: H2Stream::new(response, send, conn_task),
    };
    io.write_all(query).await?;
    io.shutdown().await?;
    let mut body = Vec::new();
    io.read_to_end(&mut body).await?;
    if body.is_empty() {
        return Err(io::Error::other("dns: empty DoH response"));
    }
    Ok(body)
}

async fn exchange_doh_h1(
    cfg: &ServerConfig,
    mut stream: AnyStream,
    query: &[u8],
) -> io::Result<Vec<u8>> {
    let authority = doh_authority(cfg);
    let mut extra = String::new();
    for (name, value) in &cfg.headers {
        if name.eq_ignore_ascii_case("content-type") || name.eq_ignore_ascii_case("accept") {
            continue;
        }
        extra.push_str(name);
        extra.push_str(": ");
        extra.push_str(value);
        extra.push_str("\r\n");
    }
    let head = format!(
        "POST {} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n",
        cfg.path,
        query.len()
    );
    let mut request = head.into_bytes();
    request.extend_from_slice(query);
    stream.write_all(&request).await?;
    stream.flush().await?;

    // Read head, then exactly Content-Length body bytes.
    let mut raw = Vec::with_capacity(1024 + query.len());
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::other("dns: DoH connection closed before head"));
        }
        raw.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_head_end(&raw) {
            break pos;
        }
    };
    let head_text = String::from_utf8_lossy(&raw[..head_end]).to_string();
    let status_line = head_text.split("\r\n").next().unwrap_or("");
    let code = status_line.split_whitespace().nth(1).unwrap_or("");
    if code != "200" {
        return Err(io::Error::other(format!(
            "dns: DoH unexpected status: {status_line}"
        )));
    }
    let mut content_length = None;
    for line in head_text.split("\r\n").skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse::<usize>().ok();
            }
            if name.eq_ignore_ascii_case("transfer-encoding")
                && value.trim().eq_ignore_ascii_case("chunked")
            {
                return Err(io::Error::other(
                    "dns: DoH chunked responses not implemented (h1 fallback)",
                ));
            }
        }
    }
    let len = content_length
        .ok_or_else(|| io::Error::other("dns: DoH response without Content-Length"))?;
    let mut body = raw.split_off(head_end);
    while body.len() < len {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::other("dns: DoH truncated body"));
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(len);
    Ok(body)
}

/// DNS over QUIC (RFC 9250): one query per bidirectional stream, framed with
/// the same two-octet length prefix TCP uses.
#[cfg(not(feature = "forkop-client-lite"))]
async fn exchange_doq(
    cfg: &ServerConfig,
    addr: SocketAddr,
    query: &[u8],
    dialer: &Dialer,
) -> io::Result<Vec<u8>> {
    if query.len() > u16::MAX as usize {
        return Err(io::Error::other("dns: query too large for DoQ framing"));
    }
    // RFC 9250: the DNS ID is 0 on a QUIC stream
    let wire = wire_query(query);
    let query = wire.as_slice();
    let tls = cfg
        .tls
        .as_ref()
        .ok_or_else(|| io::Error::other("dns: quic server without tls options"))?;
    let endpoint = quic_endpoint(cfg, addr, tls, &[b"doq"], dialer).await?;
    let connection = endpoint
        .connect(addr, tls.server_name())
        .map_err(|e| io::Error::other(format!("dns: DoQ connect: {e}")))?
        .await
        .map_err(|e| io::Error::other(format!("dns: DoQ handshake: {e}")))?;
    let (mut send, mut recv) = connection
        .open_bi()
        .await
        .map_err(|e| io::Error::other(format!("dns: DoQ stream: {e}")))?;

    let mut framed = Vec::with_capacity(2 + query.len());
    framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
    framed.extend_from_slice(query);
    send.write_all(&framed).await?;
    send.shutdown().await?;

    let mut len = [0u8; 2];
    recv.read_exact(&mut len)
        .await
        .map_err(|e| io::Error::other(format!("dns: DoQ read: {e}")))?;
    let mut response = vec![0u8; u16::from_be_bytes(len) as usize];
    recv.read_exact(&mut response)
        .await
        .map_err(|e| io::Error::other(format!("dns: DoQ read: {e}")))?;

    // the endpoint owns the socket: dropping it closes the connection, which
    // is what we want after a single query
    drop(connection);
    drop(endpoint);
    Ok(response)
}

/// The DNS ID the reference sends over https / h3 / quic: always 0
/// (`exMessage.Id = 0` in `dns/transport`); [`exchange`] restamps the
/// caller's own ID on the response on the way out.
fn wire_query(query: &[u8]) -> Vec<u8> {
    let mut wire = query.to_vec();
    if wire.len() >= 2 {
        wire[0] = 0;
        wire[1] = 0;
    }
    wire
}

/// DNS over HTTP/3: the same POST DoH sends, carried over QUIC.
#[cfg(not(feature = "forkop-client-lite"))]
async fn exchange_h3(
    cfg: &ServerConfig,
    addr: SocketAddr,
    query: &[u8],
    dialer: &Dialer,
) -> io::Result<Vec<u8>> {
    let wire = wire_query(query);
    let query = wire.as_slice();
    let tls = cfg
        .tls
        .as_ref()
        .ok_or_else(|| io::Error::other("dns: h3 server without tls options"))?;
    let endpoint = quic_endpoint(cfg, addr, tls, &[b"h3"], dialer).await?;
    let connection = endpoint
        .connect(addr, tls.server_name())
        .map_err(|e| io::Error::other(format!("dns: h3 connect: {e}")))?
        .await
        .map_err(|e| io::Error::other(format!("dns: h3 handshake: {e}")))?;
    let (mut h3_connection, mut send_request) =
        h3::client::new(h3_quinn::Connection::new(connection))
            .await
            .map_err(|e| io::Error::other(format!("dns: h3 handshake: {e}")))?;
    let conn_task = tokio::spawn(async move {
        // the h3 connection is driven by this future; it only ends once the
        // connection is gone
        let _ = h3_connection.wait_idle().await;
    });

    let authority = doh_authority(cfg);
    let request = doh_request(cfg, &authority, query.len())?;
    let mut stream = send_request
        .send_request(request)
        .await
        .map_err(|e| io::Error::other(format!("dns: h3 send: {e}")))?;

    // the body goes out before the response head: a DoH server does not
    // answer until the POST body has arrived
    stream
        .send_data(bytes::Bytes::copy_from_slice(query))
        .await
        .map_err(|e| io::Error::other(format!("dns: h3 write: {e}")))?;
    stream
        .finish()
        .await
        .map_err(|e| io::Error::other(format!("dns: h3 finish: {e}")))?;

    let response = stream
        .recv_response()
        .await
        .map_err(|e| io::Error::other(format!("dns: h3 response: {e}")))?;
    if response.status() != http::StatusCode::OK {
        return Err(io::Error::other(format!(
            "dns: h3 unexpected status: {}",
            response.status()
        )));
    }
    let mut body = Vec::new();
    while let Some(chunk) = stream
        .recv_data()
        .await
        .map_err(|e| io::Error::other(format!("dns: h3 read: {e}")))?
    {
        body.extend_from_slice(bytes::Buf::chunk(&chunk));
    }

    conn_task.abort();
    drop(endpoint);
    if body.is_empty() {
        return Err(io::Error::other("dns: empty h3 response"));
    }
    Ok(body)
}

/// A QUIC endpoint over the socket the dialer picked: direct by default, and
/// through `dns.server.detour` when the config named one.
#[cfg(not(feature = "forkop-client-lite"))]
async fn quic_endpoint(
    cfg: &ServerConfig,
    addr: SocketAddr,
    tls: &TlsOptions,
    alpn: &[&[u8]],
    dialer: &Dialer,
) -> io::Result<quinn::Endpoint> {
    let socket = dialer.udp(cfg, addr).await?.into_std()?;
    socket.set_nonblocking(true)?;
    let mut reset = [0u8; 32];
    let _ = crate::util::random_bytes(&mut reset);
    let endpoint_config = quinn::EndpointConfig::new(Arc::new(
        crate::outbound::quic::HmacSha256Wrapper::new(&reset),
    ));
    let mut endpoint = quinn::Endpoint::new(
        endpoint_config,
        None,
        socket,
        quinn::default_runtime()
            .ok_or_else(|| io::Error::other("dns: no async QUIC runtime available"))?,
    )?;
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(tls.quic_config(alpn)?)));
    Ok(endpoint)
}

/// The DoH request head: `dns.headers` are cloned onto the request the way
/// the reference does it, with Content-Type and Accept overwritten after.
fn doh_request(
    cfg: &ServerConfig,
    authority: &str,
    body_len: usize,
) -> io::Result<http::Request<()>> {
    let mut request = http::Request::builder()
        .method("POST")
        .uri(format!("https://{authority}{}", cfg.path));
    for (name, value) in &cfg.headers {
        if name.eq_ignore_ascii_case("content-type") || name.eq_ignore_ascii_case("accept") {
            continue;
        }
        request = request.header(name.as_str(), value.as_str());
    }
    request
        .header("content-type", "application/dns-message")
        .header("accept", "application/dns-message")
        .header("content-length", body_len.to_string())
        .body(())
        .map_err(|e| io::Error::other(format!("dns: DoH request: {e}")))
}

fn doh_authority(cfg: &ServerConfig) -> String {
    let name = cfg
        .tls
        .as_ref()
        .map_or(cfg.server.as_str(), TlsOptions::server_name);
    let host = if name.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{name}]")
    } else {
        name.to_owned()
    };
    // the reference appends the port whenever it is not the scheme default
    if cfg.port == 443 {
        host
    } else {
        format!("{host}:{}", cfg.port)
    }
}

fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

pub fn is_ip_literal(host: &str) -> Option<IpAddr> {
    host.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn udp_reply_does_not_retain_receive_scratch() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = upstream.local_addr().unwrap();
        let cfg = ServerConfig::build(
            &serde_json::json!({"type": "udp", "server": "127.0.0.1"}),
            "dns.servers[0]",
        )
        .unwrap();
        let query =
            crate::dns::codec::build_query(1, "scratch.test", hickory_proto::rr::RecordType::A)
                .unwrap();
        let mut reply = query.clone();
        reply[2] |= 0x80;
        // Verify transport-level framing for a large opaque UDP payload.
        let mut large_reply = reply.clone();
        large_reply.resize(60 * 1024, 0xa5);

        for expected in [reply, large_reply] {
            let reply_to_query = async {
                let mut wire = [0; 512];
                let (n, from) = upstream.recv_from(&mut wire).await.unwrap();
                assert_eq!(&wire[..n], query.as_slice());
                upstream.send_to(&expected, from).await.unwrap();
            };
            let dialer = Dialer::default();
            let (response, ()) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(exchange_udp(&dialer, &cfg, addr, &query), reply_to_query)
            })
            .await
            .unwrap();
            let response = response.unwrap();
            assert_eq!(response, expected);
            assert_eq!(response.capacity(), response.len());
        }
    }

    // Keep a real HTTP/2 connection alive while deliberately withholding its
    // response. Unlike an explicit transport error, deadline cancellation must
    // evict the pool through Drop.
    async fn stalled_doh_pool(cfg: &ServerConfig) -> tokio::task::JoinHandle<()> {
        let (client, server) = tokio::io::duplex(65536);
        let server = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server).await.unwrap();
            let mut held = Vec::new();
            while let Some(Ok((request, respond))) = conn.accept().await {
                held.push((request, respond));
            }
        });
        let (send, conn) = h2::client::handshake(client).await.unwrap();
        *cfg.doh_h2.lock().unwrap() = Some(Arc::new(DohH2Conn {
            id: DOH_H2_NEXT.fetch_add(1, Ordering::Relaxed),
            addr: "127.0.0.1:443".parse().unwrap(),
            send,
            task: tokio::spawn(async move {
                let _ = conn.await;
            }),
        }));
        server
    }

    #[test]
    fn doh_ipv6_brackets_only_the_http_authority() {
        for (raw, expected) in [
            (
                serde_json::json!({"type":"https","server":"2001:db8::53"}),
                "[2001:db8::53]",
            ),
            (
                serde_json::json!({"type":"https","server":"2001:db8::53","server_port":8443,
                "tls":{"server_name":"[2001:db8::53]","disable_sni":true,"verify_server_name":"2001:db8::53"}}),
                "[2001:db8::53]:8443",
            ),
        ] {
            let cfg = ServerConfig::build(&raw, "dns.servers[0]").unwrap();
            assert_eq!(cfg.tls.as_ref().unwrap().server_name(), "2001:db8::53");
            let authority = doh_authority(&cfg);
            assert_eq!(authority, expected);
            let request = doh_request(&cfg, &authority, 32).unwrap();
            assert_eq!(request.uri().authority().unwrap().as_str(), expected);
        }
    }

    #[tokio::test]
    async fn doh_h2_timeout_evicts_stalled_connection() {
        let mut cfg = ServerConfig::build(
            &serde_json::json!({"type":"https", "server":"127.0.0.1"}),
            "dns.servers[0]",
        )
        .unwrap();
        cfg.timeout = Duration::from_millis(100);
        let server = stalled_doh_pool(&cfg).await;
        let query =
            crate::dns::codec::build_query(1, "stalled.test", hickory_proto::rr::RecordType::A)
                .unwrap();
        let error = exchange(
            &cfg,
            "127.0.0.1:443".parse().unwrap(),
            &query,
            &Dialer::default(),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("timeout"), "{error}");
        assert!(cfg.doh_h2.lock().unwrap().is_none());
        server.abort();
    }

    #[tokio::test]
    async fn doh_h2_cancellation_evicts_pool_but_preserves_in_flight_response() {
        tokio::time::timeout(Duration::from_secs(5), check_concurrent_doh_eviction())
            .await
            .expect("concurrent DoH exchange stalled");
    }

    async fn check_concurrent_doh_eviction() {
        let cfg = ServerConfig::build(
            &serde_json::json!({"type":"https", "server":"127.0.0.1"}),
            "dns.servers[0]",
        )
        .unwrap();
        let addr = "127.0.0.1:443".parse().unwrap();
        let (client, server) = tokio::io::duplex(65536);
        let (mut peer, (send, driver)) =
            tokio::try_join!(h2::server::handshake(server), h2::client::handshake(client)).unwrap();
        let conn = Arc::new(DohH2Conn {
            id: DOH_H2_NEXT.fetch_add(1, Ordering::Relaxed),
            addr,
            send,
            task: tokio::spawn(async move {
                let _ = driver.await;
            }),
        });
        let weak = Arc::downgrade(&conn);
        *cfg.doh_h2.lock().unwrap() = Some(conn);
        let start = || {
            let conn = doh_h2_checkout(&cfg, addr).unwrap();
            let send = conn.send.clone();
            Box::pin(doh_h2_exchange_guarded(&cfg, conn, send, b"query"))
        };
        let mut first = start();
        let _held = tokio::select! {
            req = peer.accept() => req.unwrap().unwrap(),
            result = &mut first => panic!("unexpected first result: {result:?}"),
        };
        let mut second = start();
        let (_request, mut respond) = tokio::select! {
            req = peer.accept() => req.unwrap().unwrap(),
            result = &mut second => panic!("unexpected second result: {result:?}"),
        };
        drop(first);
        assert!(doh_h2_checkout(&cfg, addr).is_none());
        let mut body = respond
            .send_response(http::Response::new(()), false)
            .unwrap();
        body.send_data(bytes::Bytes::from_static(b"answer"), true)
            .unwrap();
        tokio::select! {
            result = &mut second => assert_eq!(result.unwrap(), b"answer"),
            _ = peer.accept() => panic!("connection closed before second response"),
        }
        assert!(weak.upgrade().is_none());
    }

    #[tokio::test]
    async fn doh_h2_cancelled_query_preserves_replacement_connection() {
        let cfg = ServerConfig::build(
            &serde_json::json!({"type":"https", "server":"127.0.0.1"}),
            "dns.servers[0]",
        )
        .unwrap();
        let old_server = stalled_doh_pool(&cfg).await;
        let guard = DohH2ExchangeGuard {
            cfg: &cfg,
            conn: doh_h2_checkout(&cfg, "127.0.0.1:443".parse().unwrap()).unwrap(),
            completed: false,
        };
        let new_server = stalled_doh_pool(&cfg).await;
        let new_id = cfg.doh_h2.lock().unwrap().as_ref().unwrap().id;
        drop(guard);
        assert_eq!(cfg.doh_h2.lock().unwrap().as_ref().unwrap().id, new_id);
        old_server.abort();
        new_server.abort();
    }

    #[test]
    fn response_matching_checks_reply_bit_id_and_question() {
        let query =
            crate::dns::codec::build_query(0x0102, "Ex.test", hickory_proto::rr::RecordType::A)
                .unwrap();
        let msg = crate::dns::codec::parse_message(&query).unwrap();
        let reply =
            crate::dns::codec::synth_address(&msg, "192.0.2.1".parse().unwrap(), 60).unwrap();
        assert!(response_matches(&query, &reply, true));
        let end = DNS_HEADER_LEN + 9; // \x02ex\x04test\x00

        let mut upper = reply.clone();
        upper[DNS_HEADER_LEN..end].make_ascii_uppercase();
        assert!(response_matches(&query, &upper, true), "0x20 case");

        let mut other_id = reply.clone();
        other_id[1] ^= 1;
        assert!(!response_matches(&query, &other_id, true));
        assert!(response_matches(&query, &other_id, false), "id not checked");

        // the query itself echoed back is not a reply
        assert!(!response_matches(&query, &query, true));

        let mut no_question = reply.clone();
        no_question[4..6].copy_from_slice(&[0, 0]);
        assert!(!response_matches(&query, &no_question, true));

        let mut pointer = reply.clone();
        pointer[DNS_HEADER_LEN] = 0xc0;
        assert!(!response_matches(&query, &pointer, true));

        assert!(
            !response_matches(&query, &reply[..end + 3], true),
            "cut short"
        );
        assert!(!response_matches(
            &query,
            &reply[..DNS_HEADER_LEN - 1],
            false
        ));
    }

    #[test]
    fn random_ids_are_not_a_counter() {
        let ids: Vec<u16> = (0..16).map(|_| random_id().unwrap()).collect();
        assert!(
            !ids.windows(2).all(|w| w[1] == w[0].wrapping_add(1)),
            "{ids:?}"
        );
    }

    #[test]
    fn prefix_parse_and_contains() {
        let p = IpPrefix::parse("198.18.0.0/15").unwrap();
        assert!(p.contains("198.18.0.1".parse().unwrap()));
        assert!(p.contains("198.19.255.255".parse().unwrap()));
        assert!(!p.contains("198.20.0.1".parse().unwrap()));
        assert!(!p.contains("::1".parse().unwrap()));
    }

    #[test]
    fn fakeip_allocates_sequentially_and_stably() {
        let store = FakeIpStore::new(Some(IpPrefix::parse("198.18.0.0/15").unwrap()), None);
        let a = store.create("b.example", false).unwrap();
        let b = store.create("c.example", false).unwrap();
        assert_eq!(a.to_string(), "198.18.0.2");
        assert_eq!(b.to_string(), "198.18.0.3");
        assert_eq!(store.create("b.example", false).unwrap(), a);
        assert_eq!(store.lookup_domain(a).as_deref(), Some("b.example"));
        assert_eq!(store.lookup_address("c.example", false), Some(b));
        assert!(store.contains(a));
        assert!(!store.contains("198.17.0.1".parse().unwrap()));
    }

    #[test]
    fn reverse_fakeip_lookup_refreshes_lru() {
        for v6 in [false, true] {
            let store = FakeIpStore::new(
                Some(IpPrefix::parse("198.18.0.0/15").unwrap()),
                Some(IpPrefix::parse("fd00::/64").unwrap()),
            );
            let active = store.create("active.example", v6).unwrap();
            for i in 1..FAKEIP_MAP_CAPACITY {
                store.create(&format!("idle-{i}.example"), v6).unwrap();
            }
            assert_eq!(
                store.lookup_domain(active).as_deref(),
                Some("active.example")
            );
            store.create("new.example", v6).unwrap();
            assert_eq!(
                store.lookup_domain(active).as_deref(),
                Some("active.example"),
                "a just-used mapping was evicted"
            );
        }
    }

    #[test]
    fn fakeip_activity_is_identity_checked_and_survives_reload() {
        let prefix = Some(IpPrefix::parse("198.18.0.0/15").unwrap());
        let old = FakeIpStore::new(prefix, None);
        let active = old.create("active.example", false).unwrap();
        for i in 1..FAKEIP_MAP_CAPACITY {
            old.create(&format!("idle-{i}.example"), false).unwrap();
        }
        assert!(!old.touch(active, "different.example"));
        assert!(old.touch(active, "active.example"));
        let reloaded = FakeIpStore::new(prefix, None);
        reloaded.migrate_from(&old);
        reloaded.create("new.example", false).unwrap();
        assert_eq!(
            reloaded.lookup_domain(active).as_deref(),
            Some("active.example")
        );
        let wrapped = FakeIpStore::new(Some(IpPrefix::parse("10.0.0.0/30").unwrap()), None);
        let first = wrapped.create("old.example", false).unwrap();
        for i in 0..8 {
            wrapped.create(&format!("wrap-{i}.example"), false).unwrap();
        }
        assert!(!wrapped.touch(first, "old.example"));
    }

    #[test]
    fn fakeip_preserves_recency_when_persistent_cache_is_reattached() {
        use crate::cache_file::{CacheFile, CacheFileOptions};

        let make_store = || {
            let store = FakeIpStore::new(
                Some(IpPrefix::parse("198.18.0.0/15").unwrap()),
                Some(IpPrefix::parse("fd00::/64").unwrap()),
            );
            {
                let mut state = store.state.lock().unwrap();
                state.domain_to_v4.resize(2.try_into().unwrap());
                state.domain_to_v6.resize(2.try_into().unwrap());
            }
            store
        };
        let file = format!("xrust-fakeip-recency-{}.db", std::process::id());
        let path = std::env::temp_dir().join(file);
        let cache = Arc::new(Mutex::new(
            CacheFile::open(CacheFileOptions {
                enabled: true,
                store_fakeip: true,
                path: path.to_string_lossy().into_owned(),
                flush_interval: Duration::from_secs(3600),
                ..Default::default()
            })
            .unwrap()
            .unwrap(),
        ));
        let old = make_store();
        old.attach_cache(Some(cache.clone()));
        let active = [false, true].map(|v6| {
            let ip = old.create("a-active.test", v6).unwrap();
            old.create("z-idle.test", v6).unwrap();
            assert!(old.touch(ip, "a-active.test"));
            ip
        });

        let reloaded = make_store();
        reloaded.migrate_from(&old);
        reloaded.attach_cache(Some(cache));
        for ip in active {
            reloaded.create("new.test", ip.is_ipv6()).unwrap();
            assert_eq!(reloaded.lookup_domain(ip).as_deref(), Some("a-active.test"));
            assert_eq!(reloaded.lookup_address("z-idle.test", ip.is_ipv6()), None);
        }
    }

    #[test]
    fn fakeip_reload_preserves_updates_during_handoff() {
        use crate::cache_file::{CacheFile, CacheFileOptions};
        use crate::dns::DnsService;

        let root = serde_json::json!({
            "dns": {"servers": [{
                "type": "fakeip", "tag": "fakeip",
                "inet4_range": "198.18.0.0/15", "inet6_range": "fd00::/64"
            }]}
        });
        let path =
            std::env::temp_dir().join(format!("xrust-fakeip-handoff-{}.db", std::process::id()));
        let cache = Arc::new(Mutex::new(
            CacheFile::open(CacheFileOptions {
                enabled: true,
                store_fakeip: true,
                path: path.to_string_lossy().into_owned(),
                flush_interval: Duration::from_secs(3600),
                ..Default::default()
            })
            .unwrap()
            .unwrap(),
        ));
        let old = DnsService::build(&root).unwrap().unwrap();
        let old_store = old.server("fakeip").unwrap().store.clone().unwrap();
        {
            let mut state = old_store.state.lock().unwrap();
            state.domain_to_v4.resize(2.try_into().unwrap());
            state.domain_to_v6.resize(2.try_into().unwrap());
        }
        old.attach_cache(Some(cache.clone()));
        let active = [false, true].map(|v6| {
            let address = old_store.create("a-active.test", v6).unwrap();
            old_store.create("b-idle.test", v6).unwrap();
            address
        });

        let reloaded = DnsService::build_with_rule_sets(&root, None, Some(&old))
            .unwrap()
            .unwrap();
        reloaded.migrate_from(&old);
        // Requests can still use the old DNS service while the new router
        // is being applied and before cache attachment and DNS publication.
        let new_addresses = active.map(|ip| {
            assert!(old_store.touch(ip, "a-active.test"));
            old_store.create("c-new.test", ip.is_ipv6()).unwrap()
        });
        reloaded.attach_cache(Some(cache.clone()));
        let new_store = reloaded.server("fakeip").unwrap().store.clone().unwrap();
        for (ip, newer) in active.into_iter().zip(new_addresses) {
            assert_eq!(new_store.lookup_address("b-idle.test", ip.is_ipv6()), None);
            assert_eq!(
                new_store.lookup_domain(ip).as_deref(),
                Some("a-active.test")
            );
            assert_eq!(
                new_store.lookup_domain(newer).as_deref(),
                Some("c-new.test")
            );
            assert_eq!(
                cache.lock().unwrap().get("fakeip_address", &ip_bytes(ip)),
                Some(b"a-active.test".to_vec())
            );
        }

        // A request already holding the previous store can also complete
        // after publication, so it must update the current LRU.
        let late = old_store.create("d-late.test", false).unwrap();
        assert!(new_store.touch(late, "d-late.test"));
    }

    #[test]
    fn fakeip_candidate_leaves_disk_untouched_until_cache_attachment() {
        use crate::cache_file::{CacheFile, CacheFileOptions};
        use crate::dns::DnsService;

        let config = serde_json::json!({"dns": {"servers": [
            {"type": "local", "tag": "local"},
            {"type": "fakeip", "tag": "old", "inet4_range": "198.18.0.0/24"}
        ]}});
        let path = std::env::temp_dir().join(format!(
            "xrust-fakeip-layout-candidate-{}.db",
            std::process::id()
        ));
        let cache = Arc::new(Mutex::new(
            CacheFile::open(CacheFileOptions {
                enabled: true,
                store_fakeip: true,
                path: path.to_string_lossy().into_owned(),
                flush_interval: Duration::from_secs(3600),
                ..Default::default()
            })
            .unwrap()
            .unwrap(),
        ));
        let old = DnsService::build(&config).unwrap().unwrap();
        old.attach_cache(Some(cache.clone()));
        let old_store = old.server("old").unwrap().store.clone().unwrap();

        let mut candidate = config;
        candidate["dns"]["servers"][1]["tag"] = serde_json::json!("renamed");
        candidate["dns"]["servers"].as_array_mut().unwrap().push(
            serde_json::json!({"type": "fakeip", "tag": "new", "inet4_range": "198.19.0.0/24"}),
        );
        let next = DnsService::build_with_rule_sets(&candidate, None, Some(&old))
            .unwrap()
            .unwrap();
        let next_store = next.server("renamed").unwrap().store.clone().unwrap();
        assert!(Arc::ptr_eq(&old_store, &next_store));
        let buckets = FakeIpBuckets::scoped(old_store.v4, old_store.v6);
        let ip = old_store.create("in-flight.example", false).unwrap();
        let address = ip_bytes(ip);
        {
            let file = cache.lock().unwrap();
            assert!(file.raw_keys(&buckets.address).is_empty());
            assert_eq!(
                file.get(FAKEIP_ADDRESS_BUCKET, &address).as_deref(),
                Some(b"in-flight.example".as_slice())
            );
        }

        next.attach_cache(Some(cache.clone()));
        assert_eq!(
            cache
                .lock()
                .unwrap()
                .get(&buckets.address, &address)
                .as_deref(),
            Some(b"in-flight.example".as_slice())
        );
        let late = old_store.create("late.example", false).unwrap();
        assert_eq!(
            next_store.lookup_domain(late).as_deref(),
            Some("late.example")
        );
        let file = cache.lock().unwrap();
        let late_address = ip_bytes(late);
        assert_eq!(
            file.get(&buckets.address, &late_address).as_deref(),
            Some(b"late.example".as_slice())
        );
        assert!(file.get(FAKEIP_ADDRESS_BUCKET, &late_address).is_none());
    }

    #[test]
    fn an_mdns_server_needs_no_address_and_takes_an_interface_list() {
        let cfg = ServerConfig::build(
            &serde_json::json!({"type": "mdns", "tag": "m", "interface": "eth0"}),
            "dns.servers[0]",
        )
        .expect("mdns server");
        assert_eq!(cfg.kind, Kind::Mdns);
        assert_eq!(cfg.mdns_interfaces, vec!["eth0".to_string()]);
        let list = ServerConfig::build(
            &serde_json::json!({"type": "mdns", "tag": "m", "interface": ["eth0", "eth1"]}),
            "dns.servers[0]",
        )
        .expect("mdns server with a list");
        assert_eq!(list.mdns_interfaces.len(), 2);
        // and no interface at all means every one of them
        let all = ServerConfig::build(&serde_json::json!({"type": "mdns"}), "dns.servers[0]")
            .expect("mdns server with no interface");
        assert!(all.mdns_interfaces.is_empty());
    }

    #[test]
    fn fakeip_wrap_around() {
        let store = FakeIpStore::new(Some(IpPrefix::parse("10.0.0.0/30").unwrap()), None);
        // /30: usable base+2 .. broadcast-1 → only 10.0.0.2
        let a = store.create("one", false).unwrap();
        assert_eq!(a.to_string(), "10.0.0.2");
        // next allocation wraps back to base+2 but domain map keeps stability
        let b = store.create("two", false).unwrap();
        assert_eq!(b.to_string(), "10.0.0.2");
    }
    #[tokio::test]
    async fn doh_h2_sends_content_length() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut conn = h2::server::handshake(tcp).await.expect("server handshake");
            let mut seen = None;
            let mut readers = Vec::new();
            while let Some(res) = std::future::poll_fn(|cx| conn.poll_accept(cx)).await {
                let Ok((req, mut respond)) = res else { break };
                seen = Some((req.uri().path().to_string(), req.headers().clone()));
                readers.push(tokio::spawn(async move {
                    let mut body = Vec::new();
                    let mut stream = req.into_body();
                    while let Some(Ok(chunk)) = stream.data().await {
                        let _ = stream.flow_control().release_capacity(chunk.len());
                        body.extend_from_slice(&chunk);
                    }
                    let resp = http::Response::builder().status(200).body(()).unwrap();
                    if let Ok(mut send) = respond.send_response(resp, false) {
                        let _ = send.send_data(vec![0x01u8; 8].into(), true);
                    }
                    body
                }));
            }
            let mut bodies = Vec::new();
            for reader in readers {
                if let Ok(body) = reader.await {
                    bodies.push(body);
                }
            }
            (seen, bodies)
        });

        let cfg = ServerConfig::build(
            &serde_json::json!({
                "type": "https",
                "tag": "d",
                "server": "127.0.0.1",
                "server_port": 443,
                "path": "/dns-query",
                "tls": {"enabled": true, "server_name": "example.test"}
            }),
            "dns.servers[0]",
        )
        .expect("server cfg");
        let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let stream: AnyStream = Box::new(tcp);
        let query = crate::dns::codec::build_query(
            0x1111,
            "www.google.com",
            hickory_proto::rr::RecordType::A,
        )
        .expect("query");
        let wire = wire_query(&query);
        let answer = tokio::time::timeout(
            Duration::from_secs(10),
            exchange_doh_h2(&cfg, stream, &wire),
        )
        .await
        .expect("doh exchange timed out")
        .expect("doh exchange");
        assert!(!answer.is_empty());

        let (seen, bodies) = server.await.expect("server task");
        let (path, headers) = seen.expect("one request");
        assert_eq!(path, "/dns-query");
        assert_eq!(
            headers.get("content-type").map(|v| v.to_str().unwrap()),
            Some("application/dns-message")
        );
        assert_eq!(
            headers.get("accept").map(|v| v.to_str().unwrap()),
            Some("application/dns-message")
        );
        assert_eq!(bodies.len(), 1);
        let declared: usize = headers
            .get("content-length")
            .expect("content-length")
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(declared, bodies[0].len());
    }
}
