//! DNS service: `dns` section runtime — server transports, rule walk,
//! response cache, fakeip pools and hostname resolution for outbounds.
//!
//! Absent `dns` section = system mode (`resolve` falls back to the OS
//! resolver through [`connect_tcp`]).

mod cache;
pub mod codec;
pub mod group;
pub mod mdns;
mod rules;
pub mod transport;

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock, Weak};
use std::time::{Duration, Instant};

use hickory_proto::rr::{RData, RecordType};
use serde_json::Value;

pub(crate) use rules::configuration_identity;
pub use rules::{Action, QueryMeta, RejectMethod, Rule, WalkOptions};
pub use transport::{FakeIpStore, Kind, ServerConfig};

use cache::{Cache, CacheHit, CacheKey};
use codec::QueryInfo;

const DEFAULT_CACHE_CAPACITY: usize = 1024;
const DEFAULT_OPTIMISTIC_TIMEOUT: Duration = Duration::from_secs(3 * 24 * 3600);
/// `dns.reverse_mapping` cache, same size as the reference's LRU.
const REVERSE_CAPACITY: usize = 1024;
/// Address resolution probes both families unless the strategy says otherwise.
const RESOLVE_TIMEOUT_GUARD: Duration = Duration::from_secs(10);
/// The reference's `mdnsTimeout`: an mDNS answer is either already on the LAN
/// or it is not coming.
const MDNS_TIMEOUT: Duration = Duration::from_secs(1);
const SERVER_ADDR_TTL: Duration = Duration::from_secs(60);
type ServerAddrKey = (String, String);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strategy {
    AsIs,
    PreferIPv4,
    PreferIPv6,
    IPv4Only,
    IPv6Only,
}

impl Strategy {
    pub(crate) fn parse(raw: &str) -> anyhow::Result<Self> {
        match raw {
            "" => Ok(Self::AsIs),
            "prefer_ipv4" => Ok(Self::PreferIPv4),
            "prefer_ipv6" => Ok(Self::PreferIPv6),
            "ipv4_only" => Ok(Self::IPv4Only),
            "ipv6_only" => Ok(Self::IPv6Only),
            other => anyhow::bail!("dns.strategy: unknown value {other:?}"),
        }
    }

    fn query_types(self) -> &'static [RecordType] {
        match self {
            Self::IPv4Only => &[RecordType::A],
            Self::IPv6Only => &[RecordType::AAAA],
            _ => &[RecordType::A, RecordType::AAAA],
        }
    }
}

/// The result of one upstream exchange, shared by every query for the same
/// name that arrived while it ran.
type Flight = tokio::sync::OnceCell<Result<Arc<[u8]>, (std::io::ErrorKind, String)>>;

pub struct DnsService {
    // Resolver tags are not identities: a reload can change the server behind
    // the same tag. Keep answer/bootstrap caches only for unchanged DNS policy.
    cache_identity: Option<[u8; 32]>,
    servers: HashMap<String, Arc<ServerConfig>>,
    rules: Vec<Rule>,
    final_tag: String,
    strategy: Strategy,
    disable_cache: bool,
    disable_expire: bool,
    optimistic_timeout: Option<Duration>,
    cache: RwLock<Cache>,
    /// One shared exchange per name that is being looked up right now: every
    /// query that arrives meanwhile takes its result, error included. The
    /// value is a `Weak` so a finished query stops keeping anything alive —
    /// dead entries are purged on the next insert (the key itself owns an
    /// `Arc<str>`).
    inflight: std::sync::Mutex<HashMap<CacheKey, Weak<Flight>>>,
    refreshing: std::sync::Mutex<HashSet<CacheKey>>,
    /// Positive transport-address cache; ports are applied by each caller.
    server_addrs: std::sync::Mutex<HashMap<ServerAddrKey, (IpAddr, Instant)>>,
    /// Only concurrent lookups for the same resolver/host wait on each other.
    server_addr_inflight: std::sync::Mutex<HashMap<ServerAddrKey, Weak<tokio::sync::Mutex<()>>>>,
    /// Installed after the router exists, so `detour` can dial through it.
    router: RwLock<Option<Arc<crate::route::Router>>>,
    /// `dns.reverse_mapping`: ip → domain learned from A/AAAA answers, present
    /// only when the option is on (the reference leaves its LRU nil).
    reverse: Option<RwLock<lru::LruCache<IpAddr, ReverseEntry>>>,
    /// `dns.client_subnet`: the EDNS0 client subnet every upstream query
    /// carries, already masked, with its prefix length.
    client_subnet: Option<(IpAddr, u8)>,
}

/// One learned `ip → domain` binding and when it stops being valid.
#[derive(Debug, Clone)]
struct ReverseEntry {
    domain: String,
    expires: Instant,
}

impl DnsService {
    /// The transport dialer, carrying the router once the instance is up.
    fn dialer(&self) -> transport::Dialer {
        transport::Dialer {
            router: self.router.read().ok().and_then(|router| router.clone()),
        }
    }

    /// `dns.server.detour` needs the outbounds; the instance wires them in.
    pub fn set_router(&self, router: Arc<crate::route::Router>) {
        if let Ok(mut current) = self.router.write() {
            *current = Some(router);
        }
    }

    /// Build from the root document; `Ok(None)` when there is no `dns` section.
    pub fn build(root: &Value) -> anyhow::Result<Option<Arc<Self>>> {
        Self::build_with_rule_sets(root, None, None)
    }

    pub(crate) fn build_with_rule_sets(
        root: &Value,
        shared: Option<&crate::route::rule_set::RuleSetRegistry>,
        previous: Option<&Self>,
    ) -> anyhow::Result<Option<Arc<Self>>> {
        let Some(dns) = root.get("dns") else {
            return Ok(None);
        };
        let map = dns
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("dns: must be a JSON object"))?;

        let mut servers: HashMap<String, Arc<ServerConfig>> = HashMap::new();
        let mut order: Vec<String> = Vec::new();
        let empty = Vec::new();
        let server_configs = map
            .get("servers")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default();
        core_config::validate::check_fakeip_ranges(server_configs).map_err(anyhow::Error::msg)?;
        for (i, obj) in server_configs.iter().enumerate() {
            let mut cfg = ServerConfig::build(obj, &format!("dns.servers[{i}]"))?;
            if cfg.tag.is_empty() {
                anyhow::bail!("dns.servers[{i}]: missing tag");
            }
            if servers.contains_key(&cfg.tag) {
                anyhow::bail!("dns.servers[{i}]: duplicate tag {:?}", cfg.tag);
            }
            // Both generations may serve requests across the router's async
            // handoff. Keep one live set of mappings, cursors and LRU state
            // for an unchanged pool, including when its tag was renamed.
            if let Some(store) = &cfg.store
                && let Some(old_store) = previous
                    .into_iter()
                    .flat_map(|dns| dns.servers.values())
                    .filter_map(|server| server.store.as_ref())
                    .find(|old_store| store.prefixes() == old_store.prefixes())
            {
                cfg.store = Some(Arc::clone(old_store));
            }
            order.push(cfg.tag.clone());
            servers.insert(cfg.tag.clone(), Arc::new(cfg));
        }
        start_dns_groups(&servers, &order)?;

        let mut rules = Vec::new();
        // dns rules consult the same rule sets as the route rules
        let empty_route = serde_json::Map::new();
        let route = root
            .get("route")
            .and_then(Value::as_object)
            .unwrap_or(&empty_route);
        let owned = if shared.is_none() {
            Some(crate::route::build_rule_sets(
                route,
                &crate::http_client::Registry::from_config(root)?,
            )?)
        } else {
            None
        };
        let rule_sets = shared.or(owned.as_ref()).expect("DNS rule-set registry");
        for (i, obj) in map
            .get("rules")
            .and_then(Value::as_array)
            .unwrap_or(&empty)
            .iter()
            .enumerate()
        {
            let at = format!("dns.rules[{i}]");
            rules.push(Rule::build_with_rule_sets(obj, &at, rule_sets)?);
        }

        let final_tag = match map.get("final").and_then(Value::as_str) {
            Some(tag) => {
                if !servers.contains_key(tag) {
                    anyhow::bail!("dns.final: unknown dns server {tag:?}");
                }
                tag.to_string()
            }
            None => order
                .first()
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("dns: servers must not be empty"))?,
        };

        let strategy = Strategy::parse(
            map.get("strategy")
                .and_then(Value::as_str)
                .unwrap_or_default(),
        )?;
        let disable_cache = map
            .get("disable_cache")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let disable_expire = map
            .get("disable_expire")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if map.get("independent_cache").and_then(Value::as_bool) == Some(true) {
            crate::logging::warn(format_args!(
                "dns.independent_cache is deprecated (ignored)"
            ));
        }

        let optimistic_timeout = match map.get("optimistic") {
            None | Some(Value::Null) => None,
            Some(Value::Bool(b)) => {
                if *b {
                    Some(DEFAULT_OPTIMISTIC_TIMEOUT)
                } else {
                    None
                }
            }
            Some(obj @ Value::Object(_)) => {
                let enabled = obj.get("enabled").and_then(Value::as_bool).unwrap_or(false);
                if !enabled {
                    None
                } else {
                    let timeout = crate::outbound::urltest::parse_duration(
                        obj.get("timeout"),
                        DEFAULT_OPTIMISTIC_TIMEOUT,
                        "dns.optimistic.timeout",
                    )?;
                    Some(timeout)
                }
            }
            Some(_) => anyhow::bail!("dns.optimistic: must be a bool or object"),
        };
        if optimistic_timeout.is_some() && disable_cache {
            anyhow::bail!("`optimistic` is conflict with `disable_cache`");
        }
        if optimistic_timeout.is_some() && disable_expire {
            anyhow::bail!("`optimistic` is conflict with `disable_expire`");
        }

        let cache_capacity = map
            .get("cache_capacity")
            .and_then(Value::as_u64)
            .map(|c| c as usize)
            .unwrap_or(DEFAULT_CACHE_CAPACITY)
            .max(1024);

        // reference `dns.reverse_mapping`: an off option keeps the LRU nil
        let reverse_mapping = map.get("reverse_mapping").and_then(Value::as_bool) == Some(true);
        let client_subnet = parse_client_subnet(map.get("client_subnet"))?;

        if let Some(owned) = &owned {
            owned.publish_local_cache();
        }
        Ok(Some(Arc::new(Self {
            cache_identity: configuration_identity(root, rule_sets),
            servers,
            rules,
            final_tag,
            strategy,
            disable_cache,
            disable_expire,
            optimistic_timeout,
            cache: RwLock::new(Cache::new(cache_capacity)),
            inflight: std::sync::Mutex::new(HashMap::new()),
            refreshing: std::sync::Mutex::new(HashSet::new()),
            server_addrs: std::sync::Mutex::new(HashMap::new()),
            server_addr_inflight: std::sync::Mutex::new(HashMap::new()),
            router: RwLock::new(None),
            reverse: reverse_mapping
                .then(|| RwLock::new(cache::growing_lru(REVERSE_CAPACITY.try_into().unwrap()))),
            client_subnet,
        })))
    }

    /// Migrate active cache, server addresses, reverse mappings, and fakeip pools from an earlier DNS service.
    pub fn migrate_from(&self, old: &DnsService) {
        let now = Instant::now();
        let same_policy =
            self.cache_identity.is_some() && self.cache_identity == old.cache_identity;
        if same_policy
            && let (Ok(old_cache), Ok(mut new_cache)) = (old.cache.read(), self.cache.write())
        {
            old_cache.copy_valid_into(&mut new_cache, now);
        }
        if same_policy
            && let (Ok(old_addrs), Ok(mut new_addrs)) =
                (old.server_addrs.lock(), self.server_addrs.lock())
        {
            for (k, (addr, valid_until)) in old_addrs.iter() {
                if valid_until.elapsed() < SERVER_ADDR_TTL {
                    new_addrs.insert(k.clone(), (*addr, *valid_until));
                }
            }
        }
        if let (Some(old_rev_lock), Some(new_rev_lock)) = (&old.reverse, &self.reverse)
            && let (Ok(old_rev), Ok(mut new_rev)) = (old_rev_lock.read(), new_rev_lock.write())
        {
            for (ip, entry) in old_rev.iter().rev() {
                if entry.expires > now {
                    new_rev.put(*ip, entry.clone());
                }
            }
        }
        for (tag, new_server) in &self.servers {
            if let Some(old_server) = old.servers.get(tag)
                && let (Some(new_store), Some(old_store)) = (&new_server.store, &old_server.store)
                && !Arc::ptr_eq(new_store, old_store)
            {
                new_store.migrate_from(old_store);
            }
        }
    }

    pub fn strategy(&self) -> Strategy {
        self.strategy
    }

    /// One configured server by tag, with the runtime state it owns (a group's
    /// record tables, a fakeip pool).
    pub fn server(&self, tag: &str) -> Option<Arc<ServerConfig>> {
        self.servers.get(tag).cloned()
    }

    /// All fakeip stores (for reverse lookups from routing/sniffing later).
    pub fn fakeip_stores(&self) -> Vec<Arc<FakeIpStore>> {
        self.servers
            .values()
            .filter_map(|s| s.store.clone())
            .collect()
    }

    /// Reverse fakeip lookup: fake address → original domain.
    pub fn fakeip_domain(&self, ip: IpAddr) -> Option<String> {
        self.servers
            .values()
            .find_map(|s| s.store.as_ref().and_then(|f| f.lookup_domain(ip)))
    }

    pub(crate) fn touch_fakeip(&self, ip: IpAddr, domain: &str) -> bool {
        self.servers.values().any(|server| {
            server
                .store
                .as_ref()
                .is_some_and(|store| store.touch(ip, domain))
        })
    }

    pub fn is_fakeip(&self, ip: IpAddr) -> bool {
        self.servers
            .values()
            .any(|s| s.store.as_ref().is_some_and(|store| store.contains(ip)))
    }

    pub fn attach_cache(&self, cache: Option<crate::cache_file::SharedCacheFile>) {
        let stores = self
            .servers
            .values()
            .filter_map(|server| server.store.as_ref().map(|store| (server, store)));
        let multiple = stores.clone().nth(1).is_some();
        for (server, store) in stores {
            store.attach_cache_layout(cache.clone(), multiple, Some((server.inet4, server.inet6)));
        }
    }

    /// Old queries can finish using their in-memory pool. Only pools that
    /// still belong to the accepted configuration may update the cache.
    pub(crate) fn retire_fakeip_caches(&self, next: Option<&Self>) {
        for store in self
            .servers
            .values()
            .filter_map(|server| server.store.as_ref())
        {
            let retained = next.is_some_and(|dns| {
                dns.servers
                    .values()
                    .filter_map(|server| server.store.as_ref())
                    .any(|candidate| Arc::ptr_eq(store, candidate))
            });
            if !retained {
                store.attach_cache(None);
            }
        }
    }

    /// `dns.reverse_mapping` on: every A/AAAA answer becomes `ip → domain`
    /// for its TTL, so a connection that dials that IP can still match
    /// domain rules. FakeIP answers are skipped — they have their own map.
    fn record_reverse(&self, raw: &[u8], from_fakeip: bool) {
        let Some(reverse) = &self.reverse else {
            return;
        };
        if from_fakeip {
            return;
        }
        let Ok(message) = codec::parse_message(raw) else {
            return;
        };
        if message.answers.is_empty() {
            return;
        }
        let now = Instant::now();
        let Ok(mut map) = reverse.write() else {
            return;
        };
        for answer in &message.answers {
            let ip = match &answer.data {
                RData::A(a) => IpAddr::V4(a.0),
                RData::AAAA(aaaa) => IpAddr::V6(aaaa.0),
                _ => continue,
            };
            map.put(
                ip,
                ReverseEntry {
                    domain: codec::normalize_name(&answer.name.to_string()),
                    expires: now + Duration::from_secs(answer.ttl as u64),
                },
            );
        }
    }

    /// Reference `LookupReverseMapping`: the domain an IP was last answered
    /// under, while that answer's TTL still holds.
    pub fn reverse_domain(&self, ip: IpAddr) -> Option<String> {
        let mut map = self.reverse.as_ref()?.write().ok()?;
        let entry = map.get(&ip)?;
        if entry.expires <= Instant::now() {
            map.pop(&ip);
            return None;
        }
        Some(entry.domain.clone())
    }

    /// Run the rule walk and produce the raw response for `query`.
    ///
    /// `allow_fakeip` is false for address lookups (outbound server
    /// resolution) — fakeip routes are skipped, as in sing-box.
    pub async fn exchange(
        self: &Arc<Self>,
        meta: &QueryMeta,
        query: &[u8],
        allow_fakeip: bool,
    ) -> std::io::Result<Vec<u8>> {
        self.exchange_inner(meta, query, allow_fakeip, false).await
    }

    async fn exchange_inner(
        self: &Arc<Self>,
        meta: &QueryMeta,
        query: &[u8],
        allow_fakeip: bool,
        skip_cache_read: bool,
    ) -> std::io::Result<Vec<u8>> {
        let (query_msg, info) = codec::parse_query(query)?;
        let mut opts = WalkOptions::default();
        let mut target: Option<Arc<ServerConfig>> = None;
        let mut evaluated: Option<(Vec<u8>, bool)> = None;
        let mut answer_ips = Vec::new();
        for rule in &self.rules {
            if !rule.matches_stage(
                meta,
                &info,
                evaluated.as_ref().map(|_| answer_ips.as_slice()),
            ) {
                continue;
            }
            match &rule.action {
                Action::RouteOptions {
                    rewrite_ttl,
                    disable_cache,
                } => {
                    if let Some(ttl) = rewrite_ttl {
                        opts.rewrite_ttl = Some(*ttl);
                    }
                    if *disable_cache {
                        opts.disable_cache = true;
                    }
                }
                Action::Route {
                    server,
                    rewrite_ttl,
                    disable_cache,
                } => {
                    // an empty server is the reference default: dns.final
                    let tag = if server.is_empty() {
                        self.final_tag.as_str()
                    } else {
                        server.as_str()
                    };
                    let Some(cfg) = self.servers.get(tag) else {
                        crate::logging::warn(format_args!("dns: transport not found: {tag}"));
                        continue;
                    };
                    if cfg.is_fakeip() && !allow_fakeip {
                        continue;
                    }
                    if let Some(ttl) = rewrite_ttl {
                        opts.rewrite_ttl = Some(*ttl);
                    }
                    if *disable_cache || cfg.is_fakeip() {
                        opts.disable_cache = true;
                    }
                    target = Some(Arc::clone(cfg));
                    break;
                }
                Action::Reject => {
                    return match rule.reject_method {
                        RejectMethod::Refused => {
                            codec::refused_response(&query_msg).map_err(std::io::Error::other)
                        }
                        RejectMethod::Drop => Err(std::io::Error::new(
                            std::io::ErrorKind::ConnectionReset,
                            "dns: query dropped by rule",
                        )),
                    };
                }
                Action::Predefined(predefined) => {
                    let raw = codec::predefined_response(&query_msg, predefined)
                        .map_err(std::io::Error::other)?;
                    // a rule answer has no transport behind it, and the
                    // reference records those as well
                    self.record_reverse(&raw, false);
                    return Ok(raw);
                }
                Action::Evaluate {
                    server,
                    rewrite_ttl,
                    disable_cache,
                } => {
                    let tag = if server.is_empty() {
                        &self.final_tag
                    } else {
                        server
                    };
                    let cfg = self.servers.get(tag).ok_or_else(|| {
                        std::io::Error::other(format!("dns: evaluate server missing: {tag}"))
                    })?;
                    if cfg.is_fakeip() && !allow_fakeip {
                        continue;
                    }
                    let mut eval_opts = opts.clone();
                    if rewrite_ttl.is_some() {
                        eval_opts.rewrite_ttl = *rewrite_ttl;
                    }
                    eval_opts.disable_cache |= *disable_cache;
                    let ttl = eval_opts.rewrite_ttl;
                    let raw = self
                        .exchange_target(
                            Some(meta),
                            query,
                            allow_fakeip,
                            skip_cache_read,
                            Arc::clone(cfg),
                            eval_opts,
                        )
                        .await?;
                    let raw = match ttl {
                        Some(ttl) => codec::rewrite_ttl(&raw, ttl)?,
                        None => raw,
                    };
                    answer_ips = codec::answer_ips(&raw)?;
                    evaluated = Some((raw, cfg.is_fakeip()));
                }
                Action::Respond => {
                    if let Some((raw, fakeip)) = &evaluated {
                        self.record_reverse(raw, *fakeip);
                        return codec::set_id(raw, info.id);
                    }
                    return Err(std::io::Error::other(
                        "dns: respond without evaluated response",
                    ));
                }
            }
        }
        let target = match target {
            Some(cfg) => cfg,
            None => Arc::clone(
                self.servers
                    .get(&self.final_tag)
                    .ok_or_else(|| std::io::Error::other("dns: final server missing"))?,
            ),
        };
        let fakeip = target.is_fakeip();
        let raw = self
            .exchange_target(
                Some(meta),
                query,
                allow_fakeip,
                skip_cache_read,
                target,
                opts,
            )
            .await?;
        self.record_reverse(&raw, fakeip);
        Ok(raw)
    }

    async fn exchange_target(
        self: &Arc<Self>,
        meta: Option<&QueryMeta>,
        query: &[u8],
        allow_fakeip: bool,
        skip_cache_read: bool,
        target: Arc<ServerConfig>,
        opts: WalkOptions,
    ) -> std::io::Result<Vec<u8>> {
        let (query_msg, info) = codec::parse_query(query)?;

        // the hosts and local transports answer without touching the wire
        match target.kind {
            Kind::Hosts => {
                let sources = target
                    .hosts
                    .as_ref()
                    .ok_or_else(|| std::io::Error::other("dns: hosts server without sources"))?;
                let addrs = sources.lookup(&info.name);
                if addrs.is_empty() {
                    return codec::name_error(&query_msg).map_err(std::io::Error::other);
                }
                let raw = codec::synth_addresses(&query_msg, &addrs, codec::DEFAULT_TTL)
                    .map_err(std::io::Error::other)?;
                return codec::set_id(&raw, info.id);
            }
            Kind::Local | Kind::Dhcp | Kind::Resolved => {
                if mdns::is_local_domain(&info.name)
                    && let Some(mdns_result) = self.local_zone_mdns(query).await
                {
                    let raw = mdns_result?;
                    return codec::set_id(&raw, info.id);
                }
                let addrs = match self.neighbor_lookup(&target, &info.name) {
                    Some(addresses) => addresses,
                    None => system_lookup(&info.name).await,
                };
                if addrs.is_empty() {
                    return codec::name_error(&query_msg).map_err(std::io::Error::other);
                }
                let raw = codec::synth_addresses(&query_msg, &addrs, codec::DEFAULT_TTL)
                    .map_err(std::io::Error::other)?;
                return codec::set_id(&raw, info.id);
            }
            #[cfg(not(feature = "forkop-client-lite"))]
            Kind::Tailscale => {
                let endpoint = self.tailscale_dns_endpoint(&target).await?;
                return endpoint.exchange_dns(
                    &query_msg,
                    &info.name,
                    target.tailscale_search_domain,
                    opts.rewrite_ttl.unwrap_or(codec::DEFAULT_TTL),
                );
            }
            _ => {}
        }

        if target.is_fakeip() {
            let store = target
                .store
                .clone()
                .ok_or_else(|| std::io::Error::other("dns: fakeip server without store"))?;
            return self.fakeip_answer(&query_msg, &info, &store, opts.rewrite_ttl);
        }

        let use_cache = !self.disable_cache && !opts.disable_cache;
        // Health probes must neither consult the cache nor wait for an active exchange.
        if !use_cache {
            let raw = self.fetch(&target, query, opts.rewrite_ttl, None).await?;
            return codec::set_id(&raw, info.id);
        }
        let key = CacheKey::new(&target.tag, &query[2..], opts.rewrite_ttl);

        if !skip_cache_read {
            let now = std::time::Instant::now();
            // write, not read: a hit bumps the entry's place in the eviction
            // order (see dns::cache)
            let hit = self.cache.write().expect("dns cache").get(&key, now);
            match (hit, meta) {
                (Some(CacheHit::Fresh(raw, remaining)), _) => {
                    return self.cached_answer(&raw, remaining, info.id);
                }
                (Some(CacheHit::Stale(raw)), Some(meta)) => {
                    self.spawn_refresh(meta.clone(), query.to_vec(), allow_fakeip, key.clone());
                    // reference `loadResponse`: a stale answer goes out with TTL 1
                    return self.cached_answer(&raw, 1, info.id);
                }
                _ => {}
            }
        }

        let flight = {
            let mut inflight = self.inflight.lock().expect("dns inflight");
            inflight.retain(|_, weak| weak.strong_count() > 0);
            match inflight.get(&key).and_then(Weak::upgrade) {
                Some(flight) => flight,
                None => {
                    let flight = Arc::new(Flight::new());
                    inflight.insert(key.clone(), Arc::downgrade(&flight));
                    flight
                }
            }
        };
        // a cancelled leader hands the exchange to the next waiter
        let (key, target, this) = (&key, &target, &flight);
        let rewrite_ttl = opts.rewrite_ttl;
        let shared = flight
            .get_or_init(|| async move {
                let result = async {
                    if !skip_cache_read {
                        let now = std::time::Instant::now();
                        if let Some(CacheHit::Fresh(raw, remaining)) =
                            self.cache.write().expect("dns cache").get(key, now)
                        {
                            return self.cached_answer(&raw, remaining, 0).map(Arc::from);
                        }
                    }
                    self.fetch(target, query, rewrite_ttl, Some(key)).await
                }
                .await
                .map_err(|err| (err.kind(), err.to_string()));
                // whoever arrives from now on starts a new exchange; the
                // queries already waiting share this result, error included
                let mut inflight = self.inflight.lock().expect("dns inflight");
                if inflight
                    .get(key)
                    .is_some_and(|weak| std::ptr::eq(weak.as_ptr(), Arc::as_ptr(this)))
                {
                    inflight.remove(key);
                }
                result
            })
            .await
            .clone();
        let raw = shared.map_err(|(kind, msg)| std::io::Error::new(kind, msg))?;
        codec::set_id(&raw, info.id)
    }

    /// One upstream exchange, optionally stored under the caller's key.
    async fn fetch(
        self: &Arc<Self>,
        target: &ServerConfig,
        query: &[u8],
        rewrite_ttl: Option<u32>,
        key: Option<&CacheKey>,
    ) -> std::io::Result<Arc<[u8]>> {
        // Only the winning response is cached under the group tag.
        let response = if let Some(group) = &target.group {
            self.exchange_group(group, query, 0).await?
        } else {
            self.exchange_remote(target, query, 0).await?
        };
        let rewritten: Arc<[u8]> = match rewrite_ttl {
            Some(ttl) => codec::rewrite_ttl(&response, ttl)?.into(),
            None => response.into(),
        };
        // Reverse mapping is recorded only when the walk returns this answer.

        if let Some(key) = key
            && let Ok(meta_resp) = codec::response_meta(&rewritten)
        {
            // a truncated answer is a partial one: never serve it from cache
            let cacheable = matches!(
                meta_resp.rcode,
                hickory_proto::op::ResponseCode::NoError
                    | hickory_proto::op::ResponseCode::NXDomain
            ) && !transport::is_truncated(&rewritten);
            if cacheable && let Some(ttl) = meta_resp.cache_ttl.filter(|ttl| *ttl > 0) {
                let mut cache = self.cache.write().expect("dns cache");
                let ttl = if self.disable_expire { u32::MAX } else { ttl };
                cache.insert(
                    key.clone(),
                    Arc::clone(&rewritten),
                    ttl,
                    self.optimistic_timeout,
                );
            }
        }
        Ok(rewritten)
    }

    /// A cached answer goes out with the TTL it has left, as the reference
    /// serves it (`loadResponse`); a pinned (`disable_expire`) entry keeps
    /// its own.
    fn cached_answer(&self, raw: &[u8], remaining: u32, id: u16) -> std::io::Result<Vec<u8>> {
        if self.disable_expire {
            return codec::set_id(raw, id);
        }
        codec::cached_answer(raw, remaining, id)
    }

    fn spawn_refresh(
        self: &Arc<Self>,
        meta: QueryMeta,
        query: Vec<u8>,
        allow_fakeip: bool,
        key: CacheKey,
    ) {
        if !self
            .refreshing
            .lock()
            .expect("refresh set")
            .insert(key.clone())
        {
            return;
        }
        let service = Arc::clone(self);
        tokio::spawn(crate::route::inherit_generation(async move {
            // the key is cleared from any exit: a panic inside exchange_inner
            // would otherwise leave this name stuck as "refreshing" forever
            struct ClearRefresh {
                service: Arc<DnsService>,
                key: CacheKey,
            }
            impl Drop for ClearRefresh {
                fn drop(&mut self) {
                    let mut refreshing = self
                        .service
                        .refreshing
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    refreshing.remove(&self.key);
                }
            }
            let _clear = ClearRefresh {
                service: Arc::clone(&service),
                key,
            };
            let _ = service
                .exchange_inner(&meta, &query, allow_fakeip, true)
                .await;
        }));
    }

    fn fakeip_answer(
        &self,
        query_msg: &hickory_proto::op::Message,
        info: &QueryInfo,
        store: &FakeIpStore,
        rewrite_ttl: Option<u32>,
    ) -> std::io::Result<Vec<u8>> {
        let v6 = match info.qtype {
            RecordType::A => false,
            RecordType::AAAA => true,
            _ => {
                return Err(std::io::Error::other(
                    "dns: fakeip only supports A/AAAA queries",
                ));
            }
        };
        if v6 && !store.has_v6() {
            return codec::empty_success(query_msg).map_err(std::io::Error::other);
        }
        if !v6 && !store.has_v4() {
            return codec::empty_success(query_msg).map_err(std::io::Error::other);
        }
        let addr = store.create(&info.name, v6)?;
        let ttl = rewrite_ttl.unwrap_or(codec::DEFAULT_TTL);
        codec::synth_address(query_msg, addr, ttl).map_err(std::io::Error::other)
    }

    async fn exchange_remote(
        self: &Arc<Self>,
        cfg: &ServerConfig,
        query: &[u8],
        depth: u8,
    ) -> std::io::Result<Vec<u8>> {
        #[cfg(not(feature = "forkop-client-lite"))]
        if cfg.kind == Kind::Tailscale {
            let (query, info) = codec::parse_query(query)?;
            return self.tailscale_dns_endpoint(cfg).await?.exchange_dns(
                &query,
                &info.name,
                cfg.tailscale_search_domain,
                codec::DEFAULT_TTL,
            );
        }
        if cfg.kind == Kind::Mdns {
            // no address to resolve: the query goes to the multicast group
            return self.mdns_exchange(cfg, query).await;
        }
        let addr = self.resolve_server_addr(cfg, depth).await?;
        // reference `prepareExchangeMessage`: `client_subnet` rides along on
        // every query we send upstream
        let query = match self.client_subnet {
            Some((subnet, bits)) => codec::set_client_subnet(query, subnet, bits)?,
            None => query.to_vec(),
        };
        let raw = transport::exchange(cfg, addr, &query, &self.dialer()).await?;
        Ok(raw)
    }

    #[cfg(not(feature = "forkop-client-lite"))]
    async fn tailscale_dns_endpoint(
        &self,
        cfg: &ServerConfig,
    ) -> std::io::Result<Arc<crate::outbound::tailscale::engine::TailscaleShared>> {
        let tag = cfg
            .tailscale_endpoint
            .as_deref()
            .ok_or_else(|| std::io::Error::other("dns: missing tailscale endpoint tag"))?;
        let router = self.dialer().router.ok_or_else(|| {
            std::io::Error::other("dns: tailscale endpoint router is unavailable")
        })?;
        let inner = router.inner();
        let endpoint = inner
            .outbound_table()
            .find_map(|(_, candidate, outbound)| match outbound {
                crate::route::Outbound::Tailscale(endpoint) if candidate == tag => Some(endpoint),
                _ => None,
            })
            .ok_or_else(|| {
                std::io::Error::other(format!("dns: tailscale endpoint {tag:?} not found"))
            })?;
        tokio::time::timeout(cfg.timeout, endpoint.shared())
            .await
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "dns: tailscale endpoint timed out",
                )
            })?
    }

    /// The mDNS lookup behind a `mdns` server. The reference waits one second
    /// unless the caller gave it a longer deadline, so a plain `timeout` is the
    /// ceiling here too.
    async fn mdns_exchange(&self, cfg: &ServerConfig, query: &[u8]) -> std::io::Result<Vec<u8>> {
        let ifaces = mdns::interfaces(&cfg.mdns_interfaces)?;
        mdns::exchange(query, &ifaces, cfg.timeout.min(MDNS_TIMEOUT)).await
    }

    /// The mDNS lookup behind a `local` server, which the reference gives to the
    /// LAN for every name in an mDNS zone (`local.ExchangeAsync`): the `mdns`
    /// transport when one is configured, the multicast group otherwise.
    async fn local_zone_mdns(&self, query: &[u8]) -> Option<std::io::Result<Vec<u8>>> {
        let cfg = self
            .servers
            .values()
            .find(|cfg| cfg.kind == Kind::Mdns)
            .cloned();
        let (interfaces, timeout) = match &cfg {
            Some(cfg) => (cfg.mdns_interfaces.clone(), cfg.timeout),
            None => (Vec::new(), transport::DEFAULT_DNS_TIMEOUT),
        };
        Some(
            async move {
                let ifaces = mdns::interfaces(&interfaces)?;
                mdns::exchange(query, &ifaces, timeout.min(MDNS_TIMEOUT)).await
            }
            .await,
        )
    }

    fn cached_server_addr(&self, key: &ServerAddrKey) -> Option<IpAddr> {
        self.server_addrs
            .lock()
            .ok()?
            .get(key)
            .copied()
            .filter(|(_, at)| at.elapsed() < SERVER_ADDR_TTL)
            .map(|(ip, _)| ip)
    }

    fn server_addr_lock(&self, key: &ServerAddrKey) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self
            .server_addr_inflight
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        locks.retain(|_, lock| lock.strong_count() != 0);
        if let Some(lock) = locks.get(key).and_then(Weak::upgrade) {
            return lock;
        }
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        locks.insert(key.clone(), Arc::downgrade(&lock));
        lock
    }

    /// Resolve the transport's own address (domain servers via
    /// `domain_resolver`, otherwise the system resolver with a warning).
    ///
    /// Boxed future: `resolve_server_addr` ↔ `lookup_via` recurse through
    /// each other (domain_resolver chains), which needs indirection.
    fn resolve_server_addr<'a>(
        self: &'a Arc<Self>,
        cfg: &'a ServerConfig,
        depth: u8,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<SocketAddr>> + Send + 'a>>
    {
        Box::pin(async move {
            if let Some(ip) = transport::is_ip_literal(&cfg.server) {
                return Ok(SocketAddr::new(ip, cfg.port));
            }
            if depth > 4 {
                return Err(std::io::Error::other(format!(
                    "dns: server address chain too deep for {:?}",
                    cfg.tag
                )));
            }
            if let Some(resolver_tag) = &cfg.domain_resolver {
                let resolver = self.servers.get(resolver_tag).ok_or_else(|| {
                    std::io::Error::other(format!(
                        "dns: domain_resolver {resolver_tag:?} not found (server {:?})",
                        cfg.tag
                    ))
                })?;
                if resolver.is_fakeip() {
                    return Err(std::io::Error::other(
                        "dns: domain_resolver must not be a fakeip server",
                    ));
                }
                let key = (resolver_tag.clone(), cfg.server.clone());
                if let Some(ip) = self.cached_server_addr(&key) {
                    return Ok(SocketAddr::new(ip, cfg.port));
                }
                // Recursive resolver chains skip locking to avoid waiting on
                // an ancestor's lock; the existing depth guard rejects cycles.
                let lock = (depth == 0).then(|| self.server_addr_lock(&key));
                let _guard = match &lock {
                    Some(lock) => Some(lock.lock().await),
                    None => None,
                };
                if let Some(ip) = self.cached_server_addr(&key) {
                    return Ok(SocketAddr::new(ip, cfg.port));
                }
                let result = self
                    .lookup_via(resolver, &cfg.server, depth + 1)
                    .await
                    .and_then(|addrs| {
                        pick_address(addrs, self.strategy)
                            .ok_or_else(|| std::io::Error::other("dns: no addresses resolved"))
                    });
                let ip = match result {
                    Ok(ip) => ip,
                    Err(error) => {
                        let stale = self
                            .server_addrs
                            .lock()
                            .ok()
                            .and_then(|cache| cache.get(&key).map(|(ip, _)| *ip));
                        if let Some(ip) = stale {
                            crate::logging::warn(format_args!(
                                "dns: resolver {resolver_tag:?} refresh failed ({error}); using last address"
                            ));
                            return Ok(SocketAddr::new(ip, cfg.port));
                        }
                        return Err(error);
                    }
                };
                if let Ok(mut cache) = self.server_addrs.lock() {
                    // One entry per configured resolver/host; keep expired addresses for refresh fallback.
                    cache.insert(key, (ip, Instant::now()));
                }
                return Ok(SocketAddr::new(ip, cfg.port));
            }
            crate::logging::warn(format_args!(
                "dns: server {:?} host {:?} resolved via system (no domain_resolver)",
                cfg.tag, cfg.server
            ));
            let mut addrs = tokio::net::lookup_host((cfg.server.as_str(), cfg.port)).await?;
            addrs
                .next()
                .ok_or_else(|| std::io::Error::other("dns: system resolution returned nothing"))
        })
    }

    /// The `local` transport's `neighbor_domain`: `<host><suffix>` answered from
    /// the neighbour tables, the way the reference's
    /// `PreferredDomainResolver` answers before it falls back to the system.
    fn neighbor_lookup(&self, cfg: &ServerConfig, name: &str) -> Option<Vec<IpAddr>> {
        if cfg.neighbor_domain.is_empty() {
            return None;
        }
        let resolver = neighbor_in_scope()?;
        let canonical = codec::normalize_name(name);
        for entry in &cfg.neighbor_domain {
            // the entries keep their leading dot (`check` insists on it), so
            // the suffix is matched as written
            let suffix = codec::normalize_name(entry);
            if !suffix.starts_with('.') {
                continue;
            }
            let Some(host) = canonical.strip_suffix(&suffix) else {
                continue;
            };
            let addresses = resolver.lookup_addresses(host);
            if !addresses.is_empty() {
                return Some(addresses);
            }
        }
        None
    }

    async fn exchange_group(
        self: &Arc<Self>,
        group: &Arc<group::Group>,
        query: &[u8],
        depth: u8,
    ) -> std::io::Result<Vec<u8>> {
        let members: Arc<dyn group::Members> = if depth == 0 {
            self.clone()
        } else {
            Arc::new(GroupMembers {
                service: Arc::clone(self),
                depth,
            })
        };
        group.exchange(members, query).await
    }

    /// One member exchange for a group: straight to the transport, with no
    /// rule walk and no cache of its own — the group owns both, and a nested
    /// group runs its own selection.
    async fn exchange_member(
        self: &Arc<Self>,
        tag: &str,
        query: &[u8],
        depth: u8,
    ) -> std::io::Result<Vec<u8>> {
        let cfg = self
            .servers
            .get(tag)
            .ok_or_else(|| std::io::Error::other(format!("DNS server not found: {tag}")))?;
        if let Some(group) = &cfg.group {
            return self.exchange_group(group, query, depth).await;
        }
        if matches!(cfg.kind, Kind::Local | Kind::Dhcp | Kind::Resolved) {
            let (query_msg, info) = codec::parse_query(query)?;
            if mdns::is_local_domain(&info.name)
                && let Some(mdns_result) = self.local_zone_mdns(query).await
            {
                return mdns_result;
            }
            let addrs = match self.neighbor_lookup(cfg, &info.name) {
                Some(addresses) => addresses,
                None => system_lookup(&info.name).await,
            };
            if addrs.is_empty() {
                return codec::name_error(&query_msg).map_err(std::io::Error::other);
            }
            return codec::synth_addresses(&query_msg, &addrs, codec::DEFAULT_TTL)
                .map_err(std::io::Error::other);
        }
        self.exchange_remote(cfg, query, depth).await
    }

    /// Address lookup strictly through `resolver` (bootstrap), bypassing the
    /// rule walk so the chain cannot loop back onto itself.
    async fn lookup_via(
        self: &Arc<Self>,
        resolver: &Arc<ServerConfig>,
        host: &str,
        depth: u8,
    ) -> std::io::Result<Vec<IpAddr>> {
        let local_addresses = match resolver.kind {
            Kind::Hosts => Some(
                resolver
                    .hosts
                    .as_ref()
                    .map(|sources| sources.lookup(host))
                    .unwrap_or_default(),
            ),
            Kind::Local | Kind::Dhcp | Kind::Resolved => {
                Some(match self.neighbor_lookup(resolver, host) {
                    Some(addresses) => addresses,
                    None => system_lookup(host).await,
                })
            }
            #[cfg(not(feature = "forkop-client-lite"))]
            Kind::Tailscale => Some(
                self.tailscale_dns_endpoint(resolver)
                    .await?
                    .lookup_dns(host, resolver.tailscale_search_domain),
            ),
            _ => None,
        };
        if let Some(mut addresses) = local_addresses {
            addresses.retain(is_usable_resolved_ip);
            return Ok(addresses);
        }
        // A group has no transport address of its own.
        let addr = if resolver.group.is_some() {
            None
        } else {
            Some(self.resolve_server_addr(resolver, depth).await?)
        };
        let mut tasks = tokio::task::JoinSet::new();
        for &qtype in self.strategy.query_types() {
            let service = Arc::clone(self);
            let resolver = Arc::clone(resolver);
            let host = host.to_string();
            tasks.spawn(crate::route::inherit_generation(async move {
                let query = codec::build_query(rand_id(), &host, qtype)?;
                let raw = match addr {
                    Some(addr) => {
                        transport::exchange(&resolver, addr, &query, &service.dialer()).await?
                    }
                    None => {
                        service
                            .exchange_member(&resolver.tag, &query, depth)
                            .await?
                    }
                };
                codec::answer_ips(&raw)
            }));
        }
        collect_families(tasks).await
    }

    /// `resolve` rule action with an explicit server tag: lookup bypasses the
    /// dns rule walk and goes straight through that transport.
    pub async fn resolve_via(
        self: &Arc<Self>,
        server_tag: &str,
        host: &str,
    ) -> std::io::Result<Vec<IpAddr>> {
        self.resolve_via_with(server_tag, host, None).await
    }

    /// The same through one server, with the strategy the caller wants instead of
    /// the service default (`domain_strategy` on a dialer).
    pub async fn resolve_via_with(
        self: &Arc<Self>,
        server_tag: &str,
        host: &str,
        strategy: Option<Strategy>,
    ) -> std::io::Result<Vec<IpAddr>> {
        if let Some(ip) = transport::is_ip_literal(host) {
            return Ok(vec![ip]);
        }
        let cfg = self
            .servers
            .get(server_tag)
            .ok_or_else(|| std::io::Error::other(format!("DNS server not found: {server_tag}")))?;
        if cfg.is_fakeip() {
            return Err(std::io::Error::other(format!(
                "DNS server not found: {server_tag}"
            )));
        }
        let strategy = strategy.unwrap_or(self.strategy);
        // Bootstrap retains its depth guard. Explicit lookups share fresh
        // answers and flights, but must never refresh through the rule walk.
        let addrs = if matches!(
            cfg.kind,
            Kind::Hosts | Kind::Local | Kind::Dhcp | Kind::Resolved
        ) {
            self.lookup_via(cfg, host, 0).await?
        } else {
            let mut tasks = tokio::task::JoinSet::new();
            for &qtype in strategy.query_types() {
                let service = Arc::clone(self);
                let resolver = Arc::clone(cfg);
                let query = codec::build_query(rand_id(), host, qtype)?;
                tasks.spawn(crate::route::inherit_generation(async move {
                    let raw = service
                        .exchange_target(
                            None,
                            &query,
                            false,
                            false,
                            resolver,
                            WalkOptions::default(),
                        )
                        .await?;
                    codec::answer_ips(&raw)
                }));
            }
            collect_families(tasks).await?
        };
        Ok(order_addresses(addrs, strategy))
    }

    /// Resolve a hostname to addresses through the dns section
    /// (system-mode fallback lives in [`connect_tcp`]).
    pub async fn resolve(self: &Arc<Self>, host: &str) -> std::io::Result<Vec<IpAddr>> {
        self.resolve_with(host, None).await
    }

    /// The same with the strategy the caller wants, which is the service default
    /// when it has none: `domain_strategy` on a dialer asks for exactly this.
    pub async fn resolve_with(
        self: &Arc<Self>,
        host: &str,
        strategy: Option<Strategy>,
    ) -> std::io::Result<Vec<IpAddr>> {
        let strategy = strategy.unwrap_or(self.strategy);
        let fut = async {
            if let Some(ip) = transport::is_ip_literal(host) {
                return Ok(vec![ip]);
            }
            let mut tasks = tokio::task::JoinSet::new();
            for &qtype in strategy.query_types() {
                let host = host.to_string();
                let service = Arc::clone(self);
                tasks.spawn(crate::route::inherit_generation(async move {
                    let query = codec::build_query(rand_id(), &host, qtype)?;
                    let raw = service
                        .exchange(&QueryMeta::default(), &query, false)
                        .await
                        .map_err(std::io::Error::other)?;
                    codec::answer_ips(&raw)
                }));
            }
            let collected = collect_families(tasks).await?;
            Ok(order_addresses(collected, strategy))
        };
        tokio::time::timeout(RESOLVE_TIMEOUT_GUARD, fut)
            .await
            .map_err(|_| std::io::Error::other(format!("dns: resolve timeout for {host:?}")))?
    }
}

/// Keep a successful family when the other fails. Drop aborts unfinished tasks.
async fn collect_families(
    mut tasks: tokio::task::JoinSet<std::io::Result<Vec<IpAddr>>>,
) -> std::io::Result<Vec<IpAddr>> {
    let mut addresses = Vec::new();
    let mut last_error = None;
    let mut grace = None;
    loop {
        let result = if let Some(deadline) = grace {
            match tokio::time::timeout_at(deadline, tasks.join_next()).await {
                Ok(result) => result,
                Err(_) => break,
            }
        } else {
            tasks.join_next().await
        };
        let Some(result) = result else {
            break;
        };
        match result {
            Ok(Ok(ips)) => {
                addresses.extend(ips.into_iter().filter(is_usable_resolved_ip));
                if !addresses.is_empty() && grace.is_none() {
                    grace = Some(tokio::time::Instant::now() + Duration::from_millis(50));
                }
            }
            Ok(Err(error)) => last_error = Some(error),
            Err(error) => last_error = Some(std::io::Error::other(error)),
        }
    }
    if addresses.is_empty() {
        Err(last_error.unwrap_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, "dns: no addresses resolved")
        }))
    } else {
        Ok(addresses)
    }
}

/// An unspecified DNS answer can send a Linux connect back to the local host.
pub(crate) fn is_usable_resolved_ip(ip: &IpAddr) -> bool {
    !ip.to_canonical().is_unspecified()
}

/// Reference `TransportManager.Start`: every group member must exist, must be
/// a transport that can fail over (`fakeip` and `hosts` cannot), and the
/// dependencies must resolve — what is left over is a cycle, reported with the
/// same text the reference's start loop produces.
fn start_dns_groups(
    servers: &HashMap<String, Arc<ServerConfig>>,
    order: &[String],
) -> anyhow::Result<()> {
    for tag in order {
        let Some(cfg) = servers.get(tag) else {
            continue;
        };
        let Some(group) = cfg.group.as_ref() else {
            continue;
        };
        for member in &group.members {
            let Some(other) = servers.get(member) else {
                anyhow::bail!("group[{tag}]: DNS server not found: {member}");
            };
            let kind = match other.kind {
                Kind::Fakeip => "fakeip",
                Kind::Hosts => "hosts",
                _ => continue,
            };
            anyhow::bail!("group[{tag}]: server type {kind} is not allowed in a group: {member}");
        }
    }
    // white/grey/black walk over the group dependencies; grey is a cycle
    let mut done: HashSet<&str> = HashSet::new();
    for tag in order {
        let mut path: Vec<&str> = Vec::new();
        if let Some(cycle) = group_cycle(servers, tag, &mut path, &mut done) {
            anyhow::bail!("circular server dependency: {}", cycle.join(" -> "));
        }
    }
    Ok(())
}

fn group_cycle<'a>(
    servers: &'a HashMap<String, Arc<ServerConfig>>,
    tag: &'a str,
    path: &mut Vec<&'a str>,
    done: &mut HashSet<&'a str>,
) -> Option<Vec<String>> {
    if done.contains(tag) {
        return None;
    }
    if let Some(at) = path.iter().position(|seen| *seen == tag) {
        let mut cycle: Vec<String> = path[at..].iter().map(|tag| tag.to_string()).collect();
        cycle.push(tag.to_string());
        return Some(cycle);
    }
    path.push(tag);
    let members: Vec<String> = servers
        .get(tag)
        .and_then(|cfg| cfg.group.as_ref())
        .map(|group| group.members.clone())
        .unwrap_or_default();
    for member in members {
        let found = servers.get_key_value(&member).map(|(key, _)| key.as_str());
        let Some(key) = found else { continue };
        if let Some(cycle) = group_cycle(servers, key, path, done) {
            return Some(cycle);
        }
    }
    path.pop();
    done.insert(tag);
    None
}

impl group::Members for DnsService {
    fn exchange(
        self: Arc<Self>,
        tag: String,
        query: Vec<u8>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<Vec<u8>>> + Send>> {
        Box::pin(async move { self.exchange_member(&tag, &query, 0).await })
    }
}

struct GroupMembers {
    service: Arc<DnsService>,
    // Keep the address lookup depth when descending through a group.
    depth: u8,
}

impl group::Members for GroupMembers {
    fn exchange(
        self: Arc<Self>,
        tag: String,
        query: Vec<u8>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<Vec<u8>>> + Send>> {
        Box::pin(async move { self.service.exchange_member(&tag, &query, self.depth).await })
    }
}

/// `dns.client_subnet`: a CIDR, or a bare address which the reference turns
/// into a host prefix. Returns the masked address and its prefix length.
fn parse_client_subnet(value: Option<&Value>) -> anyhow::Result<Option<(IpAddr, u8)>> {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let Some(raw) = value.as_str() else {
        anyhow::bail!("dns.client_subnet: must be a string");
    };
    let bad = || anyhow::anyhow!("dns.client_subnet: {raw:?} is not an IP prefix");
    let (addr, bits) = match raw.rsplit_once('/') {
        Some((addr, bits)) => (
            transport::is_ip_literal(addr).ok_or_else(bad)?,
            bits.parse().map_err(|_| bad())?,
        ),
        None => {
            let addr = transport::is_ip_literal(raw).ok_or_else(bad)?;
            (addr, if addr.is_ipv4() { 32 } else { 128 })
        }
    };
    if bits > if addr.is_ipv4() { 32 } else { 128 } {
        return Err(bad());
    }
    Ok(Some((mask_host_bits(addr, bits), bits)))
}

/// Zero the host bits, the way `netip.ParsePrefix` stores a prefix.
fn mask_host_bits(addr: IpAddr, bits: u8) -> IpAddr {
    match addr {
        IpAddr::V4(v4) => {
            let masked = match bits {
                0 => 0,
                bits => u32::from(v4) & (!0u32 << (32 - bits)),
            };
            IpAddr::V4(masked.into())
        }
        IpAddr::V6(v6) => {
            let masked = match bits {
                0 => 0,
                bits => u128::from(v6) & (!0u128 << (128 - bits)),
            };
            IpAddr::V6(masked.into())
        }
    }
}

pub(crate) fn order_addresses(mut addrs: Vec<IpAddr>, strategy: Strategy) -> Vec<IpAddr> {
    match strategy {
        Strategy::PreferIPv6 | Strategy::IPv6Only => {
            addrs.sort_by_key(|a| if a.is_ipv6() { 0 } else { 1 });
        }
        Strategy::PreferIPv4 | Strategy::IPv4Only | Strategy::AsIs => {
            addrs.sort_by_key(|a| if a.is_ipv4() { 0 } else { 1 });
        }
    }
    addrs
}

fn pick_address(addrs: Vec<IpAddr>, strategy: Strategy) -> Option<IpAddr> {
    order_addresses(addrs, strategy).into_iter().next()
}

/// The ID of an internal query. Unicast transports replace it on the wire
/// (`transport::exchange`); it only has to be unpredictable for the rest.
fn rand_id() -> u16 {
    transport::random_id().unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Process-wide service handle + outbound dialing helper
// ---------------------------------------------------------------------------

struct ServiceSlot {
    service: Option<Arc<DnsService>>,
    default_resolver: Option<Option<Arc<str>>>,
}

#[derive(Clone)]
pub(crate) struct ScopedDns {
    service: Option<Arc<DnsService>>,
    default_resolver: Option<Arc<str>>,
    neighbor: Option<Arc<crate::route::neighbor::NeighborResolver>>,
}

tokio::task_local! {
    static SCOPED_DNS: ScopedDns;
}

impl ScopedDns {
    pub(crate) fn for_generation(
        service: Option<Arc<DnsService>>,
        default_resolver: Option<Arc<str>>,
        neighbor: Option<Arc<crate::route::neighbor::NeighborResolver>>,
    ) -> Self {
        Self {
            service,
            default_resolver,
            neighbor,
        }
    }

    pub(crate) fn current() -> Self {
        if let Some(policy) = with_scoped_policy(Clone::clone) {
            return policy;
        }
        let (service, resolver) = published_policy();
        Self::for_generation(service, resolver, crate::route::neighbor::current())
    }

    pub(crate) fn with_neighbor(
        mut self,
        neighbor: Option<Arc<crate::route::neighbor::NeighborResolver>>,
    ) -> Self {
        self.neighbor = neighbor;
        self
    }
}

fn with_scoped_policy<T>(read: impl Fn(&ScopedDns) -> T) -> Option<T> {
    crate::route::scoped_dns(&read).or_else(|| SCOPED_DNS.try_with(read).ok())
}

pub(crate) fn neighbor_in_scope() -> Option<Arc<crate::route::neighbor::NeighborResolver>> {
    with_scoped_policy(|policy| policy.neighbor.clone())
        .unwrap_or_else(crate::route::neighbor::current)
}

/// The pre-start dashboard download uses the candidate DNS without exposing
/// it to any running instance, including during concurrent startup.
#[cfg(feature = "clash-api")]
pub(crate) async fn with_startup_dns<T>(
    service: Option<Arc<DnsService>>,
    default_resolver: Option<String>,
    neighbor: Option<Arc<crate::route::neighbor::NeighborResolver>>,
    future: impl std::future::Future<Output = T>,
) -> T {
    SCOPED_DNS
        .scope(
            ScopedDns {
                service,
                default_resolver: default_resolver.map(Arc::from),
                neighbor,
            },
            future,
        )
        .await
}

static SERVICE: RwLock<Vec<Arc<ServiceSlot>>> = RwLock::new(Vec::new());
static DEFAULT_DOMAIN_RESOLVER: RwLock<Option<Arc<str>>> = RwLock::new(None);

/// Replace the process-wide service without an owning runtime.
pub fn set_service(service: Option<Arc<DnsService>>) {
    let mut slot = SERVICE.write().unwrap_or_else(|e| e.into_inner());
    slot.clear();
    if let Some(service) = service {
        slot.push(Arc::new(ServiceSlot {
            service: Some(service),
            default_resolver: None,
        }));
    }
}

/// A committed service and its resolver are published together. Removing an
/// instance that is no longer current leaves its successor installed.
pub(crate) struct ServiceRegistration(Arc<ServiceSlot>);

impl ServiceRegistration {
    pub(crate) fn install(
        service: Option<Arc<DnsService>>,
        default_resolver: Option<String>,
    ) -> Self {
        let installed = Arc::new(ServiceSlot {
            service,
            default_resolver: Some(default_resolver.map(Arc::from)),
        });
        SERVICE
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .push(Arc::clone(&installed));
        Self(installed)
    }
}

impl Drop for ServiceRegistration {
    fn drop(&mut self) {
        SERVICE
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|current| !Arc::ptr_eq(current, &self.0));
    }
}

pub fn current() -> Option<Arc<DnsService>> {
    if let Some(service) = with_scoped_policy(|policy| policy.service.clone()) {
        return service;
    }
    SERVICE
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .last()
        .and_then(|slot| slot.service.clone())
}

pub(crate) fn current_policy() -> Option<(Arc<DnsService>, Option<Arc<str>>)> {
    let (service, resolver) =
        with_scoped_policy(|policy| (policy.service.clone(), policy.default_resolver.clone()))
            .unwrap_or_else(published_policy);
    Some((service?, resolver))
}

fn published_policy() -> (Option<Arc<DnsService>>, Option<Arc<str>>) {
    let slots = SERVICE.read().unwrap_or_else(|e| e.into_inner());
    let current = slots.last();
    let service = current.and_then(|slot| slot.service.clone());
    let resolver = current
        .and_then(|slot| slot.default_resolver.clone())
        .unwrap_or_else(standalone_default_resolver);
    (service, resolver)
}

/// `route.default_domain_resolver` tag used when dialing outbound servers
/// (reference `networkManager.DefaultOptions().DomainResolver`).
pub fn set_default_domain_resolver(tag: Option<String>) {
    let mut slot = DEFAULT_DOMAIN_RESOLVER
        .write()
        .unwrap_or_else(|e| e.into_inner());
    *slot = tag.map(Arc::from);
}

pub fn default_domain_resolver() -> Option<String> {
    if let Some(resolver) = with_scoped_policy(|policy| policy.default_resolver.clone()) {
        return resolver.as_deref().map(str::to_owned);
    }
    if let Some(resolver) = SERVICE
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .last()
        .and_then(|slot| slot.default_resolver.clone())
    {
        return resolver.as_deref().map(str::to_owned);
    }
    standalone_default_resolver().as_deref().map(str::to_owned)
}

fn standalone_default_resolver() -> Option<Arc<str>> {
    DEFAULT_DOMAIN_RESOLVER
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// The `local` transport hands the question to the system resolver.
pub(crate) async fn system_lookup(host: &str) -> Vec<std::net::IpAddr> {
    match tokio::net::lookup_host((host, 0)).await {
        Ok(addrs) => addrs.map(|addr| addr.ip()).collect(),
        Err(_) => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    #[cfg(not(feature = "forkop-client-lite"))]
    async fn tailscale_transport_requires_a_matching_runtime_endpoint() {
        let root = serde_json::json!({
            "dns": {"servers": [{"type":"tailscale","tag":"tail-dns","endpoint":"not-a-tailnet"}]},
            "outbounds": [{"type":"direct","tag":"not-a-tailnet"}],
        });
        let dns = DnsService::build(&root).unwrap().unwrap();
        dns.set_router(crate::route::Router::new(&root).unwrap());
        let query = codec::build_query(17, "peer.tailnet.ts.net", RecordType::AAAA).unwrap();
        let error = dns
            .exchange_member("tail-dns", &query, 0)
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("tailscale endpoint \"not-a-tailnet\" not found")
        );
    }

    #[tokio::test]
    async fn a_fast_family_survives_a_stalled_other_family_and_cancels_it() {
        use std::sync::atomic::{AtomicBool, Ordering};
        struct OnDrop(std::sync::Arc<AtomicBool>);
        impl Drop for OnDrop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let cancelled = std::sync::Arc::new(AtomicBool::new(false));
        let signal = cancelled.clone();
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            let _guard = OnDrop(signal);
            std::future::pending::<std::io::Result<Vec<std::net::IpAddr>>>().await
        });
        tasks.spawn(async { Ok(vec!["192.0.2.1".parse().unwrap()]) });
        let result = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            super::collect_families(tasks),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            result,
            vec!["192.0.2.1".parse::<std::net::IpAddr>().unwrap()]
        );
        tokio::task::yield_now().await;
        assert!(cancelled.load(Ordering::SeqCst));
    }

    use super::*;

    async fn bootstrap_fixture(
        fail: Option<RecordType>,
        strategy: &str,
    ) -> (
        Arc<DnsService>,
        Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = count.clone();
        let worker = tokio::spawn(async move {
            let mut buf = vec![0; 4096];
            loop {
                let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let query = codec::parse_message(&buf[..n]).unwrap();
                let qtype = query.queries[0].query_type();
                let response = if fail == Some(qtype) {
                    // a reply to this query that claims an answer it lacks:
                    // it matches, then fails to decode, promptly
                    let mut bad = buf[..n].to_vec();
                    bad[2] |= 0x80;
                    bad[7] = 1;
                    bad
                } else {
                    codec::synth_address(
                        &query,
                        if qtype == RecordType::AAAA {
                            "2001:db8::7"
                        } else {
                            "127.0.0.1"
                        }
                        .parse()
                        .unwrap(),
                        60,
                    )
                    .unwrap()
                };
                socket.send_to(&response, peer).await.unwrap();
            }
        });
        let service = DnsService::build(&serde_json::json!({"dns": {
            "strategy": strategy, "servers": [
                {"type":"udp", "tag":"boot", "server":"127.0.0.1", "server_port":port},
                {"type":"https", "tag":"doh", "server":"doh.invalid", "domain_resolver":"boot"}
            ], "final":"boot"
        }}))
        .unwrap();
        (service.unwrap(), count, worker)
    }

    #[tokio::test]
    async fn explicit_resolver_reuses_fresh_answers() {
        let (dns, count, worker) = bootstrap_fixture(None, "prefer_ipv4").await;
        let lookup = || dns.resolve_via("boot", "example.test");
        let (first, second) = tokio::join!(lookup(), lookup());
        assert_eq!(first.unwrap().len(), 2);
        assert_eq!(second.unwrap(), lookup().await.unwrap());
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 2);
        worker.abort();
    }

    #[tokio::test]
    async fn bootstrap_singleflight_cache_expiry_and_port_independence() {
        let (service, count, worker) = bootstrap_fixture(None, "ipv4_only").await;
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..32 {
            let service = service.clone();
            tasks.spawn(async move {
                service
                    .resolve_server_addr(&service.servers["doh"], 0)
                    .await
                    .unwrap()
            });
        }
        while let Some(result) = tasks.join_next().await {
            assert_eq!(result.unwrap().ip(), "127.0.0.1".parse::<IpAddr>().unwrap());
        }
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
        let mut other_port = ServerConfig::build(&serde_json::json!({"type":"https","tag":"other","server":"doh.invalid","domain_resolver":"boot"}), "other").unwrap();
        other_port.port = 8443;
        assert_eq!(
            service
                .resolve_server_addr(&other_port, 0)
                .await
                .unwrap()
                .port(),
            8443
        );
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
        let key = ("boot".into(), "doh.invalid".into());
        service
            .server_addrs
            .lock()
            .unwrap()
            .get_mut(&key)
            .unwrap()
            .1 = Instant::now() - SERVER_ADDR_TTL;
        service.resolve_server_addr(&other_port, 0).await.unwrap();
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 2);
        worker.abort();
    }

    #[tokio::test]
    async fn bootstrap_refresh_failure_keeps_last_known_server_address() {
        let (service, _, worker) = bootstrap_fixture(None, "ipv4_only").await;
        let cfg = &service.servers["doh"];
        let original = service.resolve_server_addr(cfg, 0).await.unwrap();
        let key = ("boot".into(), "doh.invalid".into());
        service
            .server_addrs
            .lock()
            .unwrap()
            .get_mut(&key)
            .unwrap()
            .1 = Instant::now() - SERVER_ADDR_TTL - Duration::from_secs(1);
        worker.abort();
        let _ = worker.await;
        let recovered =
            tokio::time::timeout(Duration::from_secs(7), service.resolve_server_addr(cfg, 0))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(recovered, original);
    }

    #[tokio::test]
    async fn bootstrap_different_hosts_do_not_share_a_lock_and_cycles_fail() {
        let (service, _, worker) = bootstrap_fixture(None, "ipv4_only").await;
        let key = ("boot".into(), "doh.invalid".into());
        let lock = service.server_addr_lock(&key);
        let guard = lock.lock().await;
        let mut other = ServerConfig::build(&serde_json::json!({"type":"https","tag":"other","server":"doh.invalid","domain_resolver":"boot"}), "other").unwrap();
        other.server = "other.invalid".into();
        tokio::time::timeout(
            Duration::from_secs(1),
            service.resolve_server_addr(&other, 0),
        )
        .await
        .unwrap()
        .unwrap();
        drop(guard);
        worker.abort();
        let cyclic = DnsService::build(&serde_json::json!({"dns": {"strategy":"ipv4_only",
            "servers":[{"type":"udp","tag":"loop","server":"loop.invalid","domain_resolver":"loop"}], "final":"loop"
        }})).unwrap().unwrap();
        assert!(
            tokio::time::timeout(
                Duration::from_secs(1),
                cyclic.resolve_server_addr(&cyclic.servers["loop"], 0)
            )
            .await
            .unwrap()
            .is_err()
        );
    }

    #[tokio::test]
    async fn bootstrap_one_failed_family_preserves_the_other_without_fallback() {
        for (failed, expected) in [
            (RecordType::A, "2001:db8::7"),
            (RecordType::AAAA, "127.0.0.1"),
        ] {
            let (service, count, worker) = bootstrap_fixture(Some(failed), "prefer_ipv4").await;
            assert_eq!(
                service
                    .resolve_server_addr(&service.servers["doh"], 0)
                    .await
                    .unwrap()
                    .ip(),
                expected.parse::<IpAddr>().unwrap()
            );
            assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 2);
            worker.abort();
        }
        let (service, count, worker) = bootstrap_fixture(Some(RecordType::A), "ipv4_only").await;
        for _ in 0..2 {
            assert!(
                service
                    .resolve_server_addr(&service.servers["doh"], 0)
                    .await
                    .is_err()
            );
        }
        assert_eq!(
            count.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "failed lookups must not be cached"
        );
        assert!(service.server_addrs.lock().unwrap().is_empty());
        worker.abort();
    }

    #[tokio::test]
    async fn response_walk_routes_rulesets_and_responds_to_bypass() {
        use serde_json::json;
        let evaluate = json!({"action":"evaluate", "server":"real"});
        let bypass = json!({"type":"logical", "mode":"and", "action":"respond", "rules":[
            {"source_ip_cidr":"192.0.2.0/24", "domain":"probe.example"},
            {"match_response":true, "ip_cidr":["198.18.0.0/15", "fc00::/18"], "invert":true}
        ]});
        let route_fake = json!({"action":"route", "server":"fake"});
        for (rules, ip, source, expected) in [
            (
                vec![
                    evaluate.clone(),
                    json!({"match_response":true,"rule_set":"addresses","action":"route","server":"fake"}),
                ],
                "203.0.113.7",
                "192.0.2.2",
                "198.18.",
            ),
            (
                vec![
                    evaluate.clone(),
                    json!({"match_response":true,"rule_set":"addresses","action":"route","server":"fake"}),
                ],
                "192.0.2.7",
                "192.0.2.2",
                "192.0.2.7",
            ),
            (
                vec![evaluate.clone(), bypass.clone(), route_fake.clone()],
                "203.0.113.7",
                "192.0.2.2",
                "203.0.113.7",
            ),
            (
                vec![evaluate.clone(), bypass.clone(), route_fake.clone()],
                "203.0.113.7",
                "192.0.3.2",
                "198.18.",
            ),
            (
                vec![evaluate.clone(), bypass.clone(), route_fake.clone()],
                "198.18.0.99",
                "192.0.2.2",
                "198.18.0.2",
            ),
            (
                vec![evaluate.clone(), bypass.clone(), route_fake.clone()],
                "2001:db8::7",
                "192.0.2.2",
                "2001:db8::7",
            ),
            (
                vec![evaluate.clone(), bypass.clone(), route_fake.clone()],
                "fc00::99",
                "192.0.2.2",
                "fc00::",
            ),
            (
                vec![route_fake.clone(), evaluate.clone(), bypass.clone()],
                "203.0.113.7",
                "192.0.2.2",
                "198.18.",
            ),
        ] {
            let root = json!({"route":{"rule_set":[{"type":"inline", "tag":"addresses", "rules":[{"ip_cidr":"203.0.113.0/24"}]}]},
                "dns":{"servers":[{"type":"hosts", "tag":"real", "path":[], "predefined":{"probe.example":[ip]}},
                    {"type":"fakeip","tag":"fake","inet4_range":"198.18.0.0/15","inet6_range":"fc00::/18"}],
                    "rules":rules, "final":"real"}});
            let svc = Arc::new(DnsService::build(&root).unwrap().unwrap());
            let meta = QueryMeta {
                source: Some(source.parse().unwrap()),
                ..Default::default()
            };
            for id in [123, 456] {
                let qtype = if ip.contains(':') {
                    RecordType::AAAA
                } else {
                    RecordType::A
                };
                let query = codec::build_query(id, "probe.example", qtype).unwrap();
                let raw = svc.exchange(&meta, &query, true).await.unwrap();
                assert_eq!(codec::parse_message(&raw).unwrap().id, id);
                assert!(
                    codec::answer_ips(&raw).unwrap()[0]
                        .to_string()
                        .starts_with(expected),
                    "{rules:?} {ip} {source}"
                );
            }
        }
    }

    #[tokio::test]
    async fn respond_without_evaluation_fails() {
        let root = serde_json::json!({"dns":{"servers":[{"type":"local","tag":"l"}],
            "rules":[{"action":"respond"}], "final":"l"}});
        let svc = Arc::new(DnsService::build(&root).unwrap().unwrap());
        let query = codec::build_query(1, "probe.example", RecordType::A).unwrap();
        assert!(
            svc.exchange(&QueryMeta::default(), &query, true)
                .await
                .unwrap_err()
                .to_string()
                .contains("without evaluated response")
        );
    }

    #[tokio::test]
    async fn evaluated_fakeip_response_keeps_its_own_reverse_mapping() {
        let root = serde_json::json!({"dns":{
            "servers":[{"type":"fakeip","tag":"fake","inet4_range":"198.18.0.0/15"}],
            "rules":[{"action":"evaluate","server":"fake"},{"action":"respond"}],
            "final":"fake", "reverse_mapping":true
        }});
        let svc = Arc::new(DnsService::build(&root).unwrap().unwrap());
        let query = codec::build_query(1, "probe.example", RecordType::A).unwrap();
        let raw = svc
            .exchange(&QueryMeta::default(), &query, true)
            .await
            .unwrap();
        let ip = codec::answer_ips(&raw).unwrap()[0];
        assert!(ip.to_string().starts_with("198.18."));
        assert_eq!(svc.reverse_domain(ip), None);
    }

    #[tokio::test]
    async fn evaluated_wire_response_uses_cache_options_and_preserves_id() {
        use serde_json::json;
        for disable_cache in [false, true] {
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let port = socket.local_addr().unwrap().port();
            let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let seen = count.clone();
            let responder = tokio::spawn(async move {
                let mut buf = [0; 512];
                loop {
                    let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
                    seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let (message, _) = codec::parse_query(&buf[..n]).unwrap();
                    let raw =
                        codec::synth_addresses(&message, &["203.0.113.7".parse().unwrap()], 60)
                            .unwrap();
                    socket.send_to(&raw, peer).await.unwrap();
                }
            });
            let svc = Arc::new(DnsService::build(&json!({"dns":{
                "servers":[{"type":"udp","tag":"real","server":"127.0.0.1","server_port":port}],
                "rules":[{"action":"evaluate","server":"real","disable_cache":disable_cache,"rewrite_ttl":42},
                    {"action":"respond"}], "final":"real"
            }})).unwrap().unwrap());
            for id in [123, 456] {
                let query = codec::build_query(id, "probe.example", RecordType::A).unwrap();
                let raw = svc
                    .exchange(&QueryMeta::default(), &query, true)
                    .await
                    .unwrap();
                let response = codec::parse_message(&raw).unwrap();
                assert_eq!(response.id, id);
                assert_eq!(response.answers[0].ttl, 42);
                assert_eq!(
                    codec::answer_ips(&raw).unwrap(),
                    vec!["203.0.113.7".parse::<std::net::IpAddr>().unwrap()]
                );
            }
            assert_eq!(
                count.load(std::sync::atomic::Ordering::SeqCst),
                if disable_cache { 2 } else { 1 }
            );
            responder.abort();
        }
    }

    #[tokio::test]
    async fn evaluation_is_query_local_and_latest_answer_wins() {
        let root = serde_json::json!({"dns":{
            "servers":[{"type":"hosts","tag":"first","path":[],"predefined":{"probe.example":["203.0.113.7"]}},
                {"type":"hosts","tag":"second","path":[],"predefined":{"probe.example":["192.0.2.7"]}}],
            "rules":[{"domain":"probe.example","action":"evaluate","server":"first"},
                {"domain":"probe.example","action":"evaluate","server":"second"}, {"action":"respond"}], "final":"first"
        }});
        let svc = Arc::new(DnsService::build(&root).unwrap().unwrap());
        let query = codec::build_query(1, "probe.example", RecordType::A).unwrap();
        let raw = svc
            .exchange(&QueryMeta::default(), &query, true)
            .await
            .unwrap();
        assert_eq!(
            codec::answer_ips(&raw).unwrap(),
            vec!["192.0.2.7".parse::<std::net::IpAddr>().unwrap()]
        );
        let other = codec::build_query(2, "other.example", RecordType::A).unwrap();
        assert!(
            svc.exchange(&QueryMeta::default(), &other, true)
                .await
                .is_err()
        );
    }

    #[test]
    fn strategy_parse() {
        assert_eq!(
            Strategy::parse("prefer_ipv4").unwrap(),
            Strategy::PreferIPv4
        );
        assert_eq!(Strategy::parse("").unwrap(), Strategy::AsIs);
        assert!(Strategy::parse("bogus").is_err());
    }

    #[test]
    fn build_minimal() {
        let root = serde_json::json!({
            "dns": {
                "servers": [
                    {"type": "udp", "tag": "u", "server": "127.0.0.1"},
                    {"type": "fakeip", "tag": "f", "inet4_range": "198.18.0.0/15"}
                ],
                "rules": [
                    {"action": "route", "server": "f", "domain_suffix": ["x.test"]}
                ],
                "final": "u",
                "strategy": "prefer_ipv4"
            }
        });
        let svc = DnsService::build(&root).unwrap().expect("service");
        assert_eq!(svc.final_tag, "u");
        assert_eq!(svc.strategy, Strategy::PreferIPv4);
        assert_eq!(svc.rules.len(), 1);
        assert!(svc.fakeip_stores().len() == 1);
    }

    #[tokio::test]
    async fn a_local_server_hands_mdns_zones_to_the_lan() {
        // the mdns server names an interface that does not exist, so the query
        // fails with the mDNS error instead of quietly falling through to the
        // system resolver -- which is how we know the hand-off happened
        let root = serde_json::json!({
            "dns": {
                "servers": [
                    {"type": "mdns", "tag": "m", "interface": "no-such-interface"},
                    {"type": "local", "tag": "l"}
                ],
                "final": "l",
                "disable_cache": true
            }
        });
        let svc = Arc::new(DnsService::build(&root).unwrap().expect("service"));
        let meta = QueryMeta {
            inbound: Some("dns-in".into()),
            source: None,
            network: Some("udp".into()),
        };
        let query = codec::build_query(1, "printer.local", RecordType::A).expect("query");
        let err = svc
            .exchange(&meta, &query, true)
            .await
            .expect_err("no interface, no mDNS answer");
        assert!(
            err.to_string().contains("missing usable mDNS interfaces"),
            "{err}"
        );
    }

    #[test]
    fn optimistic_conflicts() {
        let root = serde_json::json!({
            "dns": {
                "servers": [{"type": "udp", "tag": "u", "server": "127.0.0.1"}],
                "disable_cache": true,
                "optimistic": true
            }
        });
        let err = match DnsService::build(&root) {
            Err(e) => e.to_string(),
            Ok(_) => panic!("optimistic must conflict with disable_cache"),
        };
        assert!(err.contains("optimistic"), "{err}");
    }

    /// A udp server on `port` that answers every query with an empty TC=1
    /// reply, next to a tcp server on the same port that answers in full.
    async fn truncating_upstream() -> (
        u16,
        Arc<std::sync::atomic::AtomicUsize>,
        Arc<std::sync::atomic::AtomicUsize>,
        Vec<tokio::task::JoinHandle<()>>,
    ) {
        let (udp, tcp) = loop {
            let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let port = udp.local_addr().unwrap().port();
            if let Ok(tcp) = tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
                break (udp, tcp);
            }
        };
        let port = udp.local_addr().unwrap().port();
        let udp_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let tcp_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = udp_count.clone();
        let udp_worker = tokio::spawn(async move {
            let mut buf = vec![0; 4096];
            loop {
                let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                // the question echoed back as a reply with TC set, no answers
                let mut reply = buf[..n].to_vec();
                reply[2] |= 0x82;
                udp.send_to(&reply, peer).await.unwrap();
            }
        });
        let seen = tcp_count.clone();
        let tcp_worker = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            loop {
                let (mut stream, _) = tcp.accept().await.unwrap();
                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut len = [0u8; 2];
                stream.read_exact(&mut len).await.unwrap();
                let mut query = vec![0u8; u16::from_be_bytes(len) as usize];
                stream.read_exact(&mut query).await.unwrap();
                let (message, _) = codec::parse_query(&query).unwrap();
                let raw = codec::synth_addresses(
                    &message,
                    &[
                        "203.0.113.1".parse().unwrap(),
                        "203.0.113.2".parse().unwrap(),
                    ],
                    60,
                )
                .unwrap();
                let mut framed = (raw.len() as u16).to_be_bytes().to_vec();
                framed.extend_from_slice(&raw);
                stream.write_all(&framed).await.unwrap();
            }
        });
        (port, udp_count, tcp_count, vec![udp_worker, tcp_worker])
    }

    #[tokio::test]
    async fn a_truncated_udp_answer_is_retried_over_tcp_and_never_cached() {
        let (port, udp_count, tcp_count, workers) = truncating_upstream().await;
        let svc = Arc::new(
            DnsService::build(&serde_json::json!({"dns":{
                "servers":[{"type":"udp","tag":"real","server":"127.0.0.1","server_port":port}],
                "final":"real"
            }}))
            .unwrap()
            .unwrap(),
        );
        let full = vec![
            "203.0.113.1".parse::<IpAddr>().unwrap(),
            "203.0.113.2".parse::<IpAddr>().unwrap(),
        ];
        for id in [123, 456] {
            let query = codec::build_query(id, "big.example", RecordType::A).unwrap();
            let raw = svc
                .exchange(&QueryMeta::default(), &query, true)
                .await
                .unwrap();
            assert_eq!(codec::parse_message(&raw).unwrap().id, id);
            assert!(
                !tc_set(&raw),
                "query {id}: a truncated answer reached the client"
            );
            assert_eq!(codec::answer_ips(&raw).unwrap(), full, "query {id}");
        }
        // the second query came from the cache, which holds the tcp answer
        assert_eq!(udp_count.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(tcp_count.load(std::sync::atomic::Ordering::SeqCst), 1);
        for worker in workers {
            worker.abort();
        }
    }

    fn tc_set(raw: &[u8]) -> bool {
        raw[2] & 0x02 != 0
    }

    #[tokio::test]
    async fn a_cached_answer_goes_out_with_the_ttl_it_has_left() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();
        let responder = tokio::spawn(async move {
            let mut buf = [0; 512];
            loop {
                let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
                let (message, _) = codec::parse_query(&buf[..n]).unwrap();
                let raw = codec::synth_addresses(&message, &["203.0.113.7".parse().unwrap()], 60)
                    .unwrap();
                socket.send_to(&raw, peer).await.unwrap();
            }
        });
        let svc = Arc::new(
            DnsService::build(&serde_json::json!({"dns":{
                "servers":[{"type":"udp","tag":"real","server":"127.0.0.1","server_port":port}],
                "final":"real"
            }}))
            .unwrap()
            .unwrap(),
        );
        let ttl = |raw: &[u8]| codec::parse_message(raw).unwrap().answers[0].ttl;
        let query = codec::build_query(1, "ttl.example", RecordType::A).unwrap();
        let first = svc
            .exchange(&QueryMeta::default(), &query, true)
            .await
            .unwrap();
        assert_eq!(ttl(&first), 60);
        tokio::time::sleep(Duration::from_millis(2100)).await;
        let query = codec::build_query(2, "ttl.example", RecordType::A).unwrap();
        let cached = svc
            .exchange(&QueryMeta::default(), &query, true)
            .await
            .unwrap();
        // reference `loadResponse`: whole seconds left, rounded down
        assert!(
            (55..=57).contains(&ttl(&cached)),
            "served ttl {} after 2.1 s of a 60 s answer",
            ttl(&cached)
        );
        responder.abort();
    }

    /// A udp server that counts queries and answers none of the first `mute`.
    async fn muted_upstream(
        mute: usize,
    ) -> (
        u16,
        Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = count.clone();
        let worker = tokio::spawn(async move {
            let mut buf = [0; 512];
            loop {
                let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
                if seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < mute {
                    continue;
                }
                let (message, _) = codec::parse_query(&buf[..n]).unwrap();
                let raw = codec::synth_addresses(&message, &["203.0.113.7".parse().unwrap()], 60)
                    .unwrap();
                socket.send_to(&raw, peer).await.unwrap();
            }
        });
        (port, count, worker)
    }

    #[tokio::test]
    async fn query_flags_and_edns_separate_cached_and_inflight_answers() {
        use std::sync::atomic::Ordering;

        let (port, count, worker) = muted_upstream(0).await;
        let svc = Arc::new(
            DnsService::build(&serde_json::json!({"dns":{
                "servers":[{"type":"udp","tag":"real","server":"127.0.0.1","server_port":port}],
                "final":"real"
            }}))
            .unwrap()
            .unwrap(),
        );
        let plain = codec::build_query(1, "flags.test", RecordType::A).unwrap();
        let mut checking_disabled = plain.clone();
        checking_disabled[3] |= 0x10;
        let mut dnssec = plain.clone();
        dnssec[11] = 1;
        // Root name, OPT, payload size 1232, DO flag, empty options.
        dnssec.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0]);
        let subnet = |network| {
            let mut query = plain.clone();
            query[11] = 1;
            // EDNS client subnet: IPv4, /24, three address octets.
            query.extend_from_slice(&[
                0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 11, 0, 8, 0, 7, 0, 1, 24, 0, 10, network, 0,
            ]);
            query
        };
        let east = subnet(1);
        let west = subnet(2);
        let meta = QueryMeta::default();
        let replies = tokio::try_join!(
            svc.exchange(&meta, &plain, true),
            svc.exchange(&meta, &checking_disabled, true),
            svc.exchange(&meta, &dnssec, true),
            svc.exchange(&meta, &east, true),
            svc.exchange(&meta, &west, true),
        );
        replies.unwrap();
        assert_eq!(count.load(Ordering::SeqCst), 5);
        for mut query in [plain, checking_disabled, dnssec, east, west] {
            query[..2].copy_from_slice(&42u16.to_be_bytes());
            let raw = svc.exchange(&meta, &query, true).await.unwrap();
            assert_eq!(codec::parse_message(&raw).unwrap().id, 42);
        }
        assert_eq!(count.load(Ordering::SeqCst), 5);
        worker.abort();
    }

    #[test]
    fn reverse_mapping_evicts_only_the_least_recently_used_address() {
        let svc = DnsService::build(&serde_json::json!({"dns":{
            "servers":[{"type":"local","tag":"local"}],"reverse_mapping":true
        }}))
        .unwrap()
        .unwrap();
        let wire = codec::build_query(1, "reverse.example", RecordType::A).unwrap();
        let (query, _) = codec::parse_query(&wire).unwrap();
        let ip = |i: usize| IpAddr::from(std::net::Ipv4Addr::from(0x0a000001 + i as u32));
        let record = |i| {
            let raw = codec::synth_address(&query, ip(i), 600).unwrap();
            svc.record_reverse(&raw, false);
        };
        for i in 0..REVERSE_CAPACITY {
            record(i);
        }
        assert!(svc.reverse_domain(ip(0)).is_some());
        record(REVERSE_CAPACITY);
        assert!(svc.reverse_domain(ip(0)).is_some());
        assert!(svc.reverse_domain(ip(1)).is_none());
        assert!(svc.reverse_domain(ip(REVERSE_CAPACITY)).is_some());
    }

    #[tokio::test]
    async fn concurrent_identical_queries_share_one_failed_exchange() {
        let (port, count, worker) = muted_upstream(usize::MAX).await;
        let svc = Arc::new(
            DnsService::build(&serde_json::json!({"dns":{
                "servers":[{"type":"udp","tag":"real","server":"127.0.0.1","server_port":port,
                    "timeout":"300ms"}],
                "final":"real"
            }}))
            .unwrap()
            .unwrap(),
        );
        let started = Instant::now();
        let mut tasks = tokio::task::JoinSet::new();
        for id in 1..=4u16 {
            let svc = svc.clone();
            tasks.spawn(async move {
                let query = codec::build_query(id, "down.example", RecordType::A).unwrap();
                let result = svc.exchange(&QueryMeta::default(), &query, true).await;
                (result.is_err(), started.elapsed())
            });
        }
        while let Some(joined) = tasks.join_next().await {
            let (failed, elapsed) = joined.unwrap();
            assert!(failed);
            // one 300 ms timeout for all of them, not one after another
            assert!(
                elapsed < Duration::from_millis(750),
                "a waiting query failed after {elapsed:?}"
            );
        }
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
        worker.abort();
    }

    #[tokio::test]
    async fn an_uncached_query_does_not_wait_behind_one_in_flight() {
        // the first query is never answered; the probe after it should be
        let (port, _, worker) = muted_upstream(1).await;
        let svc = Arc::new(
            DnsService::build(&serde_json::json!({"dns":{
                "servers":[{"type":"udp","tag":"real","server":"127.0.0.1","server_port":port,
                    "timeout":"1s"}],
                "rules":[{"inbound":"probe","action":"route","server":"real","disable_cache":true}],
                "final":"real"
            }}))
            .unwrap()
            .unwrap(),
        );
        let stuck = {
            let svc = svc.clone();
            tokio::spawn(async move {
                let query = codec::build_query(1, "example.com", RecordType::A).unwrap();
                svc.exchange(&QueryMeta::default(), &query, true).await
            })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        let probe = QueryMeta {
            inbound: Some("probe".into()),
            ..Default::default()
        };
        let query = codec::build_query(2, "example.com", RecordType::A).unwrap();
        let started = Instant::now();
        let raw = svc.exchange(&probe, &query, true).await.unwrap();
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "the uncached probe waited {:?} behind the stuck query",
            started.elapsed()
        );
        assert_eq!(codec::parse_message(&raw).unwrap().id, 2);
        assert!(stuck.await.unwrap().is_err());
        worker.abort();
    }
}
