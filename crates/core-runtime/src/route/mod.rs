//! Routing engine: rule walk with actions (route / route-options / reject /
//! hijack-dns / sniff / resolve), connection context, and outbound dispatch.

pub mod mmap_set;
pub mod neighbor;
pub mod process;
pub mod rule;
pub mod rule_set;
mod rule_set_cache;
pub mod rule_set_index;
pub mod rule_set_remote;
pub mod sniff;
pub(crate) mod sniff_bittorrent;
mod sniff_quic;

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;

pub use crate::inbound::Target;
pub use rule::{
    Action, RejectFlood, RejectMethod, ResolveAction, RouteOptions, Rule, apply_route_options,
};

use crate::dns::{self, QueryMeta};
use crate::inbound::Conn;
use crate::logging;
use crate::outbound::block::Block;
use crate::outbound::direct::Direct;
use crate::outbound::hysteria2::Hysteria2;
#[cfg(not(feature = "forkop-client-lite"))]
use crate::outbound::masque::Masque;
use crate::outbound::proxy::{HttpOut, Selector};
use crate::outbound::secure::{Trojan, Vless};
use crate::outbound::socks5::Socks5;
#[cfg(not(feature = "forkop-client-lite"))]
use crate::outbound::tailscale::Tailscale;
use crate::outbound::urltest::Urltest;
use crate::outbound::wireguard::{PreparedWireGuardSockets, WireGuard};
use crate::outbound::xray_balancer::XrayBalancer;
use crate::outbound::xray_observatory::Observatory;

pub(crate) struct UdpConnection {
    pub(crate) socket: UdpSocket,
    /// Address used by the outbound when known. A proxy can resolve a name remotely.
    pub(crate) destination: Option<SocketAddr>,
}

/// Result of a completed rule walk for one connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Outbound(usize),
    HijackDns,
}

/// Sniff outcome recorded on the context for duplicate-skip logic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SniffError {
    NeedMore,
    Failed(String),
}

/// Per-connection metadata visible to rule matchers and actions.
#[derive(Debug, Clone)]
pub struct ConnContext {
    pub inbound: Option<String>,
    pub source: SocketAddr,
    pub destination: Target,
    pub origin_destination: Option<Target>,
    pub network: &'static str,
    /// DNS question type when matching a DNS query against a headless rule.
    pub query_type: Option<u16>,
    pub protocol: Option<String>,
    pub domain: Option<String>,
    /// Original DNS name recovered from FakeIP; sniff/resolve may replace the other names.
    pub fakeip_domain: Option<String>,
    pub auth_user: Option<String>,
    pub client: Option<String>,
    pub destination_addresses: Vec<IpAddr>,
    pub fakeip: bool,
    pub sniff_prefix: Vec<u8>,
    pub sniff_error: Option<SniffError>,
    pub sniffer_names: Vec<String>,
    pub sniff_timeout: Option<Duration>,
    pub ip_version: Option<u8>,
    pub route_original_destination: Option<Target>,
    /// Clash connection view: the rule that produced the decision.
    pub matched_rule: Option<(String, String)>,
    /// `route.find_neighbor`: the client's hardware address, when the
    /// neighbour tables know it.
    pub source_mac: Option<neighbor::MacAddr>,
    /// `route.find_neighbor`: the client's DHCP hostname.
    pub source_hostname: Option<String>,
    /// `route.find_process`: the process that opened the connection.
    pub process: Option<process::ProcessInfo>,
    pub udp_timeout: Option<Duration>,
    pub udp_disable_domain_unmapping: Option<bool>,
    pub tls_fragment: Option<bool>,
    pub tls_record_fragment: Option<bool>,
}

use std::net::IpAddr;

impl Default for ConnContext {
    fn default() -> Self {
        Self {
            inbound: None,
            source: SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0),
            destination: Target::Ip(SocketAddr::new(
                IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                0,
            )),
            origin_destination: None,
            network: "tcp",
            query_type: None,
            protocol: None,
            domain: None,
            fakeip_domain: None,
            auth_user: None,
            client: None,
            destination_addresses: Vec::new(),
            fakeip: false,
            sniff_prefix: Vec::new(),
            sniff_error: None,
            sniffer_names: Vec::new(),
            sniff_timeout: None,
            ip_version: None,
            route_original_destination: None,
            matched_rule: None,
            source_mac: None,
            source_hostname: None,
            process: None,
            udp_timeout: None,
            udp_disable_domain_unmapping: None,
            tls_fragment: None,
            tls_record_fragment: None,
        }
    }
}

impl ConnContext {
    pub fn new(
        inbound: &str,
        source: SocketAddr,
        destination: Target,
        network: &'static str,
    ) -> Self {
        Self {
            inbound: Some(inbound.to_string()),
            source,
            destination,
            network,
            ..Default::default()
        }
    }
}

// A TCP socket deadline alone does not bound TLS/transport negotiation or
// pooled capacity waits. This budget ends when a usable tunnel is returned;
// it never limits established TCP/UDP session lifetime.
const OUTBOUND_SETUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// Retain an explicit TCP dial budget and allow transport setup on top of it.
/// Groups inherit their longest member budget; sequential chains/detours add
/// their budgets. Resolve from config so every protocol shares this policy.
fn outbound_setup_budgets(root: &Value) -> anyhow::Result<Vec<std::time::Duration>> {
    use std::time::Duration;
    let configs: Vec<&Value> = ["outbounds", "endpoints"]
        .iter()
        .flat_map(|key| {
            root.get(key)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
        })
        .collect();
    let tags: HashMap<&str, usize> = configs
        .iter()
        .enumerate()
        .filter_map(|(i, c)| c.get("tag").and_then(Value::as_str).map(|tag| (tag, i)))
        .collect();
    let first_handler = configs
        .iter()
        .position(|config| config.get("type").and_then(Value::as_str) != Some("xray_balancer"));
    let mut own = Vec::new();
    for config in &configs {
        let mut options = serde_json::Map::new();
        if let Some(value) = config.get("connect_timeout") {
            options.insert("connect_timeout".into(), value.clone());
        }
        let explicit = crate::outbound::dial::DialOptions::parse(&options)?.connect_timeout;
        own.push(OUTBOUND_SETUP_TIMEOUT.saturating_add(explicit.unwrap_or(Duration::ZERO)));
    }
    fn visit(
        i: usize,
        configs: &[&Value],
        tags: &HashMap<&str, usize>,
        own: &[Duration],
        first_handler: Option<usize>,
        path: &mut Vec<usize>,
        memo: &mut [Option<Duration>],
    ) -> Duration {
        if let Some(budget) = memo[i] {
            return budget;
        }
        if path.contains(&i) {
            return OUTBOUND_SETUP_TIMEOUT;
        }
        path.push(i);
        let c = configs[i];
        let kind = c.get("type").and_then(Value::as_str).unwrap_or("");
        let mut budget = own[i];
        if matches!(kind, "selector" | "urltest" | "xray_balancer") {
            let fallback = if kind == "xray_balancer" {
                ["fallback", "default"]
                    .into_iter()
                    .filter_map(|field| c.get(field).and_then(Value::as_str))
                    .find_map(|tag| tags.get(tag).copied())
                    .or(first_handler)
            } else {
                None
            };
            let children = c
                .get("outbounds")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str().and_then(|tag| tags.get(tag).copied()))
                .chain(fallback);
            let mut group = Duration::ZERO;
            for child in children {
                let next = visit(child, configs, tags, own, first_handler, path, memo);
                group = group.max(next);
            }
            budget = budget.max(group);
        }
        if let Some(&detour) = c
            .get("detour")
            .and_then(Value::as_str)
            .and_then(|tag| tags.get(tag))
        {
            budget =
                budget.saturating_add(visit(detour, configs, tags, own, first_handler, path, memo));
        }
        path.pop();
        memo[i] = Some(budget);
        budget
    }
    let mut memo = vec![None; configs.len()];
    Ok((0..configs.len())
        .map(|i| {
            visit(
                i,
                &configs,
                &tags,
                &own,
                first_handler,
                &mut Vec::new(),
                &mut memo,
            )
        })
        .collect())
}

pub enum Outbound {
    Direct(Direct),
    Block(Block),
    Http(HttpOut),
    Socks5(Socks5),
    Vless(Vless),
    Trojan(Trojan),
    Hysteria2(Hysteria2),
    #[cfg(not(feature = "forkop-client-lite"))]
    Masque(Masque),
    WireGuard(Arc<WireGuard>),
    Urltest(Urltest),
    XrayBalancer(XrayBalancer),
    Selector(Selector),
    #[cfg(not(feature = "forkop-client-lite"))]
    Tailscale(Tailscale),
}

impl Outbound {
    pub async fn connect(&self, router: &Router, target: &Target) -> io::Result<Conn> {
        match self {
            Outbound::Direct(direct) => direct
                .connect(target)
                .await
                .map(|s| Conn::Plain(Box::new(s))),
            Outbound::Block(block) => block
                .connect(target)
                .await
                .map(|s| Conn::Plain(Box::new(s))),
            Outbound::Http(http) => http.connect(target).await.map(Conn::Plain),
            Outbound::Socks5(socks) => socks.connect(target).await.map(Conn::Plain),
            Outbound::Vless(vless) => vless.connect(target).await.map(Conn::Plain),
            Outbound::Trojan(trojan) => trojan.connect(target).await.map(Conn::Plain),
            Outbound::Hysteria2(hy2) => hy2.connect(target).await.map(Conn::Plain),
            #[cfg(not(feature = "forkop-client-lite"))]
            Outbound::Masque(masque) => masque.connect(target).await.map(Conn::Plain),
            Outbound::WireGuard(wg) => wg.connect(target).await.map(Conn::Plain),
            Outbound::Urltest(urltest) => urltest.connect(router, target).await,
            Outbound::XrayBalancer(group) => {
                router
                    .connect_index(group.pick(&router.inner())?, target)
                    .await
            }
            Outbound::Selector(selector) => selector.connect(router, target).await,
            #[cfg(not(feature = "forkop-client-lite"))]
            Outbound::Tailscale(ts) => ts.connect(target).await.map(Conn::Plain),
        }
    }

    /// UDP dial; only outbounds that can carry datagrams implement it.
    pub async fn connect_udp(&self, router: &Router, target: &Target) -> io::Result<UdpSocket> {
        Ok(self
            .connect_udp_with_destination(router, target)
            .await?
            .socket)
    }

    async fn connect_udp_with_destination(
        &self,
        router: &Router,
        target: &Target,
    ) -> io::Result<UdpConnection> {
        let address = match target {
            Target::Ip(address) => Some(*address),
            Target::Domain(..) => None,
        };
        let (socket, destination) = match self {
            Outbound::Direct(direct) => {
                let socket = direct.connect_udp(target).await?;
                let destination = address.or_else(|| socket.peer_addr().ok());
                (socket, destination)
            }
            Outbound::Hysteria2(hy2) => (hy2.connect_udp(target).await?, address),
            #[cfg(not(feature = "forkop-client-lite"))]
            Outbound::Masque(masque) => {
                let (socket, destination) = masque.connect_udp_with_destination(target).await?;
                (socket, Some(destination))
            }
            Outbound::Vless(vless) => (vless.connect_udp(target).await?, address),
            Outbound::Trojan(trojan) => (trojan.connect_udp(target).await?, address),
            Outbound::Socks5(socks) => (socks.connect_udp(target).await?, address),
            Outbound::WireGuard(wg) => {
                let (socket, destination) = wg.connect_udp_with_destination(target).await?;
                (socket, Some(destination))
            }
            Outbound::Block(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "blocked by outbound",
                ));
            }
            Outbound::Selector(selector) => {
                return selector.connect_udp_with_destination(router, target).await;
            }
            Outbound::Urltest(urltest) => {
                return urltest.connect_udp_with_destination(router, target).await;
            }
            Outbound::XrayBalancer(group) => {
                return router
                    .connect_udp_with_destination(group.pick(&router.inner())?, target)
                    .await;
            }
            #[cfg(not(feature = "forkop-client-lite"))]
            Outbound::Tailscale(ts) => {
                let (socket, destination) = ts.connect_udp_with_destination(target).await?;
                (socket, Some(destination))
            }
            _ => return Err(io::Error::other("udp not supported by this outbound")),
        };
        Ok(UdpConnection {
            socket,
            destination,
        })
    }

    pub fn apply_dial_defaults(
        &mut self,
        default_mark: Option<u32>,
        default_interface: Option<&str>,
    ) {
        let apply = |dial: &mut crate::outbound::dial::DialOptions| {
            if dial.routing_mark.is_none() {
                dial.routing_mark = default_mark;
            }
            if dial.bind_interface.is_none() {
                dial.bind_interface = default_interface.map(str::to_string);
            }
        };

        match self {
            Outbound::Direct(d) => apply(&mut d.dial),
            Outbound::Vless(v) => apply(&mut v.dial),
            Outbound::Trojan(t) => apply(&mut t.dial),
            Outbound::Http(h) => apply(&mut h.dial),
            Outbound::Socks5(s) => apply(&mut s.dial),
            _ => {}
        }
    }

    fn build(obj: &Value, at: &str) -> anyhow::Result<Outbound> {
        let ty = obj
            .get("type")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("{at}: missing type"))?;
        if ty == "xray_balancer" {
            return Ok(Outbound::XrayBalancer(XrayBalancer::build(obj, at)?));
        }
        let obj = obj
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("{at}: must be an object"))?;
        core_config::validate::check_proxy_detour(ty, obj, at).map_err(anyhow::Error::msg)?;
        match ty {
            "direct" => Ok(Outbound::Direct(Direct::build(obj, at)?)),
            "block" => Ok(Outbound::Block(Block)),
            "http" => Ok(Outbound::Http(HttpOut::build(obj, at)?)),
            "socks" => Ok(Outbound::Socks5(Socks5::build(obj, at)?)),
            "vless" => Ok(Outbound::Vless(Vless::build(obj, at)?)),
            "trojan" => Ok(Outbound::Trojan(Trojan::build(obj, at)?)),
            "hysteria2" => Ok(Outbound::Hysteria2(Hysteria2::build(obj, at)?)),
            #[cfg(not(feature = "forkop-client-lite"))]
            "masque" => Ok(Outbound::Masque(Masque::build(obj, at)?)),
            "urltest" => Ok(Outbound::Urltest(Urltest::build(obj, at)?)),
            "selector" => Ok(Outbound::Selector(Selector::build(obj, at)?)),
            "chain" => {
                anyhow::bail!("{at}: multi-hop chain outbound is unsupported; use explicit detours")
            }
            other => Err(anyhow::anyhow!(
                "{at}: outbound type {other:?} not implemented yet"
            )),
        }
    }
}

/// Whether TSRS can hold `rules` as they are. When it cannot, the set is
/// loaded into memory instead, and the log says why.
pub(crate) fn mmap_keeps(rules: &[Value], tags: &[String]) -> bool {
    match mmap_set::tsrs_unsupported(rules) {
        None => true,
        Some(reason) => {
            logging::warn(format_args!(
                "rule-set {}: mmap cannot keep {reason}, using memory rules",
                tags.join(",")
            ));
            false
        }
    }
}

/// `route` section fields accepted by check but not yet honored at runtime.
/// `route.rule_set`: the inline, local and remote variants. Inline and local
/// sets load here; a remote set needs the downloader and is reported instead of
/// being silently ignored.
pub(crate) fn build_rule_sets(
    route: &serde_json::Map<String, Value>,
    clients: &crate::http_client::Registry,
) -> anyhow::Result<rule_set::RuleSetRegistry> {
    build_rule_sets_reusing(route, clients, None, false)
}

/// Build `route.rule_set`, sharing inline and local sets that `previous`
/// already built from the same entry and the same file.
pub(crate) fn build_rule_sets_reusing(
    route: &serde_json::Map<String, Value>,
    clients: &crate::http_client::Registry,
    previous: Option<&rule_set::RuleSetRegistry>,
    check_deferred_srs: bool,
) -> anyhow::Result<rule_set::RuleSetRegistry> {
    let mut registry = rule_set::RuleSetRegistry::new();
    let mut remotes = rule_set_remote::RemoteRegistry::new();
    let Some(list) = route.get("rule_set").filter(|value| !value.is_null()) else {
        return Ok(registry);
    };
    let entries = list
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("route.rule_set: must be an array"))?;
    for (i, entry) in entries.iter().enumerate() {
        let at = format!("route.rule_set[{i}]");
        let entry = entry
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("{at}: must be an object"))?;
        let ty = entry
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("inline");
        let tags = rule_set_tags(entry, &at)?;
        let use_mmap = entry.get("mmap").and_then(Value::as_bool).unwrap_or(false);
        let mode_str = entry.get("mode").and_then(Value::as_str).unwrap_or("auto");
        let mode = match mode_str {
            "memory" => mmap_set::MmapMode::Memory,
            "mmap" => mmap_set::MmapMode::Mmap,
            _ => mmap_set::MmapMode::Auto,
        };
        let origin = match ty {
            "inline" => rule_set::RuleSetOrigin::new(entry, None),
            "local" => {
                let path = entry.get("path").and_then(Value::as_str).unwrap_or("");
                rule_set::RuleSetOrigin::new(entry, Some(&resolve_rule_set_path(path, &tags)))
            }
            _ => None,
        };
        if let (Some(origin), Some(previous)) = (&origin, previous)
            && let Some(set) = previous.reusable(origin)
        {
            logging::info(format_args!("kept unchanged rule-set {}", tags.join(",")));
            registry.insert_built(set, Some(origin.clone()));
            continue;
        }

        match ty {
            "inline" => {
                let rules = entry
                    .get("rules")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                if use_mmap && mmap_keeps(&rules, &tags) {
                    let mut compiler = mmap_set::RuleSetCompiler::new();
                    let tsrs_bytes = compiler.compile(&rules)?;
                    let cache_file = entry.get("cache_file").and_then(Value::as_str);
                    let target_path = if let Some(cf) = cache_file {
                        std::path::PathBuf::from(cf)
                    } else {
                        rule_set_remote::default_tsrs_cache_path(&tags[0])
                    };
                    let mmap_set =
                        Arc::new(registry.stage_mmap(&target_path, &tsrs_bytes, mode)?);
                    logging::info(format_args!(
                        "compiled and mmapped inline rule-set {}",
                        tags.join(",")
                    ));
                    registry.insert_built(
                        std::sync::Arc::new(rule_set::RuleSet::new_with_mmap(tags, mmap_set)),
                        origin.clone(),
                    );
                } else {
                    let set = rule_set::RuleSet::new(tags, rules)
                        .map_err(|err| anyhow::anyhow!("{at}: {err}"))?;
                    logging::info(format_args!("loaded rule-set {}", set.tags().join(",")));
                    registry.insert_built(std::sync::Arc::new(set), origin.clone());
                }
            }
            "local" => {
                let path = entry.get("path").and_then(Value::as_str).unwrap_or("");
                let resolved_path = resolve_rule_set_path(path, &tags);
                use std::io::{Read, Seek};
                let read_error = |err| anyhow::anyhow!("{at}: read {path}: {err}");
                let mut file = std::fs::File::open(&resolved_path).map_err(read_error)?;
                let deferred =
                    check_deferred_srs && core_config::validate::can_defer_local_srs_payload(entry);
                let origin = if deferred {
                    // Attribute this candidate to the file descriptor we read,
                    // even if a writer has replaced the path since the first stat.
                    rule_set::RuleSetOrigin::from_open_file(entry, &file)
                } else {
                    origin
                };
                let mut data = Vec::with_capacity(4);
                (&mut file)
                    .take(4)
                    .read_to_end(&mut data)
                    .map_err(read_error)?;
                if data == b"TSRS" {
                    file.rewind().map_err(read_error)?;
                    let mmap_set = std::sync::Arc::new(mmap_set::MmapRuleSet::from_file(
                        file,
                        resolved_path.as_ref(),
                        mode,
                    )?);
                    logging::info(format_args!(
                        "loaded rule-set {} via mmap from {}",
                        tags.join(","),
                        resolved_path
                    ));
                    registry.insert_built(
                        std::sync::Arc::new(rule_set::RuleSet::new_with_mmap(tags, mmap_set)),
                        origin.clone(),
                    );
                } else {
                    file.read_to_end(&mut data).map_err(read_error)?;
                    if deferred
                        && let Some(origin) = &origin
                        && !origin.matches_open_file(&file)
                    {
                        anyhow::bail!("{at}: rule-set file changed while reading");
                    }
                    drop(file);
                    let rules = if deferred {
                        rule_set::RuleSetSource::Srs(
                            core_config::validate::read_checked_srs(&data, &at)
                                .map_err(anyhow::Error::msg)?,
                        )
                    } else {
                        parse_rule_set_payload(&data, entry, &at, use_mmap)?
                    };
                    // the file is not needed once decoded
                    drop(data);
                    if use_mmap
                        && let rule_set::RuleSetSource::Json(rules) = &rules
                        && mmap_keeps(rules, &tags)
                    {
                        let mut compiler = mmap_set::RuleSetCompiler::new();
                        let tsrs_bytes = compiler.compile(rules)?;
                        let cache_file = entry.get("cache_file").and_then(Value::as_str);
                        let target_path = if let Some(cf) = cache_file {
                            std::path::PathBuf::from(cf)
                        } else {
                            rule_set_remote::default_tsrs_cache_path(&tags[0])
                        };
                        let mmap_set =
                            Arc::new(registry.stage_mmap(&target_path, &tsrs_bytes, mode)?);
                        logging::info(format_args!(
                            "compiled and mmapped rule-set {} ({} rules)",
                            tags.join(","),
                            rules.len()
                        ));
                        registry.insert_built(
                            std::sync::Arc::new(rule_set::RuleSet::new_with_mmap(tags, mmap_set)),
                            origin.clone(),
                        );
                    } else {
                        let set = rule_set::RuleSet::from_source(tags, rules)
                            .map_err(|err| anyhow::anyhow!("{at}: {err}"))?;
                        logging::info(format_args!("loaded rule-set {}", set.tags().join(",")));
                        registry.insert_built(std::sync::Arc::new(set), origin.clone());
                    }
                }
            }
            "remote" => {
                let url = entry
                    .get("url")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .replace("{tag}", &tags[0]);
                if url.is_empty() {
                    anyhow::bail!("{at}: missing url");
                }
                let client_spec = entry.get("http_client").filter(|v| !v.is_null());
                let detour = entry
                    .get("download_detour")
                    .and_then(Value::as_str)
                    .filter(|tag| !tag.is_empty());
                let client = if client_spec.is_some() {
                    if detour.is_some() {
                        anyhow::bail!(
                            "{at}: http_client is conflict with deprecated download_detour field"
                        );
                    }
                    let spec = clients.resolve(client_spec, &at)?;
                    crate::http_client::HttpClient::from_config(spec.as_ref(), &at)?
                } else if let Some(detour) = detour {
                    logging::warn(format_args!(
                        "{at}: download_detour is deprecated, use http_client"
                    ));
                    let mut wrapper = serde_json::Map::new();
                    wrapper.insert("detour".into(), Value::String(detour.into()));
                    crate::http_client::HttpClient::from_config(Some(&Value::Object(wrapper)), &at)?
                } else {
                    let spec = clients.default_client(route)?;
                    crate::http_client::HttpClient::from_config(spec.as_ref(), &at)?
                };
                let update_interval = crate::outbound::urltest::parse_duration(
                    entry.get("update_interval"),
                    std::time::Duration::ZERO,
                    &at,
                )?;
                let cache_interval = crate::outbound::urltest::parse_duration(
                    entry.get("cache_interval"),
                    std::time::Duration::ZERO,
                    &at,
                )?;
                let delta_update = entry
                    .get("delta_update")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let cache_file = entry
                    .get("cache_file")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let initial_path = entry
                    .get("initial_path")
                    .and_then(Value::as_str)
                    .filter(|path| !path.is_empty())
                    .and_then(|path| std::path::absolute(resolve_rule_set_path(path, &tags)).ok())
                    .map(|path| path.to_string_lossy().replace('\\', "/"));
                // an empty set has nothing to compile
                let set = std::sync::Arc::new(rule_set::RuleSet::new(tags.clone(), Vec::new())?);
                remotes.push(rule_set_remote::RemoteRuleSet {
                    tags: tags.clone(),
                    spec: rule_set_remote::RemoteSpec {
                        url,
                        initial_path,
                        update_interval,
                        client,
                        format: entry
                            .get("format")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                        mmap: use_mmap,
                        delta_update,
                        cache_interval,
                        cache_file,
                        mode,
                    },
                    set: set.clone(),
                    etag: None,
                    last_updated: None,
                });
                registry.insert(set);
            }
            other => anyhow::bail!("{at}: unknown rule-set type: {other}"),
        }
    }
    registry.attach_remotes(remotes);
    Ok(registry)
}

/// `option.RuleSet.tag`: a listable of non-empty strings.
fn rule_set_tags(entry: &serde_json::Map<String, Value>, at: &str) -> anyhow::Result<Vec<String>> {
    let mut tags = Vec::new();
    match entry.get("tag") {
        Some(Value::String(text)) => tags.push(text.clone()),
        Some(Value::Array(items)) => {
            for item in items {
                if let Some(text) = item.as_str() {
                    tags.push(text.to_string());
                }
            }
        }
        _ => {}
    }
    if tags.is_empty() || tags.iter().any(|tag| tag.is_empty()) {
        anyhow::bail!("{at}: missing tag");
    }
    Ok(tags)
}

/// A multi-tag set interpolates `{tag}` per tag; the first tag loads by default.
fn resolve_rule_set_path(path: &str, tags: &[String]) -> String {
    if !path.contains("{tag}") {
        return path.to_string();
    }
    path.replace("{tag}", &tags[0])
}

fn is_srs_payload(data: &[u8], entry: &serde_json::Map<String, Value>) -> bool {
    let format = entry.get("format").and_then(Value::as_str).unwrap_or("");
    format == "binary"
        || (format.is_empty() && data.starts_with(b"SRS"))
        || (format.is_empty()
            && entry
                .get("path")
                .and_then(Value::as_str)
                .is_some_and(|path| path.ends_with(".srs")))
}

/// The payload of a local rule set: the binary container or the source JSON.
fn parse_rule_set_payload(
    data: &[u8],
    entry: &serde_json::Map<String, Value>,
    at: &str,
    use_mmap: bool,
) -> anyhow::Result<rule_set::RuleSetSource> {
    use rule_set::RuleSetSource;
    if entry.get("format").and_then(Value::as_str) == Some("tsrs") {
        // Real TSRS files are opened by the mmap path before this decoder.
        anyhow::bail!("{at}: expected a TSRS rule-set file");
    }
    if is_srs_payload(data, entry) {
        return RuleSetSource::binary(data, use_mmap).map_err(|err| anyhow::anyhow!("{at}: {err}"));
    }
    rule_set::parse_source(data)
        .map(RuleSetSource::Json)
        .map_err(|err| anyhow::anyhow!("{at}: {err}"))
}

const ROUTE_UNIMPL_FIELDS: &[&str] = &[
    "geoip",
    "geosite",
    "override_android_vpn",
    "default_network_strategy",
    "default_network_type",
    "default_fallback_network_type",
    "default_fallback_delay",
];

/// Parsed `route` section dialing defaults (reference `NetworkOptions`).
#[derive(Debug, Clone, Default)]
pub struct RouteDefaults {
    pub auto_detect_interface: bool,
    pub default_interface: Option<String>,
    pub default_mark: Option<u32>,
    /// `route.default_domain_resolver` server tag (string form or `.server`).
    pub default_domain_resolver: Option<String>,
    /// `route.find_neighbor`: learn the client's MAC and DHCP hostname.
    pub find_neighbor: bool,
}

impl RouteDefaults {
    fn parse(route: Option<&Value>) -> anyhow::Result<Self> {
        let Some(map) = route.and_then(Value::as_object) else {
            return Ok(Self::default());
        };
        let mut out = Self {
            auto_detect_interface: map
                .get("auto_detect_interface")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            default_interface: map
                .get("default_interface")
                .and_then(Value::as_str)
                .map(str::to_string),
            default_mark: map
                .get("default_mark")
                .and_then(Value::as_u64)
                .map(|v| v as u32),
            default_domain_resolver: None,
            find_neighbor: map
                .get("find_neighbor")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        };
        match map.get("default_domain_resolver") {
            None | Some(Value::Null) => {}
            Some(Value::String(tag)) => out.default_domain_resolver = Some(tag.clone()),
            Some(obj @ Value::Object(_)) => {
                out.default_domain_resolver = obj
                    .get("server")
                    .and_then(Value::as_str)
                    .map(str::to_string);
            }
            Some(_) => anyhow::bail!(
                "route.default_domain_resolver: json: cannot unmarshal into option._DomainResolveOptions"
            ),
        }
        Ok(out)
    }

    /// Interface to bind outbound dials to: explicit `default_interface`
    /// wins, otherwise the auto-detected default route NIC when
    /// `auto_detect_interface` is set (reference `DefaultDialer`).
    pub fn bind_interface(&self) -> Option<String> {
        if let Some(name) = &self.default_interface {
            return Some(name.clone());
        }
        if self.auto_detect_interface {
            return detect_default_interface();
        }
        None
    }
}

/// Detect the default-route NIC (Linux `/proc/net/route`); other platforms
/// have no portable equivalent and return `None`.
fn detect_default_interface() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let table = std::fs::read_to_string("/proc/net/route").ok()?;
        for line in table.lines().skip(1) {
            let mut cols = line.split_whitespace();
            let iface = cols.next()?;
            let dest = cols.next()?;
            // Destination 00000000 = default route.
            if dest == "00000000" {
                return Some(iface.to_string());
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

pub struct RouterInner {
    pub(crate) probe_tls: tokio_rustls::TlsConnector,
    pub(crate) xray_connectivity_tls: Option<tokio_rustls::TlsConnector>,
    pub(crate) xray_observatories: HashMap<String, Arc<Observatory>>,
    xray_probe_context: Option<[u8; 32]>,
    xray_probe_paths: HashMap<usize, [u8; 32]>,
    pub(crate) outbounds: Vec<Outbound>,
    pub(crate) tags: HashMap<String, usize>,
    pub(crate) default: usize,
    pub(crate) rules: Vec<Rule>,
    pub(crate) defaults: RouteDefaults,
    pub(crate) rule_sets: Option<Arc<rule_set::RuleSetRegistry>>,
    /// `route.find_process`, or any rule that names a process: the `/proc`
    /// walk per connection is only worth it when something will read it.
    pub(crate) find_process: bool,
    pub(crate) probe_tasks: std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>,
    /// Clash `DelayHistory` slots, one per outbound: reference keeps a
    /// single record per proxy, replaced by every successful probe.
    pub(crate) delay_history: Vec<std::sync::Mutex<Option<(String, u32)>>>,
    // Forkop manual tags contain a list position, not a server identity.
    manual_keys: HashMap<String, [u8; 32]>,
    setup_timeouts: Vec<std::time::Duration>,
    // BoxInstance owns DNS. Hold a weak link here to avoid a router/DNS cycle.
    // A bound policy can deliberately have no DNS section.
    dns_service: std::sync::OnceLock<GenerationDns>,
    /// Lease files for the neighbour resolver, when anything reads it.
    neighbor_lease_files: Option<Vec<String>>,
    neighbors: std::sync::OnceLock<Option<Arc<neighbor::NeighborResolver>>>,
    // Exact endpoint identity, kept private: these values contain keys.
    wireguard_configs: HashMap<String, (Value, Arc<WireGuard>)>,
    #[cfg(not(feature = "forkop-client-lite"))]
    untagged_tailscale: HashMap<usize, usize>,
    // Keep only digests of the configured XHTTP outbounds, keyed by their
    // current index. The old index is looked up by tag at reload time.
    xhttp_reload_keys: HashMap<usize, [u8; 32]>,
    hy2_reload_keys: HashMap<usize, Hy2ReloadKey>,
}

pub struct Router {
    pub(crate) bittorrent_peers: sniff_bittorrent::observe::SharedPeers,
    connection_scope: Arc<()>,
    probe: Option<ProbeContext>,
    inner: std::sync::RwLock<Arc<RouterInner>>,
    applied_config: std::sync::Mutex<Value>,
    selection_cache: std::sync::RwLock<Option<crate::cache_file::SharedCacheFile>>,
    reload_lock: Arc<tokio::sync::Mutex<()>>,
}

struct ProbeContext {
    live: std::sync::Weak<Router>,
    dns: dns::ScopedDns,
    bound_dns: bool,
}

struct GenerationDns {
    service: Option<std::sync::Weak<dns::DnsService>>,
    default_resolver: Option<Arc<str>>,
}

/// A routing and DNS snapshot belonging to one [`Router`].
///
/// Keep the snapshot for the lifetime of a route decision and its dial. A
/// running reload can install a new generation while scoped operations wait
/// for I/O. Numeric outbound IDs belong to the generation that assigned them.
#[derive(Clone)]
pub struct RoutingGeneration {
    owner: Arc<()>,
    inner: Arc<RouterInner>,
    dns: dns::ScopedDns,
    bound_dns: bool,
}

tokio::task_local! {
    static ROUTING_GENERATION: RoutingGeneration;
}

impl RoutingGeneration {
    pub(crate) fn inner(&self) -> &Arc<RouterInner> {
        &self.inner
    }

    /// Poll `future` with this generation. A separate Tokio task must scope
    /// its own future to use the same snapshot.
    pub fn scope<T>(&self, future: impl Future<Output = T>) -> impl Future<Output = T> {
        ROUTING_GENERATION.scope(self.clone(), future)
    }
}

pub(crate) fn scoped_dns<T>(read: impl FnOnce(&dns::ScopedDns) -> T) -> Option<T> {
    ROUTING_GENERATION
        .try_with(|generation| read(&generation.dns))
        .ok()
}

pub(crate) fn has_bound_dns_scope() -> bool {
    ROUTING_GENERATION
        .try_with(|generation| generation.bound_dns)
        .unwrap_or(false)
}

/// Tokio child tasks don't inherit task-local values. DNS exchanges may dial
/// a detour inside a child, so they explicitly inherit their caller's scope.
pub(crate) fn inherit_generation<T>(future: impl Future<Output = T>) -> impl Future<Output = T> {
    let generation = ROUTING_GENERATION.try_with(Clone::clone).ok();
    async move {
        match generation {
            Some(generation) => generation.scope(future).await,
            None => future.await,
        }
    }
}

#[derive(Default)]
struct EndpointChanges {
    started: Vec<Arc<WireGuard>>,
    displaced: Vec<Arc<WireGuard>>,
}

impl EndpointChanges {
    async fn rollback(&mut self) -> anyhow::Result<()> {
        for endpoint in &self.started {
            endpoint.suspend_listener().await;
        }
        self.started.clear();

        let mut errors = Vec::new();
        for endpoint in &self.displaced {
            if let Err(error) = endpoint.restore_listener().await {
                errors.push(error.to_string());
            }
        }
        self.displaced.clear();
        anyhow::ensure!(
            errors.is_empty(),
            "restore WireGuard listeners: {}",
            errors.join("; ")
        );
        Ok(())
    }
}

pub(crate) struct EndpointReload {
    changes: EndpointChanges,
    lock: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl EndpointReload {
    pub(crate) async fn start(&mut self, old: &RouterInner, new: &RouterInner) -> io::Result<()> {
        self.start_with_preflight(old, new, WireGuard::prepare_listener_sockets)
            .await
    }

    pub(crate) async fn start_with_preflight(
        &mut self,
        old: &RouterInner,
        new: &RouterInner,
        mut preflight: impl FnMut(&WireGuard) -> io::Result<PreparedWireGuardSockets>,
    ) -> io::Result<()> {
        let listeners = |inner: &RouterInner| {
            inner
                .outbounds
                .iter()
                .filter_map(|outbound| match outbound {
                    Outbound::WireGuard(endpoint) if endpoint.listen_port() != 0 => {
                        Some((endpoint.listen_port(), Arc::clone(endpoint)))
                    }
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        let old = listeners(old).into_iter().collect::<HashMap<_, _>>();
        let mut ports = HashSet::new();
        let new = listeners(new);
        for (port, _) in &new {
            if !ports.insert(*port) {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!("multiple WireGuard endpoints listen on UDP port {port}"),
                ));
            }
        }

        let mut replacements = Vec::new();
        for (port, endpoint) in new {
            if let Some(previous) = old.get(&port) {
                if !Arc::ptr_eq(previous, &endpoint) {
                    let sockets = preflight(&endpoint)?;
                    replacements.push((Arc::clone(previous), endpoint, sockets));
                }
            } else {
                self.changes.started.push(Arc::clone(&endpoint));
                endpoint.start_listen().await?;
            }
        }
        // Check all unrelated listeners and replacement socket options
        // before interrupting any active endpoint.
        for (previous, endpoint, sockets) in replacements {
            self.changes.displaced.push(Arc::clone(&previous));
            previous.suspend_listener().await;
            self.changes.started.push(Arc::clone(&endpoint));
            endpoint.start_prepared_listener(sockets).await?;
        }
        Ok(())
    }

    pub(crate) async fn rollback(&mut self, error: anyhow::Error) -> anyhow::Error {
        match self.changes.rollback().await {
            Ok(()) => error,
            Err(restore_error) => error.context(restore_error),
        }
    }

    pub(crate) fn commit(&mut self) {
        self.changes = EndpointChanges::default();
    }
}

impl Drop for EndpointReload {
    fn drop(&mut self) {
        if self.changes.started.is_empty() && self.changes.displaced.is_empty() {
            return;
        }
        // Cancellation must still restore the running generation before a
        // subsequent reload can try to bind any of these ports.
        let mut changes = std::mem::take(&mut self.changes);
        let lock = self.lock.take();
        tokio::spawn(async move {
            let _lock = lock;
            if let Err(error) = changes.rollback().await {
                logging::error(format_args!("{error:#}"));
            }
        });
    }
}

fn xhttp_reload_key(outbound: &Value, resolver_policy: &[u8; 32]) -> Option<[u8; 32]> {
    if outbound.pointer("/transport/type").and_then(Value::as_str) != Some("xhttp") {
        return None;
    }
    // A CA file can change even when its pathname in the config stays the same.
    if [
        "/tls/certificate_path",
        "/transport/download_settings/tls/certificate_path",
    ]
    .into_iter()
    .any(|path| outbound.pointer(path).is_some_and(|value| !value.is_null()))
    {
        return None;
    }
    Some(crate::json_digest(&(outbound, resolver_policy)).into())
}

fn hy2_resolver_key(
    root: &Value,
    default_outbound: Option<&Value>,
    resolver_policy: &[u8; 32],
) -> Option<[u8; 32]> {
    // The DNS policy already covers explicit detours and their dial defaults.
    // Remote servers without a detour use the router's default outbound.
    let implicit_detour = root
        .pointer("/dns/servers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|server| {
            matches!(
                server.get("type").and_then(Value::as_str),
                Some("udp" | "tcp" | "tls" | "https" | "quic" | "h3")
            ) && server
                .get("detour")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
                && !server
                    .get("server")
                    .and_then(Value::as_str)
                    .and_then(dns::transport::is_ip_literal)
                    .is_some_and(|ip| ip.is_loopback())
        });
    let direct = if implicit_detour {
        let outbound = default_outbound?;
        // A group or a proxy may replace its selected dial path at runtime.
        if outbound.get("type").and_then(Value::as_str) != Some("direct")
            || outbound
                .get("detour")
                .and_then(Value::as_str)
                .is_some_and(|tag| !tag.is_empty())
        {
            return None;
        }
        Some(outbound)
    } else {
        None
    };
    Some(crate::json_digest(&(resolver_policy, direct)).into())
}

#[derive(PartialEq, Eq)]
struct Hy2ReloadKey {
    digest: [u8; 32],
    requires_bound_dns: bool,
}

fn hy2_reload_key(
    outbound: &Value,
    dial_policy: &[u8; 32],
    resolver_policy: Option<&[u8; 32]>,
) -> Option<Hy2ReloadKey> {
    // A configured detour is not supported by this raw UDP transport. A CA
    // path alone also does not establish that the loaded trust is unchanged.
    if outbound
        .get("detour")
        .and_then(Value::as_str)
        .is_some_and(|tag| !tag.is_empty())
        || outbound
            .pointer("/tls/certificate_path")
            .is_some_and(|value| !value.is_null())
    {
        return None;
    }
    let server = outbound.get("server")?.as_str()?;
    let resolver = if dns::transport::is_ip_literal(server).is_none() {
        Some(resolver_policy?)
    } else {
        None
    };
    Some(Hy2ReloadKey {
        digest: crate::json_digest(&(outbound, dial_policy, resolver)).into(),
        requires_bound_dns: resolver.is_some(),
    })
}

/// Identity of each watched outbound and its reachable dial dependencies.
/// Tag order in the table can change independently of the dial path.
fn xray_probe_paths(
    outbounds: &[Value],
    endpoints: &[Value],
    tags: &HashMap<String, usize>,
    observatories: &HashMap<String, Arc<Observatory>>,
    first_handler: Option<usize>,
) -> HashMap<usize, [u8; 32]> {
    let watched: HashSet<_> = observatories
        .values()
        .flat_map(|observer| observer.subjects().iter().copied())
        .collect();
    if watched.is_empty() {
        return HashMap::new();
    }
    let configs: Vec<_> = outbounds.iter().chain(endpoints).collect();
    watched
        .into_iter()
        .map(|subject| {
            let mut queue = vec![subject];
            let mut visited = HashSet::new();
            let mut path = Vec::new();
            while let Some(index) = queue.pop() {
                if !visited.insert(index) {
                    continue;
                }
                let config = configs[index];
                let kind = config.get("type").and_then(Value::as_str).unwrap_or("");
                let members = config
                    .get("outbounds")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten();
                let explicit = if kind == "xray_balancer" {
                    ["fallback", "default"].into_iter().find_map(|field| {
                        config
                            .get(field)
                            .and_then(Value::as_str)
                            .filter(|tag| !tag.is_empty())
                    })
                } else {
                    None
                };
                let implicit = if kind == "xray_balancer" && explicit.is_none() {
                    first_handler
                } else {
                    None
                };
                queue.extend(
                    members
                        .chain(config.get("detour"))
                        .filter_map(Value::as_str)
                        .chain(explicit)
                        .filter_map(|tag| tags.get(tag).copied()),
                );
                queue.extend(implicit);
                path.push((config, implicit.map(|index| configs[index])));
            }
            path.sort_unstable_by_key(|&(config, _)| config.get("tag").and_then(Value::as_str));
            (subject, crate::json_digest(&path).into())
        })
        .collect()
}

/// A `local` DNS server with `neighbor_domain` answers from the same tables.
fn neighbor_domain_configured(root: &Value) -> bool {
    root.get("dns")
        .and_then(|dns| dns.get("servers"))
        .and_then(Value::as_array)
        .is_some_and(|servers| {
            servers.iter().any(|server| {
                server.get("type").and_then(Value::as_str) == Some("local")
                    && server
                        .get("neighbor_domain")
                        .is_some_and(|value| !value.is_null())
            })
        })
}

impl RouterInner {
    fn manual_tags(&self) -> HashMap<&[u8; 32], Option<&str>> {
        let mut tags = HashMap::new();
        for (tag, key) in &self.manual_keys {
            tags.entry(key)
                .and_modify(|v| *v = None)
                .or_insert(Some(tag.as_str()));
        }
        tags
    }

    fn cached_member<'a>(&'a self, saved: &'a [u8]) -> Option<&'a str> {
        if let Some(key) = saved.strip_prefix(&[0xff]) {
            let mut matching = self
                .manual_keys
                .iter()
                .filter(|(_, digest)| digest.as_slice() == key);
            let (tag, _) = matching.next()?;
            return matching.next().is_none().then_some(tag);
        }
        let tag = std::str::from_utf8(saved).ok()?;
        // A legacy positional choice cannot prove which server was selected.
        (!self.manual_keys.contains_key(tag)).then_some(tag)
    }

    /// The registry both routers share, remote sets included.
    pub fn rule_sets(&self) -> &rule_set::RuleSetRegistry {
        self.rule_sets
            .as_ref()
            .expect("route registry built in Router::new")
    }

    /// Route dialing defaults (`route.auto_detect_interface`, …).
    pub fn defaults(&self) -> &RouteDefaults {
        &self.defaults
    }

    /// Abort the urltest probe loops (called on instance shutdown).
    pub fn take_probe_tasks(&self) -> Vec<tokio::task::JoinHandle<()>> {
        std::mem::take(&mut *self.probe_tasks.lock().expect("probe tasks"))
    }

    pub(crate) fn track_background_task(&self, task: tokio::task::JoinHandle<()>) {
        self.probe_tasks
            .lock()
            .expect("background tasks")
            .push(task);
    }

    /// Clash `DelayHistory`: record a successful probe against `index`.
    pub fn record_delay(&self, index: usize, delay: u32) {
        let index = self.delay_provenance_index(index);
        let Some(slot) = self.delay_history.get(index) else {
            return;
        };
        #[cfg(feature = "clash-api")]
        let ts = crate::clash_api::history_timestamp();
        #[cfg(not(feature = "clash-api"))]
        let ts = String::new();
        *slot.lock().expect("delay history") = Some((ts, delay));
    }

    /// A failed probe invalidates the previous successful measurement.
    pub fn clear_delay(&self, index: usize) {
        let index = self.delay_provenance_index(index);
        if let Some(slot) = self.delay_history.get(index) {
            *slot.lock().expect("delay history") = None;
        }
    }

    /// The stored record behind `index`, groups resolving to their member.
    pub fn delay_history(&self, index: usize) -> Option<(String, u32)> {
        self.delay_history
            .get(self.delay_provenance_index(index))?
            .lock()
            .expect("delay history")
            .clone()
    }

    /// Walk `now` down through group chains to the member that
    /// holds the record.
    fn delay_provenance_index(&self, index: usize) -> usize {
        let mut index = index;
        for _ in 0..self.outbounds.len() {
            let next = match self.outbounds.get(index) {
                Some(Outbound::Selector(selector)) => self.index_of(selector.now()),
                Some(Outbound::Urltest(urltest)) => self.index_of(urltest.now()),
                Some(Outbound::XrayBalancer(group)) => group.now(),
                _ => break,
            };
            match next {
                Some(next) if next != index => index = next,
                _ => break,
            }
        }
        index
    }

    pub(crate) fn build(root: &Value) -> anyhow::Result<Self> {
        Self::build_reusing(root, None, false)
    }

    /// Build without touching process-wide state; `publish` installs that
    /// once this inner is the one that serves traffic.
    pub(crate) fn build_reusing(
        root: &Value,
        previous: Option<&RouterInner>,
        check_deferred_srs: bool,
    ) -> anyhow::Result<Self> {
        if let Some(root) = root.as_object() {
            core_config::xray_balancer::validate_references(root).map_err(anyhow::Error::msg)?;
        }
        let defaults = RouteDefaults::parse(root.get("route"))?;
        let bind_iface = defaults.bind_interface();
        let empty = Vec::new();
        let outbounds_list = root
            .get("outbounds")
            .and_then(Value::as_array)
            .unwrap_or(&empty);
        let mut outbounds = Vec::with_capacity(outbounds_list.len());
        let mut tags = HashMap::new();
        let mut wireguard_configs = HashMap::new();
        #[cfg(not(feature = "forkop-client-lite"))]
        let mut untagged_tailscale = HashMap::new();
        for (i, obj) in outbounds_list.iter().enumerate() {
            let tag = obj.get("tag").and_then(Value::as_str).unwrap_or_default();
            if !tag.is_empty() {
                if tags.contains_key(tag) {
                    anyhow::bail!("duplicate outbound tag: {tag}");
                }
                tags.insert(tag.to_string(), i);
            }
            let mut outbound = Outbound::build(obj, &format!("outbounds[{i}]"))?;
            outbound.apply_dial_defaults(defaults.default_mark, bind_iface.as_deref());
            outbounds.push(outbound);
        }
        let mut manual_keys = HashMap::new();
        for obj in outbounds_list {
            let Some(tag) = obj.get("tag").and_then(Value::as_str) else {
                continue;
            };
            let Some((section, position)) =
                tag.strip_suffix("-out").and_then(|s| s.rsplit_once('-'))
            else {
                continue;
            };
            if position.parse::<usize>().is_err()
                || !matches!(
                    tags.get(&format!("{section}-out"))
                        .or_else(|| tags.get(section))
                        .map(|&i| &outbounds[i]),
                    Some(Outbound::Selector(_))
                )
            {
                continue;
            }
            let mut identity = obj.clone();
            identity.as_object_mut().unwrap().remove("tag");
            manual_keys.insert(
                tag.to_string(),
                crate::json_digest(&(section, identity)).into(),
            );
        }
        let endpoints_list = root
            .get("endpoints")
            .and_then(Value::as_array)
            .unwrap_or(&empty);
        for (i, obj) in endpoints_list.iter().enumerate() {
            let at = format!("endpoints[{i}]");
            let ty = obj.get("type").and_then(Value::as_str).unwrap_or_default();
            let map = obj
                .as_object()
                .ok_or_else(|| anyhow::anyhow!("{at}: must be an object"))?;
            let outbound = match ty {
                "wireguard" => {
                    let tag = map.get("tag").and_then(Value::as_str).unwrap_or_default();
                    let identity = if tag.is_empty() {
                        at.clone()
                    } else {
                        format!("tag:{tag}")
                    };
                    let reused = previous.and_then(|old| {
                        old.wireguard_configs
                            .get(&identity)
                            .filter(|(config, _)| config == obj)
                            .map(|(_, wg)| Arc::clone(wg))
                    });
                    let wg = match reused {
                        Some(wg) => wg,
                        None => Arc::new(WireGuard::build(map, &at)?),
                    };
                    wireguard_configs.insert(identity, (obj.clone(), Arc::clone(&wg)));
                    Outbound::WireGuard(wg)
                }
                "openconnect" => anyhow::bail!(
                    "{at}: openconnect client is not implemented yet (config check parity only)"
                ),
                #[cfg(not(feature = "forkop-client-lite"))]
                "tailscale" => {
                    let mut endpoint = Tailscale::build(map, &at)?;
                    let tag = map
                        .get("tag")
                        .and_then(Value::as_str)
                        .filter(|tag| !tag.is_empty());
                    if let Some(old) = previous {
                        let index = match tag {
                            Some(tag) => old.tags.get(tag),
                            None => old.untagged_tailscale.get(&i),
                        };
                        if let Some(index) = index
                            && let Outbound::Tailscale(previous) = &old.outbounds[*index]
                        {
                            endpoint.reuse_runtime_from(previous);
                        }
                    }
                    if tag.is_none() {
                        untagged_tailscale.insert(i, outbounds.len());
                    }
                    Outbound::Tailscale(endpoint)
                }
                _ => anyhow::bail!("{at}: unknown endpoint type: {ty}"),
            };
            let tag = map
                .get("tag")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            if !tag.is_empty() {
                if tags.contains_key(&tag) {
                    anyhow::bail!("duplicate outbound tag: {tag}");
                }
                tags.insert(tag, outbounds.len());
            }
            outbounds.push(outbound);
        }
        let first_handler = outbounds
            .iter()
            .position(|outbound| !matches!(outbound, Outbound::XrayBalancer(_)));
        let xray_observatories =
            core_config::xray_observatory::parse_registry(root.get("xray_observatories"), |tag| {
                tags.contains_key(tag)
            })
            .map_err(anyhow::Error::msg)?
            .into_iter()
            .map(|(tag, cfg)| {
                let observer = Observatory::build(cfg, &tags)?;
                Ok((tag, Arc::new(observer)))
            })
            .collect::<anyhow::Result<HashMap<_, _>>>()?;
        for outbound in &mut outbounds {
            match outbound {
                Outbound::Selector(selector) => selector.resolve(&tags)?,
                Outbound::Urltest(urltest) => urltest.resolve(&tags)?,
                Outbound::XrayBalancer(group) => group.resolve(&tags, first_handler)?,
                _ => {}
            }
        }

        let mut rules = Vec::new();
        let mut registry = rule_set::RuleSetRegistry::new();
        if let Some(route) = root.get("route")
            && let Some(map) = route.as_object()
        {
            for key in ROUTE_UNIMPL_FIELDS {
                if map.get(*key).is_some_and(|v| !v.is_null()) {
                    logging::warn(format_args!("route.{key} is not implemented yet (ignored)"));
                }
            }
            registry = build_rule_sets_reusing(
                map,
                &crate::http_client::Registry::from_config(root)?,
                previous.and_then(|old| old.rule_sets.as_deref()),
                check_deferred_srs,
            )?;
            if let Some(list) = map.get("rules").and_then(Value::as_array) {
                for (i, obj) in list.iter().enumerate() {
                    rules.push(Rule::build_with_rule_sets(
                        obj,
                        &format!("route.rules[{i}]"),
                        true,
                        &registry,
                    )?);
                }
            }
        }

        // A DNS rule may still name the same tag after its rule-set changes.
        // Check the resolver policy once the replacement sets have been loaded.
        let mut xhttp_reload_keys = HashMap::new();
        let resolver_policy = dns::configuration_identity(root, &registry);
        if let Some(resolver_policy) = resolver_policy {
            for (i, (obj, outbound)) in outbounds_list.iter().zip(&mut outbounds).enumerate() {
                let tag = obj.get("tag").and_then(Value::as_str).unwrap_or_default();
                if tag.is_empty() || !matches!(outbound, Outbound::Vless(_) | Outbound::Trojan(_)) {
                    continue;
                }
                let Some(key) = xhttp_reload_key(obj, &resolver_policy) else {
                    continue;
                };
                xhttp_reload_keys.insert(i, key);
                if let Some(old) = previous
                    && let Some(old_index) = old.tags.get(tag)
                    && old.xhttp_reload_keys.get(old_index) == Some(&key)
                {
                    match (outbound, &old.outbounds[*old_index]) {
                        (Outbound::Vless(next), Outbound::Vless(old)) => {
                            next.reuse_xhttp_transport_from(old);
                        }
                        (Outbound::Trojan(next), Outbound::Trojan(old)) => {
                            next.reuse_xhttp_transport_from(old);
                        }
                        _ => {}
                    }
                }
            }
        }

        let default = match root
            .get("route")
            .and_then(|r| r.get("final"))
            .and_then(Value::as_str)
        {
            Some(final_tag) => {
                let idx = *tags.get(final_tag).ok_or_else(|| {
                    anyhow::anyhow!("route.final: unknown outbound {final_tag:?}")
                })?;
                logging::info(format_args!("routing final: {final_tag}"));
                idx
            }
            None => 0,
        };

        let mut hy2_reload_keys = HashMap::new();
        if outbounds
            .iter()
            .any(|outbound| matches!(outbound, Outbound::Hysteria2(_)))
        {
            let dial_policy = crate::json_digest(&(
                root.pointer("/route/default_mark"),
                root.pointer("/route/default_interface"),
                defaults.auto_detect_interface,
                bind_iface.as_deref(),
                root.get("network_namespaces"),
            ))
            .into();
            let resolver_policy = resolver_policy
                .as_ref()
                .and_then(|policy| hy2_resolver_key(root, outbounds_list.get(default), policy));
            for &index in tags.values() {
                if matches!(outbounds[index], Outbound::Hysteria2(_))
                    && let Some(key) = hy2_reload_key(
                        &outbounds_list[index],
                        &dial_policy,
                        resolver_policy.as_ref(),
                    )
                {
                    hy2_reload_keys.insert(index, key);
                }
            }
        }

        let lease_files: Vec<String> = root
            .get("route")
            .and_then(|route| route.get("dhcp_lease_files"))
            .map(|value| match value {
                Value::String(path) => vec![path.clone()],
                Value::Array(list) => list
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect(),
                _ => Vec::new(),
            })
            .unwrap_or_default();
        let find_process = root
            .get("route")
            .and_then(|route| route.get("find_process"))
            .and_then(Value::as_bool)
            == Some(true)
            || rules.iter().any(Rule::needs_process);
        let neighbor_lease_files = (defaults.find_neighbor
            || rules.iter().any(Rule::needs_neighbor)
            || neighbor_domain_configured(root))
        .then_some(lease_files);
        let delay_history = (0..outbounds.len())
            .map(|_| std::sync::Mutex::new(None))
            .collect();
        let mut setup_timeouts = outbound_setup_budgets(root)?;
        setup_timeouts.resize(outbounds.len(), OUTBOUND_SETUP_TIMEOUT);
        let h2_connectivity = xray_observatories
            .values()
            .any(|observer| observer.has_connectivity_check());
        let (probe_tls, xray_connectivity_tls, probe_trust) =
            crate::tls_client::probe_connector(root, h2_connectivity)?;
        // A probe dials its outbound directly. Ordinary routing rules can
        // change without invalidating the observations made on that path.
        let xray_probe_context = (!xray_observatories.is_empty()).then(|| {
            let unresolved_dns_sets = if resolver_policy.is_none() {
                root.pointer("/route/rule_set")
            } else {
                None
            };
            crate::json_digest(&(
                root.get("dns"),
                defaults.default_domain_resolver.as_deref(),
                defaults.default_mark,
                bind_iface.as_deref(),
                root.get("network_namespaces"),
                unresolved_dns_sets,
                resolver_policy,
                probe_trust,
            ))
            .into()
        });
        let xray_probe_paths = xray_probe_paths(
            outbounds_list,
            endpoints_list,
            &tags,
            &xray_observatories,
            first_handler,
        );
        Ok(RouterInner {
            probe_tls,
            xray_connectivity_tls,
            xray_observatories,
            xray_probe_context,
            xray_probe_paths,
            outbounds,
            tags,
            default,
            rules,
            defaults,
            rule_sets: Some(Arc::new(registry)),
            find_process,
            probe_tasks: std::sync::Mutex::new(Vec::new()),
            delay_history,
            manual_keys,
            setup_timeouts,
            dns_service: Default::default(),
            neighbor_lease_files,
            neighbors: Default::default(),
            wireguard_configs,
            #[cfg(not(feature = "forkop-client-lite"))]
            untagged_tailscale,
            xhttp_reload_keys,
            hy2_reload_keys,
        })
    }

    pub(crate) fn bind_dns_service(&self, service: Option<&Arc<dns::DnsService>>) {
        let policy = GenerationDns {
            service: service.map(Arc::downgrade),
            default_resolver: self
                .defaults
                .default_domain_resolver
                .as_deref()
                .map(Arc::from),
        };
        assert!(self.dns_service.set(policy).is_ok());
    }

    fn dns_policy(&self) -> (dns::ScopedDns, bool) {
        let neighbors = self.neighbors.get();
        match self.dns_service.get() {
            Some(policy) => (
                dns::ScopedDns::for_generation(
                    policy.service.as_ref().and_then(std::sync::Weak::upgrade),
                    policy.default_resolver.clone(),
                    neighbors.cloned().flatten(),
                ),
                true,
            ),
            None => {
                let policy = dns::ScopedDns::current();
                let policy = match neighbors {
                    Some(neighbors) => policy.with_neighbor(neighbors.clone()),
                    None => policy,
                };
                (policy, false)
            }
        }
    }

    fn prepare_neighbors(&self) -> Option<Arc<neighbor::NeighborResolver>> {
        self.neighbors
            .get_or_init(|| self.neighbor_lease_files.as_deref().map(neighbor::prepare))
            .clone()
    }

    /// Install the process-wide settings this inner was built with.
    fn publish(&self) {
        crate::dns::set_default_domain_resolver(self.defaults.default_domain_resolver.clone());
        if let Some(neighbors) = self.prepare_neighbors() {
            neighbor::install(neighbors);
        }
    }

    /// Start listening endpoints (e.g. WireGuard server listeners).
    pub async fn start_endpoints(&self) -> io::Result<()> {
        for outbound in &self.outbounds {
            if let Outbound::WireGuard(wg) = outbound {
                wg.start_listen().await?;
            }
        }
        Ok(())
    }

    /// Index of the outbound `route.final` points at (the direct default).
    pub fn default_index(&self) -> usize {
        self.default
    }

    pub fn index_of(&self, tag: &str) -> Option<usize> {
        self.tags.get(tag).copied()
    }

    pub(crate) fn tag_of(&self, index: usize) -> &str {
        self.tags
            .iter()
            .find(|(_, candidate)| **candidate == index)
            .map(|(tag, _)| tag.as_str())
            .unwrap_or_default()
    }

    fn resolve_balancer(&self, mut index: usize) -> io::Result<usize> {
        while let Some(Outbound::XrayBalancer(group)) = self.outbounds.get(index) {
            index = group.pick(self)?;
        }
        Ok(index)
    }

    /// (index, tag, outbound) for every built outbound — clash API views.
    pub fn outbound_table(&self) -> impl Iterator<Item = (usize, &str, &Outbound)> {
        self.outbounds
            .iter()
            .enumerate()
            .map(|(i, outbound)| (i, self.tag_of(i), outbound))
    }

    /// Clash view: per rule, the Clash condition items and the
    /// outbound they select.
    pub fn clash_rules(&self) -> Vec<(String, String, String)> {
        self.rules.iter().map(|rule| rule.clash_view()).collect()
    }

    pub fn default_tag(&self) -> &str {
        self.outbound_table()
            .find(|(i, ..)| *i == self.default)
            .map(|(_, tag, _)| tag)
            .unwrap_or("")
    }

    /// Switch a `selector` group to one of its members (clash `PUT /proxies`).
    pub fn select_member(&self, group_tag: &str, member: &str) -> Result<bool, SelectError> {
        let index = self.index_of(group_tag).ok_or(SelectError::NotFound)?;
        let Some(outbound) = self.outbounds.get(index) else {
            return Err(SelectError::NotFound);
        };
        match outbound {
            Outbound::Selector(selector) => {
                if selector.select(member) {
                    Ok(true)
                } else {
                    Err(SelectError::NotMember)
                }
            }
            _ => Err(SelectError::NotSelector),
        }
    }

    pub async fn route_walk<S>(
        &self,
        client: Option<&mut S>,
        ctx: &mut ConnContext,
    ) -> io::Result<Decision>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.route_walk_packet(client, ctx, None).await
    }

    async fn route_walk_packet<S>(
        &self,
        mut client: Option<&mut S>,
        ctx: &mut ConnContext,
        packet: Option<&[&[u8]]>,
    ) -> io::Result<Decision>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        prepare(ctx, self.find_process)?;
        for (i, rule) in self.rules.iter().enumerate() {
            if !rule.matches(ctx) {
                continue;
            }
            let action = rule.action();
            ctx.matched_rule = Some(rule.clash_match(ctx));
            logging::debug(format_args!(
                "route: match[{i}] {} => {}",
                ctx.destination,
                action.type_name()
            ));

            if let Some(opts) = action.route_options() {
                apply_route_options(ctx, opts);
            }

            match action {
                Action::Sniff { sniffer, timeout } => {
                    if let Some(c) = client.as_deref_mut() {
                        sniff::action_sniff(c, ctx, sniffer, *timeout).await;
                    } else if let Some(packet) = packet {
                        sniff::action_sniff_packet(packet, ctx, sniffer, *timeout);
                    }
                }
                Action::Resolve(res) => {
                    if let Err(err) = action_resolve(ctx, res).await {
                        logging::debug(format_args!(
                            "route: resolve failed for {}: {err}",
                            ctx.destination
                        ));
                    }
                }
                _ => {}
            }

            match action {
                Action::Route { outbound, .. } => {
                    return Ok(Decision::Outbound(self.outbound_index(outbound)?));
                }
                Action::Bypass { outbound, .. } if !outbound.is_empty() => {
                    return Ok(Decision::Outbound(self.outbound_index(outbound)?));
                }
                Action::Reject {
                    method,
                    no_drop,
                    flood,
                } => {
                    return Err(reject_error(*method, *no_drop, flood));
                }
                Action::HijackDns => return Ok(Decision::HijackDns),
                _ => {}
            }
        }
        ctx.matched_rule = Some(("final".into(), self.default_tag().into()));
        Ok(Decision::Outbound(self.default))
    }

    fn outbound_index(&self, tag: &str) -> io::Result<usize> {
        self.index_of(tag)
            .ok_or_else(|| io::Error::other(format!("outbound not found: {tag}")))
    }
}

impl Router {
    /// A router for a hot reload: built beside the running `previous` and
    /// sharing its unchanged inline and local rule sets.
    pub(crate) fn prepare(
        root: &Value,
        previous: &Router,
        check_deferred_srs: bool,
    ) -> anyhow::Result<Arc<Self>> {
        let previous = previous.current_inner();
        let inner = RouterInner::build_reusing(root, Some(&previous), check_deferred_srs)?;
        Ok(Arc::new(Self {
            inner: std::sync::RwLock::new(Arc::new(inner)),
            bittorrent_peers: Default::default(),
            connection_scope: Arc::new(()),
            probe: None,
            applied_config: std::sync::Mutex::new(serde_json::json!({"generation": 0})),
            selection_cache: std::sync::RwLock::new(None),
            reload_lock: Default::default(),
        }))
    }

    pub fn new(root: &Value) -> anyhow::Result<Arc<Router>> {
        let router = Self::prepare_startup(root)?;
        let inner = router.inner();
        inner.publish();
        inner.rule_sets().publish_local_cache();
        router.start_probes(&inner);
        Ok(router)
    }

    pub(crate) fn prepare_startup(root: &Value) -> anyhow::Result<Arc<Self>> {
        let inner = RouterInner::build(root)?;
        Ok(Arc::new(Self {
            inner: std::sync::RwLock::new(Arc::new(inner)),
            bittorrent_peers: Default::default(),
            connection_scope: Arc::new(()),
            probe: None,
            applied_config: std::sync::Mutex::new(serde_json::json!({"generation": 0})),
            selection_cache: std::sync::RwLock::new(None),
            reload_lock: Default::default(),
        }))
    }

    pub(crate) fn prepare_startup_neighbors(&self) -> Option<Arc<neighbor::NeighborResolver>> {
        self.current_inner().prepare_neighbors()
    }

    pub(crate) fn finish_startup(
        self: &Arc<Self>,
        neighbors: Option<Arc<neighbor::NeighborResolver>>,
    ) {
        if let Some(neighbors) = neighbors {
            neighbor::install(neighbors);
        }
        let inner = self.current_inner();
        inner.rule_sets().publish_local_cache();
        self.start_probes(&inner);
    }

    pub fn inner(&self) -> Arc<RouterInner> {
        self.in_generation(|generation| Arc::clone(&generation.inner))
            .unwrap_or_else(|| self.current_inner())
    }

    fn current_inner(&self) -> Arc<RouterInner> {
        self.inner.read().expect("router inner lock").clone()
    }

    fn in_generation<T>(&self, read: impl FnOnce(&RoutingGeneration) -> T) -> Option<T> {
        if self.probe.is_some() {
            // An explicit probe snapshot always keeps its own generation.
            // Its DNS detours through the original router inherit that generation.
            return None;
        }
        ROUTING_GENERATION
            .try_with(|generation| {
                Arc::ptr_eq(&generation.owner, &self.connection_scope).then(|| read(generation))
            })
            .ok()
            .flatten()
    }

    /// Capture the current routing and DNS generation. Carry the snapshot
    /// from a route decision through the operations that consume it.
    ///
    /// ```
    /// use core_runtime::route::{ConnContext, Decision, Router};
    ///
    /// async fn dial_routed(router: &Router, context: &mut ConnContext) -> std::io::Result<()> {
    ///     router.generation().scope(async {
    ///         if let Decision::Outbound(index) = router.route_raw(context).await? {
    ///             let _connection = router.connect_index(index, &context.destination).await?;
    ///         }
    ///         Ok(())
    ///     }).await
    /// }
    /// ```
    pub fn generation(&self) -> RoutingGeneration {
        self.in_generation(Clone::clone).unwrap_or_else(|| {
            // Upgrade the old DNS pointer while the old inner cannot be
            // replaced. Once captured, neither lookup is needed during I/O.
            let inner = self.inner.read().expect("router inner lock");
            self.generation_of(&inner)
        })
    }

    fn generation_of(&self, inner: &Arc<RouterInner>) -> RoutingGeneration {
        let (dns, bound_dns) = self.probe.as_ref().map_or_else(
            || inner.dns_policy(),
            |probe| (probe.dns.clone(), probe.bound_dns),
        );
        RoutingGeneration {
            owner: Arc::clone(&self.connection_scope),
            inner: Arc::clone(inner),
            dns,
            bound_dns,
        }
    }

    /// Probes use numeric outbound IDs, including in nested detours.
    /// Keep every lookup within the generation that assigned those IDs.
    pub(crate) fn probe_snapshot(self: &Arc<Self>, generation: RoutingGeneration) -> Arc<Self> {
        Arc::new(Self {
            inner: std::sync::RwLock::new(generation.inner),
            bittorrent_peers: Default::default(),
            connection_scope: generation.owner,
            probe: Some(ProbeContext {
                live: Arc::downgrade(self),
                dns: generation.dns,
                bound_dns: generation.bound_dns,
            }),
            applied_config: std::sync::Mutex::new(Value::Null),
            selection_cache: std::sync::RwLock::new(None),
            reload_lock: Default::default(),
        })
    }

    /// A retired probe can finish, but it cannot change the live group's
    /// selection or interrupt connections in the replacement generation.
    pub(crate) fn while_current_probe(&self, update: impl FnOnce()) {
        let Some(probe) = &self.probe else {
            return update();
        };
        if let Some(live) = probe.live.upgrade() {
            let _ = live.while_current(&self.current_inner(), update);
        }
    }

    pub(crate) fn while_current<T>(
        &self,
        snapshot: &Arc<RouterInner>,
        update: impl FnOnce() -> T,
    ) -> Option<T> {
        let active = self.inner.read().expect("router inner lock");
        Arc::ptr_eq(&active, snapshot).then(update)
    }

    pub(crate) async fn prepare_endpoint_reload(&self) -> EndpointReload {
        EndpointReload {
            changes: EndpointChanges::default(),
            lock: Some(Arc::clone(&self.reload_lock).lock_owned().await),
        }
    }

    fn start_probes(self: &Arc<Self>, inner: &Arc<RouterInner>) {
        if inner.xray_observatories.is_empty()
            && !inner
                .outbounds
                .iter()
                .any(|outbound| matches!(outbound, Outbound::Urltest(_)))
        {
            return;
        }
        let snapshot = self.probe_snapshot(self.generation_of(inner));
        let mut tasks = inner.probe_tasks.lock().expect("probe tasks");
        for outbound in &inner.outbounds {
            if let Outbound::Urltest(urltest) = outbound {
                tasks.push(urltest.spawn(Arc::clone(&snapshot)));
            }
        }
        if !inner.xray_observatories.is_empty() {
            tasks.extend(
                inner
                    .xray_observatories
                    .values()
                    .filter_map(|observer| observer.spawn(Arc::clone(&snapshot))),
            );
        }
    }

    /// Restore only selections that still belong to the same named group.
    /// Keep the handle on the Router so in-place reloads retain persistence.
    pub fn attach_selection_cache(&self, cache: Option<crate::cache_file::SharedCacheFile>) {
        if let Some(store) = &cache {
            let store = store.lock().expect("selection cache");
            let inner = self.inner();
            for (tag, index) in &inner.tags {
                if let Outbound::Selector(group) = &inner.outbounds[*index]
                    && let Some(selected) =
                        store.get(crate::cache_file::BUCKET_SELECTED, tag.as_bytes())
                    && let Some(selected) = inner.cached_member(&selected)
                {
                    group.select(selected);
                }
            }
        }
        *self
            .selection_cache
            .write()
            .expect("selection cache handle") = cache;
        self.prune_selection_cache();
    }

    fn prune_selection_cache(&self) {
        let cache = self.selection_cache.read().expect("selection cache handle");
        let Some(store) = cache.as_ref() else {
            return;
        };
        let mut store = store.lock().expect("selection cache");
        let inner = self.current_inner();
        // At most one record per active selector. No history of removed groups
        // or members survives startup or a successfully applied hot reload.
        store.retain_selected(|tag, member| {
            let (Ok(tag), Some(member)) = (std::str::from_utf8(tag), inner.cached_member(member)) else {
                return false;
            };
            inner.tags.get(tag).is_some_and(|index| {
                matches!(&inner.outbounds[*index], Outbound::Selector(group) if group.all().iter().any(|item| item == member))
            })
        });
        if let Err(error) = store.flush() {
            crate::logging::warn(format_args!("prune selector selections: {error}"));
        }
    }

    fn persist_selection(&self, tag: &str) {
        let cache = self.selection_cache.read().expect("selection cache handle");
        if let Some(store) = cache.as_ref() {
            let mut store = store.lock().expect("selection cache");
            let inner = self.inner();
            let Some(Outbound::Selector(group)) =
                inner.tags.get(tag).map(|index| &inner.outbounds[*index])
            else {
                return;
            };
            // Concurrent API requests may have switched again before this
            // writer acquired the store. Persist the current member under
            // that lock rather than overwriting a newer choice with our input.
            // A non-UTF8 marker cannot be confused with a plain legacy tag.
            let current = group.now();
            let member = match inner.manual_keys.get(current) {
                Some(key) => [&[0xff][..], &key[..]].concat(),
                None => current.as_bytes().to_vec(),
            };
            if store
                .get(crate::cache_file::BUCKET_SELECTED, tag.as_bytes())
                .as_deref()
                == Some(member.as_slice())
            {
                return;
            }
            store.put(crate::cache_file::BUCKET_SELECTED, tag.as_bytes(), member);
            if let Err(error) = store.flush() {
                crate::logging::warn(format_args!("save selector selection: {error}"));
            }
        }
    }

    pub fn rule_sets(&self) -> Arc<rule_set::RuleSetRegistry> {
        self.inner()
            .rule_sets
            .as_ref()
            .expect("route registry built in Router::new")
            .clone()
    }

    /// Published only after startup or a complete in-place apply succeeds.
    pub fn applied_config(&self) -> Value {
        self.applied_config.lock().expect("applied config").clone()
    }

    pub(crate) fn connection_scope(&self) -> Arc<()> {
        Arc::clone(&self.connection_scope)
    }

    pub(crate) fn record_applied_config(&self, root: &Value) {
        let hash = crate::configuration_fingerprint(root);
        let mut state = self.applied_config.lock().expect("applied config");
        let generation = state["generation"].as_u64().unwrap_or(0) + 1;
        let attempt = state["reload_attempt"].as_u64().unwrap_or(0) + 1;
        *state = serde_json::json!({
            "pid": std::process::id(), "generation": generation,
            "config_sha256": hash, "ready": true,
            "hot_reload": true, "connection_revalidation": true, "schema": 1,
            "reload_attempt": attempt
        });
    }

    /// A reload that left the running configuration in place. The generation
    /// and hash stay; `rejected_sha256` names the refused configuration when
    /// it was valid JSON, so a waiting manager can stop waiting for it.
    pub(crate) fn record_rejected_reload(&self, rejected: Option<&Value>) {
        let mut state = self.applied_config.lock().expect("applied config");
        let attempt = state["reload_attempt"].as_u64().unwrap_or(0) + 1;
        state["reload_attempt"] = attempt.into();
        state["rejected_sha256"] = rejected
            .map(crate::configuration_fingerprint)
            .map_or(Value::Null, Value::String);
    }

    pub fn defaults(&self) -> RouteDefaults {
        self.inner().defaults.clone()
    }

    pub fn take_probe_tasks(&self) -> Vec<tokio::task::JoinHandle<()>> {
        self.inner().take_probe_tasks()
    }

    pub(crate) fn track_background_task(&self, task: tokio::task::JoinHandle<()>) {
        self.inner().track_background_task(task);
    }

    pub fn record_delay(&self, index: usize, delay: u32) {
        self.inner().record_delay(index, delay);
    }

    pub fn clear_delay(&self, index: usize) {
        self.inner().clear_delay(index);
    }

    pub fn delay_history(&self, index: usize) -> Option<(String, u32)> {
        self.inner().delay_history(index)
    }

    pub fn default_index(&self) -> usize {
        self.inner().default_index()
    }

    pub fn index_of(&self, tag: &str) -> Option<usize> {
        self.inner().index_of(tag)
    }

    pub fn default_tag(&self) -> String {
        self.inner().default_tag().to_string()
    }

    pub fn clash_rules(&self) -> Vec<(String, String, String)> {
        self.inner().clash_rules()
    }

    pub fn select_member(&self, group_tag: &str, member: &str) -> Result<bool, SelectError> {
        let inner = self.inner();
        let index = inner.index_of(group_tag).ok_or(SelectError::NotFound)?;
        let Outbound::Selector(group) = &inner.outbounds[index] else {
            return Err(SelectError::NotSelector);
        };
        if !group.all().iter().any(|tag| tag == member) {
            return Err(SelectError::NotMember);
        }
        crate::clash_state::switch_group(
            self,
            group_tag,
            group.interrupt_exist_connections(),
            || {
                let changed = group.now() != member;
                group.select(member);
                self.persist_selection(group_tag);
                changed
            },
        );
        Ok(true)
    }

    pub fn start_endpoints<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        let inner = self.inner();
        Box::pin(async move { inner.start_endpoints().await })
    }

    pub(crate) async fn stop_runtime(&self) {
        let _reload = self.reload_lock.lock().await;
        let inner = self.current_inner();
        crate::stop_tasks(inner.take_probe_tasks()).await;
        for outbound in &inner.outbounds {
            if let Outbound::WireGuard(endpoint) = outbound {
                endpoint.suspend_listener().await;
            }
        }
    }

    pub fn connect<'a>(
        &'a self,
        target: &'a Target,
    ) -> Pin<Box<dyn Future<Output = io::Result<Conn>> + Send + 'a>> {
        let generation = self.generation();
        self.connect_in_generation(generation.inner.default, target, generation)
    }

    pub fn connect_index<'a>(
        &'a self,
        index: usize,
        target: &'a Target,
    ) -> Pin<Box<dyn Future<Output = io::Result<Conn>> + Send + 'a>> {
        self.connect_in_generation(index, target, self.generation())
    }

    fn connect_in_generation<'a>(
        &'a self,
        index: usize,
        target: &'a Target,
        generation: RoutingGeneration,
    ) -> Pin<Box<dyn Future<Output = io::Result<Conn>> + Send + 'a>> {
        Box::pin(async move {
            generation
                .scope(async {
                    let inner = &generation.inner;
                    let resolved = inner.resolve_balancer(index)?;
                    let Some(outbound) = inner.outbounds.get(resolved) else {
                        return Err(io::Error::other("outbound index out of range"));
                    };
                    tokio::time::timeout(
                        inner.setup_timeouts[index],
                        outbound.connect(self, target),
                    )
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "outbound setup timeout")
                    })?
                })
                .await
        })
    }

    pub fn connect_udp_index<'a>(
        &'a self,
        index: usize,
        target: &'a Target,
    ) -> Pin<Box<dyn Future<Output = io::Result<UdpSocket>> + Send + 'a>> {
        let connection = self.connect_udp_with_destination(index, target);
        Box::pin(async move { Ok(connection.await?.socket) })
    }

    pub(crate) fn connect_udp_with_destination<'a>(
        &'a self,
        index: usize,
        target: &'a Target,
    ) -> Pin<Box<dyn Future<Output = io::Result<UdpConnection>> + Send + 'a>> {
        let generation = self.generation();
        Box::pin(async move {
            generation
                .scope(async {
                    let inner = &generation.inner;
                    let resolved = inner.resolve_balancer(index)?;
                    let Some(outbound) = inner.outbounds.get(resolved) else {
                        return Err(io::Error::other("outbound index out of range"));
                    };
                    tokio::time::timeout(
                        inner.setup_timeouts[index],
                        outbound.connect_udp_with_destination(self, target),
                    )
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "outbound setup timeout")
                    })?
                })
                .await
        })
    }

    pub async fn route<S>(&self, client: &mut S, ctx: &mut ConnContext) -> io::Result<Decision>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let generation = self.generation();
        generation
            .scope(generation.inner.route_walk(Some(client), ctx))
            .await
    }

    pub async fn route_raw(&self, ctx: &mut ConnContext) -> io::Result<Decision> {
        let generation = self.generation();
        generation
            .scope(
                generation
                    .inner
                    .route_walk::<tokio::net::TcpStream>(None, ctx),
            )
            .await
    }

    /// Route a datagram without consuming or modifying its payload.
    pub async fn route_packet(&self, ctx: &mut ConnContext, packet: &[u8]) -> io::Result<Decision> {
        self.route_datagrams(ctx, &[packet]).await
    }

    pub async fn route_datagrams(
        &self,
        ctx: &mut ConnContext,
        packet: &[&[u8]],
    ) -> io::Result<Decision> {
        let generation = self.generation();
        generation
            .scope(generation.inner.route_walk_packet::<tokio::net::TcpStream>(
                None,
                ctx,
                Some(packet),
            ))
            .await
    }

    pub fn build_inner(root: &Value) -> anyhow::Result<RouterInner> {
        RouterInner::build(root)
    }

    pub async fn apply_inner(self: &Arc<Self>, new_inner: RouterInner) -> anyhow::Result<()> {
        self.apply_prepared_inner(Arc::new(new_inner)).await
    }

    pub(crate) async fn apply_prepared_inner(
        self: &Arc<Self>,
        new_inner: Arc<RouterInner>,
    ) -> anyhow::Result<()> {
        let old_inner = self.current_inner();

        // The fallible staging phase is complete. A failed reload never
        // exposes the running HY2 pool to the candidate's bootstrap dials.
        for (tag, &index) in &new_inner.tags {
            if let Some(key) = new_inner.hy2_reload_keys.get(&index)
                && (!key.requires_bound_dns
                    || (new_inner.dns_service.get().is_some()
                        && old_inner.dns_service.get().is_some()))
                && let Some(old_index) = old_inner.tags.get(tag)
                && old_inner.hy2_reload_keys.get(old_index) == Some(key)
                && let (Outbound::Hysteria2(next), Outbound::Hysteria2(old)) = (
                    &new_inner.outbounds[index],
                    &old_inner.outbounds[*old_index],
                )
            {
                next.reuse_sessions_from(old);
            }
        }

        // 1. Migrate manual links by a unique identity within their section.
        // Delay history belongs to leaves, never to the group's old selection.
        let old_tags = old_inner.manual_tags();
        let new_tags = new_inner.manual_tags();
        let migrate = |tag: &str| {
            if let Some(key) = old_inner.manual_keys.get(tag) {
                old_tags.get(key).copied().flatten()?;
                new_tags.get(key).copied().flatten()
            } else if new_inner.manual_keys.contains_key(tag) {
                None
            } else {
                new_inner
                    .tags
                    .get_key_value(tag)
                    .map(|(key, _)| key.as_str())
            }
        };
        for (tag, &old_idx) in &old_inner.tags {
            if let Some(hist) = old_inner.delay_history[old_idx]
                .lock()
                .expect("delay history")
                .clone()
                && let Some(&new_idx) = migrate(tag).and_then(|name| new_inner.tags.get(name))
                && let Some(slot) = new_inner.delay_history.get(new_idx)
            {
                *slot.lock().expect("delay history") = Some(hist);
            }
        }

        // 2. Preserve selector and urltest selections
        for (tag, &old_idx) in &old_inner.tags {
            if let Some(Outbound::Selector(old_sel)) = old_inner.outbounds.get(old_idx)
                && let Some(&new_idx) = new_inner.tags.get(tag)
                && let Some(Outbound::Selector(new_sel)) = new_inner.outbounds.get(new_idx)
                && let Some(member) = migrate(old_sel.now())
            {
                let _ = new_sel.select(member);
            } else if let Some(Outbound::Urltest(old_url)) = old_inner.outbounds.get(old_idx)
                && let Some(&new_idx) = new_inner.tags.get(tag)
                && let Some(Outbound::Urltest(new_url)) = new_inner.outbounds.get(new_idx)
                && let Some(member) = migrate(old_url.now())
            {
                let _ = new_url.select(member);
            }
        }

        // 3. Stop old probe tasks
        old_inner.rule_sets().retire_cache_writes();
        let old_tasks = old_inner.take_probe_tasks();
        for task in old_tasks {
            task.abort();
        }
        if new_inner.xray_probe_context.is_some()
            && new_inner.xray_probe_context == old_inner.xray_probe_context
        {
            let indices = old_inner
                .tags
                .iter()
                .filter_map(|(tag, &old)| {
                    let new = *new_inner.tags.get(tag)?;
                    let old_path = old_inner.xray_probe_paths.get(&old)?;
                    (new_inner.xray_probe_paths.get(&new) == Some(old_path)).then_some((old, new))
                })
                .collect();
            for (tag, new_observatory) in &new_inner.xray_observatories {
                if let Some(old_observatory) = old_inner.xray_observatories.get(tag) {
                    new_observatory.inherit_results(old_observatory, &indices);
                }
            }
        }

        // 4. Atomically install new inner router
        new_inner.publish();
        *self.inner.write().expect("router inner lock") = Arc::clone(&new_inner);
        new_inner.rule_sets().publish_local_cache();
        self.prune_selection_cache();

        self.start_probes(&new_inner);

        Ok(())
    }

    pub async fn reload(self: &Arc<Self>, root: &Value) -> anyhow::Result<()> {
        let mut endpoints = self.prepare_endpoint_reload().await;
        let old_inner = self.current_inner();
        let new_inner = RouterInner::build_reusing(root, Some(&old_inner), false)?;
        if let Err(error) = endpoints.start(&old_inner, &new_inner).await {
            return Err(endpoints.rollback(error.into()).await);
        }
        self.apply_inner(new_inner).await?;
        endpoints.commit();
        Ok(())
    }
}

/// `PUT /proxies/{name}` failure classes (reference clash API messages).
#[derive(Debug, PartialEq, Eq)]
pub enum SelectError {
    NotFound,
    NotSelector,
    NotMember,
}

/// FakeIP reverse mapping + ip_version before the rule walk.
fn prepare(ctx: &mut ConnContext, want_process: bool) -> io::Result<()> {
    if let Target::Ip(addr) = ctx.destination
        && let Some(dns) = dns::current()
    {
        if let Some(domain) = dns.fakeip_domain(addr.ip()) {
            ctx.fakeip_domain = Some(domain.clone());
            ctx.origin_destination = Some(ctx.destination.clone());
            ctx.destination = Target::Domain(domain, addr.port());
            ctx.fakeip = true;
            logging::debug(format_args!(
                "route: found fakeip domain: {}",
                ctx.destination
            ));
        } else if dns.is_fakeip(addr.ip()) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "missing fakeip record",
            ));
        } else if ctx.domain.is_none()
            && let Some(domain) = dns.reverse_domain(addr.ip())
        {
            // Reverse DNS affects domain matching, not the dial destination.
            ctx.domain = Some(domain.clone());
            logging::debug(format_args!("route: found reverse mapped domain: {domain}"));
        }
    }
    // `route.find_neighbor`: the client's own identity, for the
    // `source_mac_address` / `source_hostname` rule items
    if let Some(resolver) = dns::neighbor_in_scope() {
        ctx.source_mac = resolver.lookup_mac(ctx.source.ip());
        ctx.source_hostname = resolver.lookup_hostname(ctx.source.ip());
    }
    // `route.find_process`: the process behind the socket, for the
    // `process_name` / `process_path` / `user` rule items
    let destination = match ctx.origin_destination.as_ref().unwrap_or(&ctx.destination) {
        Target::Ip(addr) => Some(*addr),
        Target::Domain(..) => None,
    };
    if want_process && let Some(info) = process::find_owner(ctx.network, ctx.source, destination) {
        // per-connection, so debug: at the default level this costs nothing —
        // and the user suffix is built inside the format, not before it
        match &info.user_name {
            Some(name) => logging::debug(format_args!(
                "found process path: {}, user: {}",
                info.path, name
            )),
            None => logging::debug(format_args!("found process path: {}", info.path)),
        }
        ctx.process = Some(info);
    }
    ctx.ip_version = match ctx.destination {
        Target::Ip(a) => Some(if a.is_ipv6() { 6 } else { 4 }),
        Target::Domain(..) => None,
    };
    Ok(())
}

fn reject_error(method: RejectMethod, no_drop: bool, flood: &rule::RejectFlood) -> io::Error {
    match method {
        RejectMethod::Drop => io::Error::new(io::ErrorKind::ConnectionReset, "dropped by rule"),
        RejectMethod::Reply => {
            io::Error::other("reject method `reply` is not supported for TCP connections")
        }
        RejectMethod::Default => {
            if !no_drop && flood.trigger() {
                logging::debug(format_args!("dropped due to flooding"));
                return io::Error::new(io::ErrorKind::ConnectionReset, "dropped by rule");
            }
            io::Error::new(io::ErrorKind::ConnectionRefused, "rejected by rule")
        }
    }
}

async fn action_resolve(ctx: &mut ConnContext, action: &ResolveAction) -> io::Result<()> {
    let host = match &ctx.destination {
        Target::Ip(_) if action.match_only => return Ok(()),
        Target::Domain(host, _) => host.clone(),
        Target::Ip(_) => match &ctx.domain {
            Some(d) => d.clone(),
            None => return Ok(()),
        },
    };
    let Some(dns) = dns::current() else {
        return Err(io::Error::other("resolve action requires dns section"));
    };
    let resolve_fut = async {
        match &action.server {
            Some(tag) => dns.resolve_via_with(tag, &host, action.strategy).await,
            None => dns.resolve_with(&host, action.strategy).await,
        }
    };
    let addrs = if let Some(timeout) = action.timeout {
        tokio::time::timeout(timeout, resolve_fut)
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("resolve timeout for {host}"),
                )
            })?
    } else {
        resolve_fut.await
    }?;
    logging::debug(format_args!(
        "route: resolved [{}] for {host}",
        addrs
            .iter()
            .map(|a| a.to_string())
            .collect::<Vec<_>>()
            .join(" ")
    ));
    // Xray's routing lookup enriches IP predicates without changing the dial target.
    if action.match_only {
        ctx.destination_addresses = addrs;
        return Ok(());
    }
    if ctx.ip_version.is_none() && !addrs.is_empty() {
        ctx.ip_version = Some(if addrs[0].is_ipv6() { 6 } else { 4 });
    }
    if let Some(&ip) = addrs.first() {
        ctx.route_original_destination
            .get_or_insert_with(|| ctx.destination.clone());
        if ctx.domain.is_none()
            && let Target::Domain(ref h, _) = ctx.destination
        {
            ctx.domain = Some(h.clone());
        }
        let port = ctx.destination.port();
        ctx.destination = Target::Ip(SocketAddr::new(ip, port));
    }
    ctx.destination_addresses = addrs;
    Ok(())
}

const DNS_HIJACK_TIMEOUT: Duration = Duration::from_secs(10);

/// Serve length-prefixed TCP DNS queries through the dns service
/// (`action: hijack-dns`); `prefix` is sniffed bytes already read.
pub async fn hijack_dns<S>(client: &mut S, ctx: &ConnContext) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let dns =
        dns::current().ok_or_else(|| io::Error::other("hijack-dns: dns service not configured"))?;
    serve_tcp_dns(client, ctx, TcpDnsPolicy::Fixed(dns)).await
}

pub(crate) async fn hijack_routed_dns<S>(
    client: &mut S,
    ctx: &ConnContext,
    router: &Router,
    generation: RoutingGeneration,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Keep an identity between frames, and keep the full snapshot only while
    // evaluating and answering a complete query.
    let policy = TcpDnsPolicy::Routed {
        router,
        previous: Arc::downgrade(generation.inner()),
    };
    drop(generation);
    serve_tcp_dns(client, ctx, policy).await
}

enum TcpDnsPolicy<'a> {
    Fixed(Arc<dns::DnsService>),
    Routed {
        router: &'a Router,
        previous: std::sync::Weak<RouterInner>,
    },
}

impl TcpDnsPolicy<'_> {
    async fn exchange(
        &mut self,
        ctx: &ConnContext,
        meta: &QueryMeta,
        query: &[u8],
    ) -> io::Result<Vec<u8>> {
        let (router, previous) = match self {
            Self::Fixed(dns) => return dns.exchange(meta, query, true).await,
            Self::Routed { router, previous } => (*router, previous),
        };
        let generation = router.generation();
        generation
            .scope(async {
                if previous.as_ptr() != Arc::as_ptr(generation.inner()) {
                    let mut recheck = ctx.clone();
                    if let Some(original) = recheck.route_original_destination.take() {
                        recheck.destination = original;
                    }
                    recheck.destination_addresses.clear();
                    recheck.source_mac = None;
                    recheck.source_hostname = None;
                    if router.route_raw(&mut recheck).await? != Decision::HijackDns {
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            "hijack-dns: route changed",
                        ));
                    }
                    *previous = Arc::downgrade(generation.inner());
                }
                let dns = dns::current()
                    .ok_or_else(|| io::Error::other("hijack-dns: dns service not configured"))?;
                dns.exchange(meta, query, true).await
            })
            .await
    }
}

async fn serve_tcp_dns<S>(
    client: &mut S,
    ctx: &ConnContext,
    mut policy: TcpDnsPolicy<'_>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf = ctx.sniff_prefix.clone();
    let mut chunk = vec![0u8; 4096];
    loop {
        while buf.len() < 2 {
            match tokio::time::timeout(DNS_HIJACK_TIMEOUT, client.read(&mut chunk)).await {
                Ok(Ok(0)) => return Ok(()),
                Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
                Ok(Err(e)) => return Err(e),
                Err(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "hijack-dns: read timeout",
                    ));
                }
            }
        }
        let len = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
        if len < 12 {
            return Err(io::Error::other("hijack-dns: bad query length"));
        }
        while buf.len() < 2 + len {
            match tokio::time::timeout(DNS_HIJACK_TIMEOUT, client.read(&mut chunk)).await {
                Ok(Ok(0)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "hijack-dns: truncated query",
                    ));
                }
                Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
                Ok(Err(e)) => return Err(e),
                Err(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "hijack-dns: read timeout",
                    ));
                }
            }
        }
        let query = buf[2..2 + len].to_vec();
        buf.drain(..2 + len);

        let meta = QueryMeta {
            inbound: ctx.inbound.clone(),
            source: Some(ctx.source.ip()),
            network: Some("tcp".to_string()),
        };
        let resp = policy.exchange(ctx, &meta, &query).await?;
        let mut framed = Vec::with_capacity(2 + resp.len());
        framed.extend_from_slice(&(resp.len() as u16).to_be_bytes());
        framed.extend_from_slice(&resp);
        client.write_all(&framed).await?;
        client.flush().await?;
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn setup_budgets_preserve_long_dials_in_groups_and_detours() {
        use std::time::Duration;
        let budgets = super::outbound_setup_budgets(&serde_json::json!({"outbounds":[
            {"type":"direct","tag":"plain"},
            {"type":"vless","tag":"slow","connect_timeout":"30s"},
            {"type":"selector","tag":"group","outbounds":["plain","slow"]},
            {"type":"urltest","tag":"auto","outbounds":["group"]},
            {"type":"vless","tag":"via","connect_timeout":"2s","detour":"slow"}
        ]}))
        .unwrap();
        assert_eq!(budgets, [15, 45, 45, 45, 62].map(Duration::from_secs));
    }

    use super::*;
    use serde_json::json;

    #[test]
    fn multi_hop_chain_is_rejected_at_router_construction() {
        let text = include_str!("../../../../tests/golden/lx/chain_basic.json");
        let root = serde_json::from_str(text).unwrap();
        let Err(error) = Router::new(&root) else {
            panic!("expected an unsupported chain error");
        };
        assert!(
            error
                .to_string()
                .contains("multi-hop chain outbound is unsupported")
        );
    }

    #[tokio::test]
    async fn cancelled_endpoint_reload_restores_the_original_listener() {
        let port = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let root = json!({
            "endpoints": [{
                "type": "wireguard",
                "tag": "wg",
                "private_key": "ERERERERERERERERERERERERERERERERERERERERERE=",
                "address": ["10.66.66.1/24"],
                "listen_port": port,
                "peers": []
            }],
            "outbounds": [{"type": "direct", "tag": "d"}],
            "route": {"final": "d"}
        });
        let instance = crate::start(&root).await.unwrap();
        let router = instance.router();
        let old = router.inner();
        let Outbound::WireGuard(previous) = &old.outbounds[old.tags["wg"]] else {
            panic!("expected the original WireGuard endpoint");
        };
        let mut changed = root;
        changed["endpoints"][0]["mtu"] = json!(1300);
        let prepared = Router::prepare(&changed, &router, false).unwrap();
        let new = prepared.inner();
        let Outbound::WireGuard(replacement) = &new.outbounds[new.tags["wg"]] else {
            panic!("expected the replacement WireGuard endpoint");
        };
        let mut reload = router.prepare_endpoint_reload().await;
        reload.start(&old, &new).await.unwrap();
        assert!(previous.start_listen().await.is_err());

        drop(reload);
        let guard = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            router.prepare_endpoint_reload(),
        )
        .await
        .expect("cancelled reload still owns the reload lock");
        previous.start_listen().await.unwrap();
        assert!(replacement.start_listen().await.is_err());
        assert!(std::net::UdpSocket::bind(("127.0.0.1", port)).is_err());
        drop(guard);
        instance.shutdown_wait().await;
    }

    #[test]
    fn route_defaults_parse_string_and_object_resolver() {
        let d = RouteDefaults::parse(Some(&json!({
            "auto_detect_interface": true,
            "default_interface": "eth9",
            "default_mark": 42,
            "default_domain_resolver": "u"
        })))
        .unwrap();
        assert!(d.auto_detect_interface);
        assert_eq!(d.default_interface.as_deref(), Some("eth9"));
        assert_eq!(d.default_mark, Some(42));
        assert_eq!(d.default_domain_resolver.as_deref(), Some("u"));
        assert_eq!(d.bind_interface().as_deref(), Some("eth9"));

        let d = RouteDefaults::parse(Some(&json!({
            "default_domain_resolver": {"server": "u", "strategy": "prefer_ipv4"}
        })))
        .unwrap();
        assert_eq!(d.default_domain_resolver.as_deref(), Some("u"));
        assert_eq!(d.bind_interface(), None);

        let d = RouteDefaults::parse(Some(&json!({"default_domain_resolver": null}))).unwrap();
        assert_eq!(d.default_domain_resolver, None);

        RouteDefaults::parse(Some(&json!({"default_domain_resolver": ["x"]})))
            .expect_err("array form must fail");
        RouteDefaults::parse(Some(&json!({"auto_detect_interface": "yes"}))).ok();
    }

    /// The whole path, not just the lookup: a live socket, `prepare`, and a
    /// rule that names this very process. Linux-only because the searcher is.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_rule_can_route_by_the_process_that_opened_the_socket() {
        // the rule names whatever this test binary is called
        let own = std::fs::read_link("/proc/self/exe").expect("own exe");
        let name = own
            .file_name()
            .expect("file name")
            .to_string_lossy()
            .into_owned();
        let router = Router::new(&json!({
            "outbounds": [{"type": "direct", "tag": "d"}],
            "route": {
                "find_process": true,
                "rules": [{"process_name": name, "outbound": "d"}],
                "final": "d"
            }
        }))
        .expect("router");

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let client = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
        let (server, _) = listener.accept().expect("accept");

        let mut ctx = ConnContext::new(
            "in",
            client.local_addr().expect("source"),
            Target::Ip(server.local_addr().expect("server")),
            "tcp",
        );
        prepare(&mut ctx, true).expect("ordinary destination");
        let owner = ctx.process.as_ref().expect("prepare found the owner");
        assert_eq!(owner.path, own.to_string_lossy(), "this very test binary");
        assert!(
            router.inner().rules[0].matches(&ctx),
            "and the rule matches it"
        );
        drop((client, server));
    }

    #[test]
    fn router_applies_route_defaults_to_direct() {
        let router = Router::new(&json!({
            "outbounds": [
                {"type": "direct", "tag": "marked"},
                {"type": "direct", "tag": "plain"}
            ],
            "route": {
                "final": "plain",
                "default_interface": "lo",
                "default_mark": 7,
                "default_domain_resolver": "u"
            }
        }))
        .unwrap();
        assert_eq!(router.defaults().default_mark, Some(7));
        assert_eq!(router.defaults().bind_interface().as_deref(), Some("lo"));
        assert_eq!(
            router.defaults().default_domain_resolver.as_deref(),
            Some("u"),
            "route defaults install the ddr tag"
        );

        // Explicit outbound fields win over route defaults. `routing_mark` is
        // Linux-only, and off Linux the reference refuses it, so the mark can
        // only be checked there; the interface option is portable.
        let router = Router::new(&json!({
            "outbounds": [{"type": "direct", "tag": "d", "bind_interface": "eth0"}],
            "route": {"final": "d", "default_interface": "lo", "default_mark": 7}
        }))
        .unwrap();
        match router.inner().outbounds.first() {
            Some(Outbound::Direct(d)) => {
                assert_eq!(d.dial.bind_interface.as_deref(), Some("eth0"));
            }
            _ => panic!("expected direct outbound"),
        }

        #[cfg(target_os = "linux")]
        {
            let router = Router::new(&json!({
                "outbounds": [{"type": "direct", "tag": "d", "routing_mark": 99}],
                "route": {"final": "d", "default_mark": 7}
            }))
            .unwrap();
            match router.inner().outbounds.first() {
                Some(Outbound::Direct(d)) => assert_eq!(d.dial.routing_mark, Some(99)),
                _ => panic!("expected direct outbound"),
            }
        }

        // Proxy sockets inherit defaults too; explicit values still win.
        #[cfg(target_os = "linux")]
        for explicit in [None, Some(99)] {
            let mut outbound = json!({
                "type": "vless", "tag": "v", "server": "127.0.0.1", "server_port": 443,
                "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"
            });
            if let Some(mark) = explicit {
                outbound["routing_mark"] = json!(mark);
                outbound["bind_interface"] = json!("eth0");
            }
            let router = Router::new(&json!({
                "outbounds": [outbound],
                "route": {"final": "v", "default_mark": 7, "default_interface": "lo"}
            }))
            .unwrap();
            match router.inner().outbounds.first() {
                Some(Outbound::Vless(v)) => {
                    assert_eq!(v.dial.routing_mark, Some(explicit.unwrap_or(7)));
                    assert_eq!(
                        v.dial.bind_interface.as_deref(),
                        Some(if explicit.is_some() { "eth0" } else { "lo" })
                    );
                }
                _ => panic!("expected vless outbound"),
            }
        }

        // No route section defaults to empty ddr tag.
        let router = Router::new(&json!({"outbounds": [{"type": "direct", "tag": "d"}]})).unwrap();
        assert_eq!(router.defaults().default_domain_resolver, None);
    }

    #[test]
    fn clash_delay_history_records_and_groups_derive() {
        let router = Router::new(&json!({
            "outbounds": [
                {"type": "direct", "tag": "d1"},
                {"type": "direct", "tag": "dead"},
                {"type": "selector", "tag": "sel", "outbounds": ["d1", "dead"]}
            ],
            "route": {"final": "d1"}
        }))
        .unwrap();
        let d1 = router.inner().tags["d1"];
        let sel = router.inner().tags["sel"];

        assert!(router.delay_history(d1).is_none(), "no probe, no record");
        router.record_delay(d1, 654);
        let (time, delay) = router.delay_history(d1).expect("recorded");
        assert_eq!(delay, 654);
        assert!(time.contains('T') && time.ends_with('Z'), "RFC3339: {time}");
        let (group_time, group_delay) = router.delay_history(sel).expect("derived");
        assert_eq!(group_delay, 654, "selector follows its current member");
        assert_eq!(group_time, time, "same record, one timestamp");

        router
            .select_member("sel", "dead")
            .expect("selector switches");
        assert!(
            router.delay_history(sel).is_none(),
            "the new member has no record of its own"
        );

        router.record_delay(d1, 700);
        let (_, delay) = router.delay_history(d1).expect("recorded");
        assert_eq!(delay, 700, "one slot, replaced per probe");
        router.select_member("sel", "d1").unwrap();
        router.clear_delay(sel);
        assert!(router.delay_history(d1).is_none());
        assert!(router.delay_history(sel).is_none());
        router.record_delay(d1, 701);
        assert_eq!(router.delay_history(sel).unwrap().1, 701, "recovery");
    }

    #[tokio::test]
    #[cfg(feature = "clash-api")]
    async fn probe_snapshot_keeps_its_indices_when_reload_removes_a_member() {
        let router = Router::new(&json!({"outbounds":[{"type":"direct","tag":"primary"},
            {"type":"direct","tag":"removed"}]}))
        .unwrap();
        let generation = router.generation();
        let index = generation.inner().index_of("removed").unwrap();
        let probe = router.probe_snapshot(generation);
        router
            .reload(&json!({"outbounds":[{"type":"direct","tag":"primary"}]}))
            .await
            .unwrap();
        assert_eq!(probe.index_of("removed"), Some(index));
        assert!(router.index_of("removed").is_none());
        probe.record_delay(index, 23);
        assert_eq!(probe.delay_history(index).unwrap().1, 23);
        assert!(router.delay_history(index).is_none());
        probe.while_current_probe(|| panic!("a retired probe must not switch the live group"));
    }

    #[tokio::test]
    async fn routing_generation_keeps_its_neighbor_resolver() {
        let config = |leases: &str| {
            json!({"route":{"find_neighbor":true,"dhcp_lease_files":[leases]},
                "outbounds":[{"type":"direct","tag":"direct"}]})
        };
        let router = Router::new(&config("first-generation.leases")).unwrap();
        let first = router.generation();
        let old_neighbor = first
            .scope(async { dns::neighbor_in_scope().unwrap() })
            .await;
        router
            .reload(&config("second-generation.leases"))
            .await
            .unwrap();
        let new_neighbor = router
            .generation()
            .scope(async { dns::neighbor_in_scope().unwrap() })
            .await;
        let pinned_neighbor = first
            .scope(async { dns::neighbor_in_scope().unwrap() })
            .await;
        let recaptured_neighbor = router
            .generation_of(first.inner())
            .scope(async { dns::neighbor_in_scope().unwrap() })
            .await;
        assert!(!Arc::ptr_eq(&old_neighbor, &new_neighbor));
        assert!(Arc::ptr_eq(&old_neighbor, &pinned_neighbor));
        assert!(Arc::ptr_eq(&old_neighbor, &recaptured_neighbor));
    }

    #[tokio::test]
    async fn router_hot_reload_migrates_delay_and_selectors() {
        let root1 = json!({
            "outbounds": [
                {"type": "direct", "tag": "d1"},
                {"type": "direct", "tag": "d2"},
                {"type": "selector", "tag": "sel", "outbounds": ["d1", "d2"]}
            ],
            "route": {"final": "d1"}
        });
        let router = Router::new(&root1).unwrap();
        let d2 = router.index_of("d2").unwrap();
        router.record_delay(d2, 123);
        router.select_member("sel", "d2").unwrap();

        // New config with reordered outbounds or added outbound:
        let root2 = json!({
            "outbounds": [
                {"type": "direct", "tag": "d3"},
                {"type": "direct", "tag": "d2"},
                {"type": "direct", "tag": "d1"},
                {"type": "selector", "tag": "sel", "outbounds": ["d1", "d2", "d3"]}
            ],
            "route": {"final": "d2"}
        });
        router.reload(&root2).await.unwrap();

        // Verify delay history migrated for d2:
        let new_d2 = router.index_of("d2").unwrap();
        assert_eq!(router.delay_history(new_d2).unwrap().1, 123);

        // Verify selector choice preserved:
        let sel_idx = router.index_of("sel").unwrap();
        assert_eq!(router.delay_history(sel_idx).unwrap().1, 123);
    }

    #[tokio::test]
    async fn xray_observer_reload_keeps_results_for_an_unchanged_probe_path() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        use tokio::time::{Duration, timeout};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let peer = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut chunk = [0; 512];
            while !request.windows(4).any(|end| end == b"\r\n\r\n") {
                let count = stream.read(&mut chunk).await.unwrap();
                assert_ne!(count, 0);
                request.extend_from_slice(&chunk[..count]);
            }
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .unwrap();
        });
        let mut config = json!({
            "outbounds": [
                {"type": "block", "tag": "backup"},
                {"type": "direct", "tag": "healthy"},
                {"type": "xray_balancer", "tag": "preferred", "outbounds": ["healthy"],
                 "fallback": "backup", "observatory": "provider",
                 "strategy": {"type": "leastPing"}}
            ],
            "route": {"final": "preferred"},
            "xray_observatories": {"provider": {
                "type": "simple", "outbounds": ["healthy"],
                "probeURL": format!("http://{addr}/health"), "probeInterval": "5m"
            }}
        });
        let router = Router::new(&config).unwrap();
        let selected = || {
            let inner = router.inner();
            let group = inner.index_of("preferred").unwrap();
            inner.resolve_balancer(group).unwrap()
        };
        let healthy = router.index_of("healthy").unwrap();
        timeout(Duration::from_secs(3), async {
            while selected() != healthy {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("initial health probe");
        peer.await.unwrap();

        config["route"]["rules"] =
            json!([{"domain": ["unrelated.example"], "action": "route", "outbound": "backup"}]);
        router.reload(&config).await.unwrap();
        assert_eq!(selected(), healthy);

        config["outbounds"]
            .as_array_mut()
            .unwrap()
            .insert(0, json!({"type": "direct", "tag": "unrelated"}));
        router.reload(&config).await.unwrap();
        let moved = router.index_of("healthy").unwrap();
        assert_ne!(moved, healthy);
        assert_eq!(selected(), moved);

        config["outbounds"][moved]["disable_tcp_keep_alive"] = json!(true);
        router.reload(&config).await.unwrap();
        assert_eq!(selected(), router.index_of("backup").unwrap());
        for task in router.take_probe_tasks() {
            task.abort();
        }
    }

    #[test]
    fn reject_error_flood_and_no_drop() {
        let flood = rule::RejectFlood::default();
        for _ in 0..50 {
            let e = reject_error(RejectMethod::Default, false, &flood);
            assert_eq!(e.kind(), io::ErrorKind::ConnectionRefused, "pre-flood");
        }
        let e = reject_error(RejectMethod::Default, false, &flood);
        assert_eq!(
            e.kind(),
            io::ErrorKind::ConnectionReset,
            "51st hit escalates to drop"
        );

        let flood = rule::RejectFlood::default();
        for _ in 0..60 {
            let e = reject_error(RejectMethod::Default, true, &flood);
            assert_eq!(
                e.kind(),
                io::ErrorKind::ConnectionRefused,
                "no_drop never floods"
            );
        }

        let flood = rule::RejectFlood::default();
        let e = reject_error(RejectMethod::Drop, false, &flood);
        assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
        assert!(!flood.trigger(), "drop method must not touch the counter");
    }

    #[tokio::test]
    async fn action_resolve_failure_is_non_fatal_and_continues_routing() {
        let config = json!({
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "direct", "tag": "fallback"}
            ],
            "route": {
                "rules": [
                    {
                        "domain_suffix": ["youtube.com"],
                        "action": "resolve",
                        "server": "non-existent-dns-server"
                    },
                    {
                        "domain_suffix": ["youtube.com"],
                        "action": "route",
                        "outbound": "fallback"
                    }
                ],
                "final": "direct"
            }
        });
        let router = Router::new(&config).unwrap();
        let mut ctx = ConnContext::new(
            "tun",
            "192.168.1.100:12345".parse().unwrap(),
            Target::Domain("www.youtube.com".into(), 443),
            "tcp",
        );
        let decision = router
            .route_raw(&mut ctx)
            .await
            .expect("route should succeed despite resolve failure");
        let Decision::Outbound(idx) = decision else {
            panic!("expected outbound decision");
        };
        assert_eq!(idx, router.index_of("fallback").unwrap());
    }

    async fn test_guard() -> tokio::sync::MutexGuard<'static, ()> {
        static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        LOCK.lock().await
    }

    #[tokio::test]
    async fn action_resolve_rewrites_destination_to_ip_and_preserves_domain() {
        let _g = test_guard().await;
        let dns_config = json!({
            "dns": {
                "servers": [
                    {
                        "type": "hosts",
                        "tag": "local-dns",
                        "predefined": {
                            "www.youtube.com": "142.250.186.206"
                        }
                    }
                ],
                "final": "local-dns"
            }
        });
        let dns = crate::dns::DnsService::build(&dns_config).unwrap().unwrap();
        crate::dns::set_service(Some(dns));

        let config = json!({
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "direct", "tag": "yt-out"}
            ],
            "route": {
                "rules": [
                    {
                        "domain_suffix": ["youtube.com"],
                        "action": "resolve",
                        "server": "local-dns"
                    },
                    {
                        "domain_suffix": ["youtube.com"],
                        "action": "route",
                        "outbound": "yt-out"
                    }
                ],
                "final": "direct"
            }
        });
        let router = Router::new(&config).unwrap();
        let mut ctx = ConnContext::new(
            "tun",
            "192.168.1.100:12345".parse().unwrap(),
            Target::Domain("www.youtube.com".into(), 443),
            "tcp",
        );
        let decision = router
            .route_raw(&mut ctx)
            .await
            .expect("route should succeed");
        let Decision::Outbound(idx) = decision else {
            panic!("expected outbound decision");
        };
        assert_eq!(idx, router.index_of("yt-out").unwrap());
        // Verify ctx.domain is preserved for subsequent rules
        assert_eq!(ctx.domain.as_deref(), Some("www.youtube.com"));
        // Verify ctx.destination is rewritten to resolved IP:
        assert_eq!(
            ctx.destination,
            Target::Ip("142.250.186.206:443".parse().unwrap())
        );

        crate::dns::set_service(None);
    }

    #[test]
    fn local_rule_set_payload_requires_the_declared_container() {
        let source = json!({"format": "source"});
        let source = source.as_object().unwrap();
        let tsrs = json!({"format": "tsrs"});
        let tsrs = tsrs.as_object().unwrap();
        let valid_empty = br#"{"version":3,"rules":[]}"#;
        let at = "route.rule_set[0]";

        assert!(parse_rule_set_payload(br#"{"rules":{}}"#, source, at, false).is_err());
        assert!(parse_rule_set_payload(valid_empty, tsrs, at, false).is_err());
        assert!(matches!(
            parse_rule_set_payload(valid_empty, source, at, false),
            Ok(rule_set::RuleSetSource::Json(rules)) if rules.is_empty()
        ));
    }
}
