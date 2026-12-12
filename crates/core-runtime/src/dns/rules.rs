//! DNS rule matching: the subset of `dns.rules` matchers/actions used by
//! real configs, evaluated sequentially like sing-box.

use std::net::IpAddr;
use std::sync::Arc;

use base64::Engine as _;
use hickory_proto::rr::RecordType;
use regex::Regex;
use serde_json::Value;

use super::codec::QueryInfo;
use crate::route::rule_set::RuleSetRegistry;

/// Identity used only to compare policies within one running process. Hot
/// reload keeps the old registry alive while building the next one and shares
/// unchanged inline/local sets. A changed file or a reloaded remote gives a
/// new Arc even when the DNS rule still names the same tag. Hosts files,
/// CA files, and direct DNS detours may change behind an unchanged DNS section.
pub(crate) fn configuration_identity(root: &Value, registry: &RuleSetRegistry) -> Option<[u8; 32]> {
    fn collect(rules: &[Value], registry: &RuleSetRegistry, sets: &mut Vec<usize>) -> Option<()> {
        for rule in rules {
            let map = rule.as_object()?;
            // Hostnames and MAC addresses depend on the live neighbor table.
            if !string_list(map, "source_hostname", "dns.rules")
                .ok()?
                .is_empty()
                || !string_list(map, "source_mac_address", "dns.rules")
                    .ok()?
                    .is_empty()
            {
                return None;
            }
            for tag in string_list(map, "rule_set", "dns.rules").ok()? {
                sets.push(Arc::as_ptr(registry.get(&tag)?).addr());
            }
            if rule.get("type").and_then(Value::as_str) == Some("logical")
                && let Some(nested) = rule.get("rules").and_then(Value::as_array)
            {
                collect(nested, registry, sets)?;
            }
        }
        Some(())
    }

    fn file_digest(path: &str) -> Option<[u8; 32]> {
        if !std::fs::metadata(path).ok()?.is_file() {
            return None;
        }
        let mut hash = blake3::Hasher::new();
        hash.update_reader(std::fs::File::open(path).ok()?).ok()?;
        Some(*hash.finalize().as_bytes())
    }

    let dns = root.get("dns");
    let mut sets = Vec::new();
    if let Some(rules) = dns
        .and_then(|value| value.get("rules"))
        .and_then(Value::as_array)
    {
        collect(rules, registry, &mut sets)?;
    }
    let mut files = Vec::new();
    let mut detours = Vec::new();
    let mut system_lookup = dns.is_none();
    for server in dns
        .and_then(|value| value.get("servers"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let kind = server.get("type").and_then(Value::as_str);
        // MagicDNS reads the endpoint's live netmap. Its answers can change
        // even when the endpoint tag and configuration stay the same.
        if kind == Some("tailscale") {
            return None;
        }
        if kind == Some("local")
            && server
                .get("neighbor_domain")
                .is_some_and(|value| !value.is_null())
        {
            return None;
        }
        if kind == Some("hosts") {
            for path in super::transport::hosts_paths(server.get("path")).ok()? {
                files.push(file_digest(&path)?);
            }
        }
        // The DNS service opens its CA file independently of this check.
        // A separate read could fingerprint a different version of the file
        // from the trust roots actually loaded by the service.
        if matches!(kind, Some("tls" | "https" | "quic" | "h3"))
            && let Some(tls) = server.get("tls").and_then(Value::as_object)
            && tls
                .get("enabled")
                .is_none_or(|value| value.as_bool() == Some(true))
            && tls
                .get("certificate_path")
                .and_then(Value::as_str)
                .is_some()
        {
            return None;
        }
        system_lookup |= matches!(kind, Some("local" | "dhcp" | "resolved"))
            || (matches!(kind, Some("udp" | "tcp" | "tls" | "https" | "quic" | "h3"))
                && server
                    .get("domain_resolver")
                    .and_then(Value::as_str)
                    .is_none()
                && server
                    .get("server")
                    .and_then(Value::as_str)
                    .is_some_and(|name| super::transport::is_ip_literal(name).is_none()));
        if let Some(tag) = server
            .get("detour")
            .and_then(Value::as_str)
            .filter(|tag| !tag.is_empty())
        {
            let outbound = root
                .get("outbounds")?
                .as_array()?
                .iter()
                .find(|outbound| outbound.get("tag").and_then(Value::as_str) == Some(tag))?;
            // A direct detour has no selector state or nested proxy session.
            if outbound.get("type").and_then(Value::as_str) != Some("direct")
                || outbound
                    .get("detour")
                    .and_then(Value::as_str)
                    .is_some_and(|tag| !tag.is_empty())
            {
                return None;
            }
            if root
                .pointer("/route/auto_detect_interface")
                .and_then(Value::as_bool)
                == Some(true)
                && root
                    .pointer("/route/default_interface")
                    .and_then(Value::as_str)
                    .is_none()
                && outbound
                    .get("bind_interface")
                    .and_then(Value::as_str)
                    .is_none_or(str::is_empty)
            {
                // The effective interface can change without a config edit.
                return None;
            }
            detours.push(outbound);
        }
    }
    if system_lookup {
        files.push(file_digest(&super::transport::default_hosts_path())?);
        #[cfg(target_os = "linux")]
        files.push(file_digest("/etc/resolv.conf")?);
    }
    Some(
        crate::json_digest(&(
            dns,
            root.pointer("/route/default_domain_resolver"),
            sets,
            files,
            detours,
            root.pointer("/route/default_mark"),
            root.pointer("/route/default_interface"),
            root.pointer("/route/auto_detect_interface"),
        ))
        .into(),
    )
}

/// Per-query metadata visible to rule matchers.
#[derive(Debug, Default, Clone)]
pub struct QueryMeta {
    pub inbound: Option<String>,
    pub source: Option<IpAddr>,
    /// `"udp"` / `"tcp"`.
    pub network: Option<String>,
}

#[derive(Debug, Clone)]
pub enum Action {
    Route {
        server: String,
        rewrite_ttl: Option<u32>,
        disable_cache: bool,
    },
    RouteOptions {
        rewrite_ttl: Option<u32>,
        disable_cache: bool,
    },
    Reject,
    /// Resolve without terminating the rule walk.
    Evaluate {
        server: String,
        rewrite_ttl: Option<u32>,
        disable_cache: bool,
    },
    /// Return the most recently evaluated response.
    Respond,
    /// `predefined`: a synthesized answer (rcode + answer/ns/extra records).
    Predefined(PredefinedResponse),
}

/// `option.DNSRouteActionPredefined`, already decoded into wire records.
#[derive(Debug, Clone, Default)]
pub struct PredefinedResponse {
    pub rcode: Option<u8>,
    pub answer: Vec<hickory_proto::rr::Record>,
    pub ns: Vec<hickory_proto::rr::Record>,
    pub extra: Vec<hickory_proto::rr::Record>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectMethod {
    Refused,
    Drop,
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub inbound: Vec<String>,
    pub query_type: Vec<RecordType>,
    pub domain: Vec<String>,
    pub domain_suffix: Vec<String>,
    pub domain_keyword: Vec<String>,
    pub domain_regex: Vec<Regex>,
    pub source_ip_cidr: Vec<super::transport::IpPrefix>,
    pub ip_cidr: Vec<super::transport::IpPrefix>,
    /// `route.find_neighbor`: the asking client's hardware address and DHCP
    /// hostname.
    pub source_mac: Vec<crate::route::neighbor::MacAddr>,
    pub source_hostname: Vec<String>,
    pub network: Vec<String>,
    /// The rule sets this DNS rule consults.
    pub rule_sets: Vec<std::sync::Arc<crate::route::rule_set::RuleSet>>,
    pub invert: bool,
    pub match_response: bool,
    pub action: Action,
    pub reject_method: RejectMethod,
    /// `type: logical` — the sub rules and the `and`/`or` mode.
    pub sub_rules: Vec<Rule>,
    pub logical: bool,
    pub mode_or: bool,
}

/// Options accumulated by `route` / `route-options` actions along the walk.
#[derive(Debug, Default, Clone)]
pub struct WalkOptions {
    pub rewrite_ttl: Option<u32>,
    pub disable_cache: bool,
}

impl Rule {
    pub fn build(obj: &Value, at: &str) -> anyhow::Result<Self> {
        Self::build_with_rule_sets(obj, at, &crate::route::rule_set::RuleSetRegistry::new())
    }

    pub fn build_with_rule_sets(
        obj: &Value,
        at: &str,
        registry: &crate::route::rule_set::RuleSetRegistry,
    ) -> anyhow::Result<Self> {
        Self::build_nested(obj, at, registry, false)
    }

    /// `nested` marks a logical rule's sub rule: it is a pure matcher and may
    /// carry no action of its own.
    fn build_nested(
        obj: &Value,
        at: &str,
        registry: &crate::route::rule_set::RuleSetRegistry,
        _nested: bool,
    ) -> anyhow::Result<Self> {
        let map = obj
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("{at}: must be an object"))?;
        if obj.get("type").and_then(Value::as_str) == Some("logical") {
            return Self::build_logical(obj, at, registry);
        }

        let inbound = string_list(map, "inbound", at)?;
        let query_type = string_list(map, "query_type", at)?
            .into_iter()
            .map(|raw| {
                super::codec::parse_record_type(&raw)
                    .ok_or_else(|| anyhow::anyhow!("{at}: unknown query_type {raw:?}"))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        let domain = string_list(map, "domain", at)?
            .iter()
            .map(|s| super::codec::normalize_name(s))
            .collect();
        let domain_suffix = string_list(map, "domain_suffix", at)?
            .iter()
            .map(|s| super::codec::normalize_name(s))
            .collect();
        let domain_keyword = string_list(map, "domain_keyword", at)?;
        let domain_regex = string_list(map, "domain_regex", at)?
            .into_iter()
            .map(|expr| {
                Regex::new(&core_config::go_regex::translate(&expr))
                    .map_err(|e| anyhow::anyhow!("{at}: parse expression {expr:?}: {e}"))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        let network = string_list(map, "network", at)?;
        let rule_set_tags = string_list(map, "rule_set", at)?;
        let rule_sets = registry.resolve(&rule_set_tags)?;
        let source_ip_cidr = string_list(map, "source_ip_cidr", at)?
            .into_iter()
            .map(|raw| {
                parse_rule_prefix(&raw)
                    .map_err(|e| anyhow::anyhow!("{at}: bad source_ip_cidr {raw:?}: {e}"))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;

        let invert = map.get("invert").and_then(Value::as_bool).unwrap_or(false);
        let match_response = match map.get("match_response") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(Value::String(_)) => true,
            Some(_) => anyhow::bail!("{at}: invalid match_response value"),
        };

        let action_raw = map.get("action").and_then(Value::as_str).unwrap_or("");
        let rewrite_ttl = map
            .get("rewrite_ttl")
            .and_then(Value::as_u64)
            .map(|t| t as u32);
        let disable_cache = map
            .get("disable_cache")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let mut reject_method = RejectMethod::Refused;
        let action = match action_raw {
            "route" | "" => match map.get("server").and_then(Value::as_str) {
                Some(server) => Action::Route {
                    server: server.to_string(),
                    rewrite_ttl,
                    disable_cache,
                },
                // a nested rule is only a matcher; the parent carries the action
                // an empty server means the dns final transport
                None => Action::Route {
                    server: String::new(),
                    rewrite_ttl,
                    disable_cache,
                },
            },
            "route-options" => Action::RouteOptions {
                rewrite_ttl,
                disable_cache,
            },
            "reject" => {
                reject_method = match map.get("method").and_then(Value::as_str) {
                    None | Some("") | Some("default") => RejectMethod::Refused,
                    Some("drop") => RejectMethod::Drop,
                    Some(other) => anyhow::bail!("{at}: unknown reject method {other:?}"),
                };
                Action::Reject
            }
            "evaluate" => Action::Evaluate {
                server: map
                    .get("server")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                rewrite_ttl,
                disable_cache,
            },
            "respond" => Action::Respond,
            "predefined" => Action::Predefined(build_predefined(map, at)?),
            other => anyhow::bail!("{at}: unknown dns rule action {other:?}"),
        };

        Ok(Self {
            inbound,
            query_type,
            domain,
            domain_suffix,
            domain_keyword,
            domain_regex,
            source_ip_cidr,
            ip_cidr: string_list(map, "ip_cidr", at)?
                .into_iter()
                .map(|raw| {
                    parse_rule_prefix(&raw)
                        .map_err(|e| anyhow::anyhow!("{at}: bad ip_cidr {raw:?}: {e}"))
                })
                .collect::<anyhow::Result<Vec<_>>>()?,
            source_mac: string_list(map, "source_mac_address", at)?
                .iter()
                .map(|raw| crate::route::neighbor::parse_mac(raw).unwrap_or([0; 6]))
                .collect(),
            source_hostname: string_list(map, "source_hostname", at)?,
            network,
            rule_sets,
            invert,
            match_response,
            action,
            reject_method,
            sub_rules: Vec::new(),
            logical: false,
            mode_or: false,
        })
    }

    pub fn matches(&self, meta: &QueryMeta, query: &QueryInfo) -> bool {
        self.matches_stage(meta, query, None)
    }

    pub fn matches_stage(
        &self,
        meta: &QueryMeta,
        query: &QueryInfo,
        ips: Option<&[IpAddr]>,
    ) -> bool {
        self.match_outcome(meta, query, ips).unwrap_or(false)
    }

    fn match_outcome(
        &self,
        meta: &QueryMeta,
        query: &QueryInfo,
        ips: Option<&[IpAddr]>,
    ) -> Option<bool> {
        // A missing response is not a predicate miss that invert may turn into a hit.
        if (self.match_response || !self.ip_cidr.is_empty()) && ips.is_none() {
            return None;
        }
        if self.logical {
            let mut missing = false;
            for sub in &self.sub_rules {
                match sub.match_outcome(meta, query, ips) {
                    Some(hit) if hit == self.mode_or => return Some(hit != self.invert),
                    None => missing = true,
                    _ => {}
                }
            }
            if missing {
                return None;
            }
            let hit = !self.mode_or && !self.sub_rules.is_empty();
            return Some(hit != self.invert);
        }
        let hit = self.matches_inner(meta, query, ips);
        Some(hit != self.invert)
    }

    /// `option.LogicalDNSRule`: the action lives on the parent, the sub rules
    /// are pure matchers (`DNS rule action is not supported in nested rules`).
    fn build_logical(
        obj: &Value,
        at: &str,
        registry: &crate::route::rule_set::RuleSetRegistry,
    ) -> anyhow::Result<Self> {
        let map = obj
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("{at}: must be an object"))?;
        let mode = map.get("mode").and_then(Value::as_str).unwrap_or("and");
        if !matches!(mode, "and" | "or") {
            anyhow::bail!("{at}: bad option: logical rule mode {mode:?}");
        }
        let mut sub_rules = Vec::new();
        for (i, sub) in map
            .get("rules")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default()
            .iter()
            .enumerate()
        {
            let sub_at = format!("{at}.rules[{i}]");
            if sub
                .as_object()
                .is_some_and(|object| object.contains_key("action"))
            {
                anyhow::bail!("{sub_at}: DNS rule action is not supported in nested rules");
            }
            sub_rules.push(Rule::build_nested(sub, &sub_at, registry, true)?);
        }
        let mut parent = map.clone();
        parent.remove("type");
        parent.remove("rules");
        let mut rule = Rule::build_with_rule_sets(&Value::Object(parent), at, registry)?;
        rule.invert = map.get("invert").and_then(Value::as_bool).unwrap_or(false);
        rule.sub_rules = sub_rules;
        rule.logical = true;
        rule.mode_or = mode == "or";
        Ok(rule)
    }

    /// The rule-set view of a DNS query: domain, source and destination ports.
    fn matches_rule_sets(
        &self,
        meta: &QueryMeta,
        query: &QueryInfo,
        ips: Option<&[IpAddr]>,
    ) -> bool {
        if self.rule_sets.is_empty() {
            return false;
        }
        let source = meta
            .source
            .map(|address| std::net::SocketAddr::new(address, 0))
            .unwrap_or_else(|| std::net::SocketAddr::from(([0, 0, 0, 0], 0)));
        let mut context = crate::route::ConnContext::new(
            meta.inbound.as_deref().unwrap_or(""),
            source,
            crate::inbound::Target::Domain(query.name.clone(), 0),
            "udp",
        );
        context.query_type = Some(u16::from(query.qtype));
        if self.match_response {
            context.domain = Some(query.name.clone());
            return ips.unwrap_or_default().iter().any(|ip| {
                context.destination = crate::inbound::Target::Ip(std::net::SocketAddr::new(*ip, 0));
                self.rule_sets.iter().any(|set| set.matches(&context))
            });
        }
        self.rule_sets.iter().any(|set| set.matches(&context))
    }

    fn matches_inner(&self, meta: &QueryMeta, query: &QueryInfo, ips: Option<&[IpAddr]>) -> bool {
        if !self.inbound.is_empty() {
            let Some(inbound) = meta.inbound.as_deref() else {
                return false;
            };
            if !self.inbound.iter().any(|i| i == inbound) {
                return false;
            }
        }
        if !self.query_type.is_empty() && !self.query_type.contains(&query.qtype) {
            return false;
        }
        if !self.network.is_empty() {
            let Some(network) = meta.network.as_deref() else {
                return false;
            };
            if !self.network.iter().any(|n| n == network) {
                return false;
            }
        }
        if !self.source_ip_cidr.is_empty() {
            let Some(source) = meta.source else {
                return false;
            };
            if !self.source_ip_cidr.iter().any(|p| p.contains(source)) {
                return false;
            }
        }
        if !self.source_mac.is_empty() || !self.source_hostname.is_empty() {
            // the neighbour tables, when they are running at all
            let found = meta.source.and_then(|source| {
                crate::dns::neighbor_in_scope().map(|resolver| {
                    (
                        resolver.lookup_mac(source),
                        resolver.lookup_hostname(source),
                    )
                })
            });
            let (mac, hostname) = found.unwrap_or((None, None));
            if !self.source_mac.is_empty() && !mac.is_some_and(|mac| self.source_mac.contains(&mac))
            {
                return false;
            }
            if !self.source_hostname.is_empty()
                && !hostname
                    .as_deref()
                    .is_some_and(|name| self.source_hostname.iter().any(|item| item == name))
            {
                return false;
            }
        }
        if !self.ip_cidr.is_empty()
            && !ips
                .unwrap_or_default()
                .iter()
                .any(|ip| self.ip_cidr.iter().any(|prefix| prefix.contains(*ip)))
        {
            return false;
        }
        if !self.rule_sets.is_empty() && !self.matches_rule_sets(meta, query, ips) {
            return false;
        }
        (self.domain.is_empty()
            && self.domain_suffix.is_empty()
            && self.domain_keyword.is_empty()
            && self.domain_regex.is_empty())
            || self.domain.contains(&query.name)
            || self
                .domain_suffix
                .iter()
                .any(|suffix| crate::route::rule::domain_suffix_match(&query.name, suffix))
            || self
                .domain_keyword
                .iter()
                .any(|k| query.name.contains(k.as_str()))
            || self.domain_regex.iter().any(|re| re.is_match(&query.name))
    }
}

fn parse_rcode(val: &Value) -> Result<Option<u8>, String> {
    if let Some(n) = val.as_u64() {
        return u8::try_from(n)
            .map(Some)
            .map_err(|_| "rcode exceeds 255".to_string());
    }
    if let Some(s) = val.as_str() {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        if let Ok(n) = trimmed.parse::<u8>() {
            return Ok(Some(n));
        }
        match trimmed.to_ascii_uppercase().as_str() {
            "NOERROR" => Ok(Some(0)),
            "FORMERR" => Ok(Some(1)),
            "SERVFAIL" => Ok(Some(2)),
            "NXDOMAIN" => Ok(Some(3)),
            "NOTIMP" => Ok(Some(4)),
            "REFUSED" => Ok(Some(5)),
            "YXDOMAIN" => Ok(Some(6)),
            "YXRRSET" => Ok(Some(7)),
            "NXRRSET" => Ok(Some(8)),
            "NOTAUTH" => Ok(Some(9)),
            "NOTZONE" => Ok(Some(10)),
            other => Err(format!("unknown rcode {other:?}")),
        }
    } else {
        Err(format!("invalid rcode format {val:?}"))
    }
}

/// `option.DNSRouteActionPredefined`: rcode plus wire-encoded records.
fn build_predefined(
    map: &serde_json::Map<String, Value>,
    at: &str,
) -> anyhow::Result<PredefinedResponse> {
    let rcode = match map.get("rcode") {
        None | Some(Value::Null) => None,
        Some(value) => {
            parse_rcode(value).map_err(|error| anyhow::anyhow!("{at}: bad option: {error}"))?
        }
    };
    let records = |key: &str| -> anyhow::Result<Vec<hickory_proto::rr::Record>> {
        let list = match map.get(key) {
            None | Some(Value::Null) => return Ok(Vec::new()),
            Some(value) => value
                .as_array()
                .ok_or_else(|| anyhow::anyhow!("{at}.{key}: must be an array"))?,
        };
        let mut out = Vec::with_capacity(list.len());
        for (i, record) in list.iter().enumerate() {
            let record_at = format!("{at}.{key}[{i}]");
            out.push(
                crate::dns::codec::decode_record(record, &record_at)
                    .map_err(|error| anyhow::anyhow!("{record_at}: {error}"))?,
            );
        }
        Ok(out)
    };
    Ok(PredefinedResponse {
        rcode,
        answer: records("answer")?,
        ns: records("ns")?,
        extra: records("extra")?,
    })
}

/// Standard base64 with padding, as the reference decoder expects. Wrapped
/// lines are tolerated because base64 URLs arrive that way.
pub fn base64_decode(raw: &str) -> anyhow::Result<Vec<u8>> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !matches!(c, '=' | '\n' | '\r'))
        .collect();
    base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(cleaned)
        .map_err(|e| anyhow::anyhow!("illegal base64 data: {e}"))
}

fn parse_rule_prefix(raw: &str) -> anyhow::Result<super::transport::IpPrefix> {
    if raw.contains('/') {
        return super::transport::IpPrefix::parse(raw);
    }
    let addr: IpAddr = raw.parse()?;
    let bits = if addr.is_ipv4() { 32 } else { 128 };
    super::transport::IpPrefix::parse(&format!("{addr}/{bits}"))
}

fn string_list(
    map: &serde_json::Map<String, Value>,
    key: &str,
    at: &str,
) -> anyhow::Result<Vec<String>> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(s)) => Ok(vec![s.clone()]),
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| anyhow::anyhow!("{at}: {key} entries must be strings"))
            })
            .collect(),
        Some(_) => Err(anyhow::anyhow!("{at}: {key} must be a string or array")),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn reload_identity_rejects_file_backed_dns_tls_roots() {
        let registry = RuleSetRegistry::default();
        for kind in ["tls", "https", "quic", "h3"] {
            let mut root = json!({
                "dns": {"servers": [{
                    "type": kind, "tag": "dns", "server": "192.0.2.1",
                    "tls": {"certificate_path": "ca.pem"},
                }]}
            });
            let identity = |root: &Value| configuration_identity(root, &registry);
            assert_eq!(identity(&root), None, "{kind}: implicitly enabled TLS");

            root["dns"]["servers"][0]["tls"]["enabled"] = json!(true);
            assert_eq!(identity(&root), None, "{kind}: explicitly enabled TLS");

            root["dns"]["servers"][0]["tls"]["enabled"] = json!(false);
            assert!(identity(&root).is_some(), "{kind}: disabled TLS");

            root["dns"]["servers"][0]["tls"] = json!({"certificate": "inline roots"});
            assert!(identity(&root).is_some(), "{kind}: inline roots");
        }
    }

    #[test]
    fn reload_identity_tracks_the_dns_detour_by_tag() {
        let mut root = json!({
            "dns": {"servers": [{"type": "tcp", "tag": "dns", "server": "192.0.2.1", "detour": "wan"}]},
            "outbounds": [
                {"type": "direct", "tag": "wan", "routing_mark": 10},
                {"type": "direct", "tag": "other"}
            ]
        });
        let registry = RuleSetRegistry::default();
        let original = configuration_identity(&root, &registry).unwrap();
        root["outbounds"].as_array_mut().unwrap().swap(0, 1);
        assert_eq!(configuration_identity(&root, &registry), Some(original));

        root["outbounds"][1]["routing_mark"] = json!(20);
        let changed = configuration_identity(&root, &registry).unwrap();
        assert_ne!(changed, original);

        root["outbounds"][1] = json!({"type": "selector", "tag": "wan", "outbounds": ["other"]});
        assert_eq!(configuration_identity(&root, &registry), None);
    }

    #[test]
    fn reload_identity_rejects_live_tailscale_dns() {
        let mut root = json!({
            "dns": {"servers": [{"type": "tailscale", "tag": "dns", "endpoint": "mesh"}]},
            "endpoints": [
                {"type": "tailscale", "tag": "mesh", "control_url": "https://first.example"}
            ]
        });
        let registry = RuleSetRegistry::default();
        assert_eq!(configuration_identity(&root, &registry), None);

        root["endpoints"][0]["control_url"] = json!("https://second.example");
        assert_eq!(configuration_identity(&root, &registry), None);
    }

    #[test]
    fn bare_rule_addresses_match_only_the_host() {
        for (address, other, bits) in [
            ("192.168.90.239", "192.168.90.238", 32),
            ("2001:db8::239", "2001:db8::238", 128),
        ] {
            let host: IpAddr = address.parse().unwrap();
            let other: IpAddr = other.parse().unwrap();
            assert_eq!(
                parse_rule_prefix(address).unwrap(),
                parse_rule_prefix(&format!("{address}/{bits}")).unwrap()
            );
            let source = Rule::build(&json!({"source_ip_cidr":address}), "rule").unwrap();
            let query = info("probe.example", RecordType::A);
            assert!(source.matches(
                &QueryMeta {
                    source: Some(host),
                    ..Default::default()
                },
                &query
            ));
            assert!(!source.matches(
                &QueryMeta {
                    source: Some(other),
                    ..Default::default()
                },
                &query
            ));
            let response =
                Rule::build(&json!({"match_response":true,"ip_cidr":address}), "rule").unwrap();
            assert!(response.matches_stage(&QueryMeta::default(), &query, Some(&[host])));
            assert!(!response.matches_stage(&QueryMeta::default(), &query, Some(&[other])));
        }
    }

    #[test]
    fn rule_addresses_reject_invalid_hosts_and_prefixes() {
        for address in [
            "invalid",
            "192.0.2.256",
            "192.0.2.1/33",
            "2001:db8::1/129",
            "192.0.2.1/",
        ] {
            for field in ["source_ip_cidr", "ip_cidr"] {
                let mut rule = json!({});
                rule[field] = json!(address);
                assert!(Rule::build(&rule, "rule").is_err());
            }
        }
    }

    #[test]
    fn response_predicates_nested_invert_and_missing_response() {
        let rule = Rule::build(&serde_json::json!({
            "type":"logical", "mode":"and", "action":"respond",
            "rules":[{"source_ip_cidr":"192.0.2.0/24", "domain":"probe.example"},
                {"match_response":true, "ip_cidr":["198.18.0.0/15", "fc00::/18"], "invert":true}]
        }), "rule").unwrap();
        let meta = QueryMeta {
            source: Some("192.0.2.2".parse().unwrap()),
            ..Default::default()
        };
        let query = info("probe.example", RecordType::A);
        assert!(!rule.matches(&meta, &query));
        for ip in ["203.0.113.7", "2001:db8::7"] {
            assert!(rule.matches_stage(&meta, &query, Some(&[ip.parse().unwrap()])));
        }
        for ip in ["198.18.0.2", "fc00::2"] {
            assert!(!rule.matches_stage(&meta, &query, Some(&[ip.parse().unwrap()])));
        }
        assert!(!rule.matches_stage(
            &QueryMeta::default(),
            &query,
            Some(&["203.0.113.7".parse().unwrap()])
        ));
        assert!(!rule.matches_stage(&meta, &info("other.example", RecordType::A), Some(&[])));
        assert!(Rule::build(&json!({"ip_cidr":"bad"}), "rule").is_err());
    }

    #[test]
    fn logical_action_keeps_transport_and_options() {
        let rule = Rule::build(
            &json!({"type":"logical", "mode":"or", "rules":[{"domain":"x"}],
            "action":"route", "server":"fake", "rewrite_ttl":42, "disable_cache":true}),
            "rule",
        )
        .unwrap();
        assert!(
            matches!(rule.action, Action::Route { server, rewrite_ttl:Some(42), disable_cache:true } if server == "fake")
        );
    }

    #[test]
    fn missing_response_stays_missing_through_logical_invert() {
        for mode in ["and", "or"] {
            let rule = Rule::build(
                &json!({"type":"logical", "mode":mode, "invert":true,
                "rules":[{"match_response":true, "ip_cidr":"203.0.113.0/24"}], "action":"reject"}),
                "rule",
            )
            .unwrap();
            assert!(!rule.matches(&QueryMeta::default(), &info("probe.example", RecordType::A)));
            assert!(rule.matches_stage(
                &QueryMeta::default(),
                &info("probe.example", RecordType::A),
                Some(&[])
            ));
        }
    }

    #[test]
    fn predefined_rcode_names_and_bounds() {
        for (name, code) in [
            ("NOERROR", 0),
            ("FORMERR", 1),
            ("SERVFAIL", 2),
            ("NXDOMAIN", 3),
            ("NOTIMP", 4),
            ("REFUSED", 5),
            ("YXDOMAIN", 6),
            ("YXRRSET", 7),
            ("NXRRSET", 8),
            ("NOTAUTH", 9),
            ("NOTZONE", 10),
        ] {
            for value in [
                json!(name),
                json!(name.to_lowercase()),
                json!(code),
                json!(code.to_string()),
            ] {
                let rule =
                    Rule::build(&json!({"action":"predefined", "rcode":value}), "rule").unwrap();
                let Action::Predefined(response) = rule.action else {
                    panic!("wrong action")
                };
                assert_eq!(response.rcode, Some(code));
            }
        }
        for value in [
            json!(256),
            json!("256"),
            json!(-1),
            json!(true),
            json!("unknown"),
        ] {
            assert!(Rule::build(&json!({"action":"predefined", "rcode":value}), "rule").is_err());
        }
    }

    #[test]
    fn domain_regex_reads_go_quoted_literals() {
        let rule = Rule::build(
            &json!({"action":"reject", "domain_regex":["^\\Qa.b\\E$"]}),
            "rule",
        )
        .unwrap();
        let meta = QueryMeta::default();
        assert!(rule.matches(&meta, &info("a.b", RecordType::A)));
        assert!(!rule.matches(&meta, &info("axb", RecordType::A)));
    }

    #[test]
    fn ruleset_miss_does_not_match_and_hit_keeps_other_conditions() {
        let mut rule = Rule::build(&json!({"action":"reject"}), "rule").unwrap();
        rule.rule_sets.push(std::sync::Arc::new(
            crate::route::rule_set::RuleSet::new(
                vec!["domains".into()],
                vec![json!({"domain_suffix":["example.com"]})],
            )
            .expect("rule set"),
        ));
        let meta = QueryMeta::default();
        assert!(rule.matches(&meta, &info("www.example.com", RecordType::A)));
        assert!(!rule.matches(&meta, &info("other.test", RecordType::A)));
        rule.invert = true;
        assert!(!rule.matches(&meta, &info("www.example.com", RecordType::A)));
        assert!(rule.matches(&meta, &info("other.test", RecordType::A)));
        rule.invert = false;
        rule.domain_keyword.push("allowed".into());
        assert!(!rule.matches(&meta, &info("www.example.com", RecordType::A)));
        assert!(rule.matches(&meta, &info("allowed.example.com", RecordType::A)));
    }

    #[test]
    fn headless_query_type_matches_alone_and_with_a_domain() {
        let meta = QueryMeta::default();
        for (source, allows_other) in [
            (json!({"query_type":"AAAA"}), true),
            (json!({"query_type":28,"domain":"example.com"}), false),
        ] {
            let mut rule = Rule::build(&json!({"action":"reject"}), "rule").unwrap();
            let rules = vec![source];
            assert_eq!(
                crate::route::mmap_set::tsrs_unsupported(&rules),
                Some("query_type")
            );
            rule.rule_sets.push(std::sync::Arc::new(
                crate::route::rule_set::RuleSet::new(vec!["records".into()], rules).unwrap(),
            ));
            assert!(rule.matches(&meta, &info("example.com", RecordType::AAAA)));
            assert!(!rule.matches(&meta, &info("example.com", RecordType::A)));
            assert_eq!(
                rule.matches(&meta, &info("other.test", RecordType::AAAA)),
                allows_other
            );
        }
    }

    #[test]
    fn logical_rules_combine_sub_rules() {
        let rule = Rule::build(
            &serde_json::json!({
                "type": "logical",
                "mode": "and",
                "action": "route",
                "server": "d",
                "rules": [
                    {"domain_suffix": ["rambler.ru"]},
                    {"query_type": ["A"]}
                ]
            }),
            "rules[0]",
        )
        .expect("logical and");
        assert!(rule.logical);
        let meta = QueryMeta::default();
        assert!(rule.matches(&meta, &info("x.rambler.ru", RecordType::A)));
        assert!(!rule.matches(&meta, &info("x.rambler.ru", RecordType::AAAA)));
        assert!(!rule.matches(&meta, &info("x.other.ru", RecordType::A)));

        let rule = Rule::build(
            &serde_json::json!({
                "type": "logical",
                "mode": "or",
                "action": "reject",
                "rules": [{"domain": ["a.test"]}, {"domain": ["b.test"]}]
            }),
            "rules[1]",
        )
        .expect("logical or");
        assert!(rule.matches(&meta, &info("a.test", RecordType::A)));
        assert!(rule.matches(&meta, &info("b.test", RecordType::A)));
        assert!(!rule.matches(&meta, &info("c.test", RecordType::A)));

        // invert wraps the whole logical rule
        let rule = Rule::build(
            &serde_json::json!({
                "type": "logical",
                "mode": "or",
                "invert": true,
                "action": "reject",
                "rules": [{"domain": ["a.test"]}]
            }),
            "rules[2]",
        )
        .expect("logical invert");
        assert!(!rule.matches(&meta, &info("a.test", RecordType::A)));
        assert!(rule.matches(&meta, &info("z.test", RecordType::A)));

        // a sub rule may not carry its own action
        let error = Rule::build(
            &serde_json::json!({
                "type": "logical",
                "action": "reject",
                "rules": [{"domain": ["a.test"], "action": "reject"}]
            }),
            "rules[3]",
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("DNS rule action is not supported in nested rules"),
            "{error}"
        );
        // and the mode is checked
        let error = Rule::build(
            &serde_json::json!({
                "type": "logical",
                "mode": "xor",
                "rules": [{"domain": ["a.test"]}]
            }),
            "rules[4]",
        )
        .unwrap_err();
        assert!(error.to_string().contains("logical rule mode"), "{error}");
    }

    #[test]
    fn predefined_action_decodes_records() {
        let rule = Rule::build(
            &serde_json::json!({
                "action": "predefined",
                "rcode": "3",
                "answer": [
                    {"type": "A", "name": "blocked.test", "ttl": 60, "value": "203.0.113.7"},
                    {"type": "TXT", "name": "blocked.test", "value": "hello"}
                ],
                "extra": [{"type": "AAAA", "name": "blocked.test", "value": "2001:db8::1"}]
            }),
            "rules[0]",
        )
        .expect("predefined");
        let Action::Predefined(response) = &rule.action else {
            panic!("expected a predefined action");
        };
        assert_eq!(response.rcode, Some(3));
        assert_eq!(response.answer.len(), 2);
        assert_eq!(response.answer[0].record_type(), RecordType::A);
        assert_eq!(response.answer[1].record_type(), RecordType::TXT);
        assert_eq!(response.extra.len(), 1);
        assert_eq!(response.extra[0].record_type(), RecordType::AAAA);

        // the answer is spliced into a real response
        let query = codec::parse_message(
            &codec::build_query(0x1234, "blocked.test", RecordType::A).expect("query"),
        )
        .expect("message");
        let raw = codec::predefined_response(&query, response).expect("response");
        let message = codec::parse_message(&raw).expect("decode");
        assert_eq!(message.answers.len(), 2);
        assert_eq!(message.id, 0x1234);

        // base64 wire records decode as well: host. A IN, 203.0.113.7
        let mut wire: Vec<u8> = vec![4, b'h', b'o', b's', b't', 0];
        wire.extend_from_slice(&1u16.to_be_bytes()); // A
        wire.extend_from_slice(&1u16.to_be_bytes()); // IN
        wire.extend_from_slice(&60u32.to_be_bytes()); // ttl
        wire.extend_from_slice(&4u16.to_be_bytes()); // rdlength
        wire.extend_from_slice(&[203, 0, 113, 7]);
        let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &wire);
        let decoded = codec::decode_record(&serde_json::json!(encoded), "r").expect("wire record");
        assert_eq!(decoded.record_type(), RecordType::A);
        assert_eq!(decoded.ttl, 60);

        // an unknown record type is a start error, not a silent drop
        let error = Rule::build(
            &serde_json::json!({
                "action": "predefined",
                "answer": [{"type": "SRV", "name": "x.test", "value": {"type": "SRV"}}]
            }),
            "rules[1]",
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("unsupported record type"),
            "{error}"
        );
    }

    use super::*;
    use crate::dns::codec;
    use serde_json::json;

    fn info(name: &str, qtype: RecordType) -> QueryInfo {
        QueryInfo {
            id: 1,
            name: name.to_string(),
            qtype,
        }
    }

    #[test]
    fn mixed_domain_conditions_are_alternatives() {
        for invert in [false, true] {
            let rule = Rule::build(&json!({"action":"reject","query_type":"A","invert":invert,
                "domain":"ONE.test.", "domain_suffix":["two.test",".NET"],"domain_keyword":"needle","domain_regex":"^rx-"}),"rule").unwrap();
            let matches = |name, ty| rule.matches(&QueryMeta::default(), &info(name, ty)) != invert;
            for name in [
                "one.test",
                "two.test",
                "x.two.test",
                "x.net",
                "xneedle.org",
                "rx-test.org",
            ] {
                assert!(matches(name, RecordType::A));
                assert!(!matches(name, RecordType::AAAA));
            }
            for name in ["x.one.test", "net", "nottwo.test", "other.org"] {
                assert!(!matches(name, RecordType::A));
            }
        }
    }

    #[test]
    fn domain_suffix_and_action_parse() {
        let rule = Rule::build(
            &json!({
                "action": "route", "server": "fakeip-server",
                "rewrite_ttl": 60, "domain_suffix": ["rambler.ru", "google.com"]
            }),
            "rules[0]",
        )
        .unwrap();
        let meta = QueryMeta::default();
        assert!(rule.matches(&meta, &info("w.rambler.ru", RecordType::A)));
        assert!(rule.matches(&meta, &info("rambler.ru", RecordType::A)));
        assert!(rule.matches(&meta, &info("www.google.com", RecordType::A)));
        assert!(!rule.matches(&meta, &info("rambler.com", RecordType::A)));
        assert!(!rule.matches(&meta, &info("notrambler.ru", RecordType::A)));
    }

    #[test]
    fn query_type_reject() {
        let rule = Rule::build(
            &json!({"action": "reject", "query_type": ["HTTPS", "SVCB"]}),
            "rules[1]",
        )
        .unwrap();
        let meta = QueryMeta::default();
        assert!(rule.matches(&meta, &info("x.test", RecordType::HTTPS)));
        assert!(!rule.matches(&meta, &info("x.test", RecordType::A)));
    }

    #[test]
    fn inbound_match() {
        let rule = Rule::build(
            &json!({"action": "route", "server": "d", "inbound": "dns-health-main-1-in"}),
            "rules[2]",
        )
        .unwrap();
        let mut meta = QueryMeta::default();
        assert!(!rule.matches(&meta, &info("x", RecordType::A)));
        meta.inbound = Some("dns-health-main-1-in".into());
        assert!(rule.matches(&meta, &info("x", RecordType::A)));
    }

    #[test]
    fn invert_flips() {
        let rule = Rule::build(
            &json!({"action": "reject", "domain": ["a.test"], "invert": true}),
            "rules[3]",
        )
        .unwrap();
        let meta = QueryMeta::default();
        assert!(!rule.matches(&meta, &info("a.test", RecordType::A)));
        assert!(rule.matches(&meta, &info("b.test", RecordType::A)));
    }
}
