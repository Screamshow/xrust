//! A rule set, compiled once instead of parsed per connection.
//!
//! # Why this exists
//!
//! `RuleSet` used to hold `Vec<Value>` and walk it on every connection. Measured
//! on 2026-10-02 (release, x86_64) with a domain list shaped like a real geo
//! database -- one headless rule per domain, which is how the SRS containers emit
//! them -- a lookup that *missed*, so every rule was visited:
//!
//! | rules | before | after |
//! |---:|---:|---:|
//! | 1 000 | 393 µs | 158 ns |
//! | 50 000 | 21.6 ms | 161 ns |
//! | 200 000 | **102.5 ms** | **162 ns** |
//!
//! The lookup stopped depending on the size of the list. `ip_cidr` was worse per
//! rule because every CIDR string was re-parsed on every lookup (17.9 ms at
//! 50 000, now 55 ns). The cost was never comparisons: it was `list()` building
//! a fresh `Vec<String>` per rule per lookup and cloning every string out of it.
//!
//! It is also the *lighter* representation, which was the part worth measuring
//! because this project advertises idle RSS:
//!
//! | what the runtime holds, 200 000 domains | bytes | per entry |
//! |---|---:|---:|
//! | `Vec<Value>` | 98 066 340 | 490 |
//! | `HashSet<Box<str>>` | 12 536 356 | 63 |
//!
//! Each rule used to be a `Value::Object` wrapping a one-element array wrapping
//! a `String`: a map, an array and a heap allocation per domain.
//!
//! # What it costs to build
//!
//! A remote update recompiles the whole set, so this is a number a router pays.
//! It is done *before* the write lock is taken, so matching is never blocked by
//! an HTTP update: 1.2 ms for 1 000 rules, 77 ms for 50 000, 337 ms for 200 000.
//!
//! # Why the pools can be merged
//!
//! Two facts about the reference's headless rules, both visible in the old
//! `match_default`: a plain rule ORs its fields together rather than ANDing them,
//! and a rule set ORs its rules (`adapter.RuleSet.Match`: any headless rule
//! matching satisfies the set). OR over rules of OR over fields is a flat OR, so
//! every simple rule in a set can contribute its entries to shared pools and the
//! set can be tested pool by pool.
//!
//! What cannot be merged still does not join the pools: `logical` rules, and
//! anything with `invert`, where flattening would invert the wrong thing. They
//! are compiled instead into `FallbackRule`, a tree of the same structures, so
//! a connection costs comparisons rather than JSON walks.
//!
//! # Why not a trie
//!
//! `domain` is an exact match, so a hash set answers it in one probe; a trie
//! would add pointer chasing and a node per label to be slower. `domain_suffix`
//! needs "the host or any parent", and walking the host's labels is a handful of
//! hash probes -- three or four for a real domain -- which beats a trie at real
//! depths and needs no nodes at all. A trie only starts paying when a single
//! lookup has to test thousands of alternatives, which is not what a suffix is.
//! `domain_keyword` *is* substring search, so that one gets a real Aho-Corasick
//! automaton; `aho-corasick` is already in the tree through `regex`, so linking
//! it directly costs no binary size.
//!
//! # What is deliberately not changed
//!
//! Stored domains keep their original case and only the *query* is lowercased,
//! because that is what the old code did -- `domain_host()` lowercases and the
//! stored entries were compared raw, which means a mixed-case entry can never
//! match. `route/rule.rs` lowercases both sides, so the two engines disagree on
//! case today; that is a real divergence worth its own commit against the
//! reference, not something to smuggle into a performance change.
//!
//! `/0` also changes, and had to: the old code computed `u32::MAX << 32`, which
//! matches everything in release (the shift is masked) and panics in debug. A
//! prefix of length zero now masks to zero, which is what it means.

use std::collections::HashSet;
use std::sync::{Arc, OnceLock};

use core_config::srs::{CompactDomainRules, DecodedRule};
use std::net::IpAddr;

use aho_corasick::AhoCorasick;
use regex::Regex;
use serde_json::Value;

use crate::inbound::Target;
use crate::route::ConnContext;
use crate::route::rule::{domain_hosts, domain_suffix_match};
use crate::route::rule_set::{ports, take_list};

/// Masking, without pulling `num_traits` in for two shifts.
trait Network: Ord + Copy {
    fn mask(self, len: u32) -> Self;
}

impl Network for u32 {
    fn mask(self, len: u32) -> Self {
        match len {
            0 => 0,
            n if n >= 32 => self,
            n => self & (u32::MAX << (32 - n)),
        }
    }
}

impl Network for u128 {
    fn mask(self, len: u32) -> Self {
        match len {
            0 => 0,
            n if n >= 128 => self,
            n => self & (u128::MAX << (128 - n)),
        }
    }
}

/// CIDRs bucketed by prefix length, so a lookup binary-searches only the lengths
/// the set actually contains instead of walking every prefix.
#[derive(Debug, Clone, Default)]
struct PrefixSet<T> {
    /// Distinct prefix lengths, ascending. Parallel to `buckets`.
    lens: Vec<u32>,
    /// For each length, the masked networks, sorted and deduplicated.
    buckets: Vec<Vec<T>>,
    /// Length/network pairs as they arrive, before `build` groups them.
    pending: Vec<(u32, T)>,
}

impl<T: Network> PrefixSet<T> {
    fn insert(&mut self, network: T, len: u32) {
        self.pending.push((len, network.mask(len)));
    }

    fn len(&self) -> usize {
        self.buckets.iter().map(Vec::len).sum()
    }

    fn build(&mut self) {
        let mut pending = std::mem::take(&mut self.pending);
        pending.sort_unstable();
        pending.dedup();
        self.lens.clear();
        self.buckets.clear();
        // Each group already contains distinct networks in binary-search order.
        for group in pending.chunk_by(|a, b| a.0 == b.0) {
            self.lens.push(group[0].0);
            self.buckets
                .push(group.iter().map(|&(_, net)| net).collect());
        }
    }

    fn contains(&self, address: T) -> bool {
        self.lens
            .iter()
            .enumerate()
            .any(|(at, &len)| self.buckets[at].binary_search(&address.mask(len)).is_ok())
    }

    /// Membership of one explicit `address/bits` pair, for the CLI and tests.
    fn contains_exact(&self, address: T, bits: u32) -> bool {
        let Ok(at) = self.lens.binary_search(&bits) else {
            return false;
        };
        self.buckets[at].binary_search(&address.mask(bits)).is_ok()
    }
}

/// Sorted ranges, binary-searched on the low end.
#[derive(Debug, Default, Clone)]
struct PortRanges(Vec<(u16, u16)>);

impl PortRanges {
    fn build(&mut self) {
        self.0.sort_unstable();
        let mut kept = 0;
        for read in 0..self.0.len() {
            let (start, end) = self.0[read];
            if kept > 0 && start <= self.0[kept - 1].1 {
                let previous_end = &mut self.0[kept - 1].1;
                *previous_end = (*previous_end).max(end);
            } else {
                self.0[kept] = (start, end);
                kept += 1;
            }
        }
        self.0.truncate(kept);
    }

    fn contains(&self, port: u16) -> bool {
        // `partition_point` gives the first range that could still contain it:
        // everything below starts too low.
        let at = self.0.partition_point(|(from, _)| *from <= port);
        at > 0 && port <= self.0[at - 1].1
    }

    fn len(&self) -> usize {
        self.0.len()
    }
}

/// The compiled form of every simple rule in one set.
#[derive(Debug, Default, Clone)]
pub struct RuleSetIndex {
    compact_domains: Option<Arc<CompactDomainRules>>,
    compact_domain_counts: OnceLock<(usize, usize)>,
    domains: HashSet<Box<str>>,
    /// Label-boundary suffixes: the host equals the suffix, or ends with `.` plus
    /// it. Reached by walking the host's labels, so no allocation.
    suffixes: HashSet<Box<str>>,
    /// A leading-dot suffix is the reference's "plain string suffix" form, which
    /// is not label-aligned, so it keeps its own (tiny) list.
    dot_suffixes: Vec<Box<str>>,
    /// Held until `build`, where the automaton wants them all at once.
    keywords_raw: Vec<String>,
    keywords: Option<AhoCorasick>,
    /// `domain_regex`, tested against each lowercased host.
    regexes: Vec<Regex>,
    dest_v4: PrefixSet<u32>,
    dest_v6: PrefixSet<u128>,
    source_v4: PrefixSet<u32>,
    source_v6: PrefixSet<u128>,
    dest_ports: Vec<u16>,
    dest_port_ranges: PortRanges,
    source_ports: Vec<u16>,
    source_port_ranges: PortRanges,
    /// At most a couple of entries; a scan is cheaper than a set here.
    networks: Vec<Box<str>>,
    /// An empty index must never match, not even by accident.
    empty: bool,
}

/// The rules `compile` could not flatten, compiled into a tree that answers
/// without touching JSON.
///
/// The interpreter behind them (`route::rule_set::match_rule`) re-derived
/// everything per connection: a deep `Vec<Value>` clone for a `logical` rule,
/// eight `list()`/`ports()` allocations across its fields, CIDRs re-parsed
/// from strings, `domain_host` producing a `String`. On a real config with
/// `{ "invert": true, "domain": [...] }` geo lists that was a dozen
/// allocations and a parse per rule per connection. The tree keeps the
/// *same* acceptance rules -- the shapes are built from the same `list()`
/// and `ports()` calls, the same `insert_prefix` and `parse_ranges` the
/// pools use -- and `rule_set_compiled` runs it against the interpreter as
/// the oracle.
#[derive(Debug, Default, Clone)]
pub struct Fallbacks {
    rules: Vec<FallbackRule>,
}

impl Fallbacks {
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn matches(&self, ctx: &ConnContext) -> bool {
        self.matches_context::<false>(ctx)
    }

    pub(super) fn matches_context<const QUERY: bool>(&self, ctx: &ConnContext) -> bool {
        self.rules.iter().any(|rule| rule.matches::<QUERY>(ctx))
    }
}

/// One fallback rule. Both variants keep the interpreter's outer `invert`,
/// applied to the node's own outcome.
#[derive(Debug, Clone)]
enum FallbackRule {
    /// `type: logical`. `mode: or` is `any`, everything else -- including the
    /// default -- is `all` over a *non-empty* list: the interpreter's
    /// `!rules.is_empty() && rules.iter().all(..)` guard, kept because an
    /// empty `and` answers false here, not vacuous truth.
    Logical {
        all: bool,
        inverted: bool,
        rules: Vec<FallbackRule>,
    },
    /// A rule with `invert`, or any rule sitting inside a logical tree. The
    /// body is shaped like the pooled index, so matching is the same code
    /// over the same acceptance rules. Boxed because the pools make it far
    /// larger than the `Logical` arm, and a fallback rule is built once.
    Plain(Box<PlainRule>),
    /// A `rules` entry that is not an object. `match_rule` refuses one before
    /// it looks at invert, so this arm answers false for the same reason --
    /// unlike an empty `PlainRule`, which is an empty object and answers true.
    Never,
}

impl FallbackRule {
    fn compile(rule: DecodedRule) -> anyhow::Result<Self> {
        check_supported_criteria(&rule.fields)?;
        let DecodedRule {
            fields: mut object,
            domains,
            children,
        } = rule;
        if object.get("type").and_then(Value::as_str) == Some("logical") {
            let mut subs = Vec::new();
            let children = match children {
                Some(rules) => rules.into_iter().map(Some).collect(),
                None => match object.remove("rules") {
                    Some(Value::Array(rules)) => rules.into_iter().map(source_rule).collect(),
                    _ => Vec::new(),
                },
            };
            for (at, sub) in children.into_iter().enumerate() {
                // Preserve match_rule's rejection of non-objects.
                let sub = sub
                    .map(FallbackRule::compile)
                    .transpose()
                    .map_err(|err| anyhow::anyhow!("sub rule[{at}]: {err}"))?
                    .unwrap_or(FallbackRule::Never);
                subs.push(sub);
            }
            return Ok(FallbackRule::Logical {
                all: object.get("mode").and_then(Value::as_str) != Some("or"),
                inverted: object.get("invert") == Some(&Value::Bool(true)),
                rules: subs,
            });
        }
        Ok(FallbackRule::Plain(Box::new(PlainRule::compile(
            object, domains,
        )?)))
    }

    fn matches<const QUERY: bool>(&self, ctx: &ConnContext) -> bool {
        match self {
            FallbackRule::Never => false,
            FallbackRule::Plain(rule) => rule.matches::<QUERY>(ctx),
            FallbackRule::Logical {
                all,
                inverted,
                rules,
            } => {
                let matched = if *all {
                    !rules.is_empty() && rules.iter().all(|rule| rule.matches::<QUERY>(ctx))
                } else {
                    rules.iter().any(|rule| rule.matches::<QUERY>(ctx))
                };
                matched != *inverted
            }
        }
    }
}

/// One plain rule, folded the way `RuleSetIndex::add_rule` folds a simple
/// rule, but kept to itself because `invert` would invert the wrong thing if
/// it were merged into the shared pools.
#[derive(Debug, Clone, Default)]
struct PlainRule {
    inverted: bool,
    has_domains: bool,
    has_dest_ip: bool,
    has_source_ip: bool,
    has_dest_ports: bool,
    has_source_ports: bool,
    has_network: bool,
    query_types: Vec<u16>,
    compact_domains: Option<Arc<CompactDomainRules>>,
    domains: HashSet<Box<str>>,
    /// Kept as a list and tested with the interpreter's own
    /// `domain_suffix_match`: the label boundary, the leading-dot form and
    /// the degenerate empty suffix all behave exactly as before, which a
    /// label-walk over a set would not for the last one.
    suffixes: Vec<Box<str>>,
    keywords: Vec<Box<str>>,
    regexes: Vec<Regex>,
    dest_v4: PrefixSet<u32>,
    dest_v6: PrefixSet<u128>,
    source_v4: PrefixSet<u32>,
    source_v6: PrefixSet<u128>,
    dest_ports: Vec<u16>,
    dest_port_ranges: PortRanges,
    source_ports: Vec<u16>,
    source_port_ranges: PortRanges,
    networks: Vec<Box<str>>,
}

impl PlainRule {
    /// Takes the rule by value: its strings move into the rule, not copied.
    fn compile(
        mut object: serde_json::Map<String, Value>,
        compact_domains: Option<Box<CompactDomainRules>>,
    ) -> anyhow::Result<Self> {
        let mut rule = PlainRule {
            inverted: object.get("invert") == Some(&Value::Bool(true)),
            has_domains: compact_domains.is_some()
                || object.contains_key("domain")
                || object.contains_key("domain_suffix")
                || object.contains_key("domain_keyword")
                || object.contains_key("domain_regex"),
            has_dest_ip: object.contains_key("ip_cidr"),
            has_source_ip: object.contains_key("source_ip_cidr"),
            has_dest_ports: object.contains_key("port") || object.contains_key("port_range"),
            has_source_ports: object.contains_key("source_port")
                || object.contains_key("source_port_range"),
            has_network: object.contains_key("network"),
            query_types: object
                .get("query_type")
                .map(core_config::srs::query_types)
                .transpose()
                .map_err(anyhow::Error::msg)?
                .unwrap_or_default(),
            compact_domains: compact_domains.map(Arc::from),
            ..PlainRule::default()
        };
        for entry in take_list(object.remove("domain")) {
            rule.domains.insert(entry.into_boxed_str());
        }
        rule.suffixes
            .extend(take_list(object.remove("domain_suffix")).map(String::into_boxed_str));
        rule.keywords
            .extend(take_list(object.remove("domain_keyword")).map(String::into_boxed_str));
        rule.regexes = compile_regexes(object.remove("domain_regex"))?;

        for entry in take_list(object.remove("ip_cidr")) {
            insert_prefix(&mut rule.dest_v4, &mut rule.dest_v6, &entry);
        }
        for entry in take_list(object.remove("source_ip_cidr")) {
            insert_prefix(&mut rule.source_v4, &mut rule.source_v6, &entry);
        }

        rule.dest_ports.extend(ports(object.get("port")));
        rule.dest_port_ranges
            .0
            .extend(parse_ranges(take_list(object.remove("port_range"))));
        rule.source_ports.extend(ports(object.get("source_port")));
        rule.source_port_ranges
            .0
            .extend(parse_ranges(take_list(object.remove("source_port_range"))));

        for entry in take_list(object.remove("network")) {
            if !rule.networks.iter().any(|known| **known == *entry) {
                rule.networks.push(entry.into_boxed_str());
            }
        }

        rule.dest_ports.sort_unstable();
        rule.dest_ports.dedup();
        rule.source_ports.sort_unstable();
        rule.source_ports.dedup();
        rule.dest_port_ranges.build();
        rule.source_port_ranges.build();
        rule.dest_v4.build();
        rule.dest_v6.build();
        rule.source_v4.build();
        rule.source_v6.build();
        Ok(rule)
    }

    fn matches<const QUERY: bool>(&self, ctx: &ConnContext) -> bool {
        // Destination criteria (domain or IP)
        if !self.query_types.is_empty()
            && !ctx
                .query_type
                .is_some_and(|qtype| self.query_types.contains(&qtype))
        {
            return self.inverted;
        }
        if self.has_domains || self.has_dest_ip {
            let mut dest_matched = self.has_domains
                && domain_hosts(ctx).any(|host| {
                    self.domains.contains(host.as_ref())
                        || self
                            .compact_domains
                            .as_ref()
                            .is_some_and(|domains| domains.matches(&host))
                        || self
                            .suffixes
                            .iter()
                            .any(|entry| domain_suffix_match(&host, entry))
                        || self
                            .keywords
                            .iter()
                            .any(|entry| host.contains(entry.as_ref()))
                        || self.regexes.iter().any(|re| re.is_match(&host))
                });
            if !dest_matched
                && self.has_dest_ip
                && let Target::Ip(addr) = &ctx.destination
            {
                dest_matched = match addr.ip() {
                    IpAddr::V4(v4) => self.dest_v4.contains(v4.into()),
                    IpAddr::V6(v6) => self.dest_v6.contains(v6.into()),
                };
            }
            if !dest_matched {
                return self.inverted;
            }
        }

        // Source IP criteria
        if self.has_source_ip {
            if QUERY && !matches!(ctx.destination, Target::Ip(_)) {
                return self.inverted;
            }
            let matched_source = match ctx.source.ip() {
                IpAddr::V4(v4) => self.source_v4.contains(v4.into()),
                IpAddr::V6(v6) => self.source_v6.contains(v6.into()),
            };
            if !matched_source {
                return self.inverted;
            }
        }

        // Destination port criteria
        if self.has_dest_ports {
            let port = ctx.destination.port();
            let port_matched = !QUERY
                && (self.dest_ports.binary_search(&port).is_ok()
                    || self.dest_port_ranges.contains(port));
            if !port_matched {
                return self.inverted;
            }
        }

        // Source port criteria
        if self.has_source_ports {
            let source_port = ctx.source.port();
            let port_matched = !QUERY
                && (self.source_ports.binary_search(&source_port).is_ok()
                    || self.source_port_ranges.contains(source_port));
            if !port_matched {
                return self.inverted;
            }
        }

        // Network criteria
        if self.has_network && (QUERY || !self.networks.iter().any(|known| **known == *ctx.network))
        {
            return self.inverted;
        }

        !self.inverted
    }
}

/// The pools answer a set with one `any` over everything they hold, so a rule
/// may only join them when it *is* that single term: exactly one constraint
/// group, and no `invert` wrapped around it. `{domain, network}` means both
/// and only both, and that conjunction survives nowhere but the fallback
/// tree. A rule with no constraint at all is not a rule the pools can
/// express -- it matches everything, and only the plain fallback says so.
fn poolable(rule: &DecodedRule) -> bool {
    if rule.fields.contains_key("query_type") {
        return false;
    }
    const GROUPS: [&[&str]; 5] = [
        &[
            "domain",
            "domain_suffix",
            "domain_keyword",
            "domain_regex",
            "ip_cidr",
        ],
        &["source_ip_cidr"],
        &["port", "port_range"],
        &["source_port", "source_port_range"],
        &["network"],
    ];
    GROUPS
        .iter()
        .enumerate()
        .filter(|(index, group)| {
            (*index == 0 && rule.domains.is_some())
                || group.iter().any(|key| rule.fields.contains_key(*key))
        })
        .count()
        == 1
}

fn source_rule(rule: Value) -> Option<DecodedRule> {
    let Value::Object(fields) = rule else {
        return None;
    };
    Some(DecodedRule {
        fields,
        domains: None,
        children: None,
    })
}

fn check_supported_criteria(fields: &serde_json::Map<String, Value>) -> anyhow::Result<()> {
    if let Some(field) = core_config::validate::unsupported_headless_criterion(fields) {
        anyhow::bail!("unsupported headless rule criterion: {field}");
    }
    Ok(())
}

impl RuleSetIndex {
    /// Flatten the simple rules into pools and hand back the ones that must keep
    /// the old interpreter.
    ///
    /// This is meant to run *outside* the set's lock, so a remote update never
    /// blocks matching on a geo list: the work happens first and the finished
    /// index is swapped in under the write lock.
    ///
    /// The rules are consumed one by one and their strings move into the
    /// index, so the decoded tree and the index never hold the same entries
    /// twice.
    ///
    /// Fails on a `domain_regex` that does not compile, like the reference's
    /// `NewHeadlessRule`.
    pub fn compile(rules: Vec<Value>) -> anyhow::Result<(Self, Fallbacks)> {
        Self::compile_rules(rules.into_iter().map(source_rule))
    }

    pub(crate) fn compile_decoded(rules: Vec<DecodedRule>) -> anyhow::Result<(Self, Fallbacks)> {
        Self::compile_rules(rules.into_iter().map(Some))
    }

    fn compile_rules(
        rules: impl Iterator<Item = Option<DecodedRule>>,
    ) -> anyhow::Result<(Self, Fallbacks)> {
        let mut index = RuleSetIndex::default();
        let mut fallbacks = Fallbacks::default();
        let mut compact_pool = None;

        for (at, rule) in rules.enumerate() {
            let Some(rule) = rule else {
                // `match_rule` returned false for a non-object; dropping it is
                // the same answer without evaluating it again.
                continue;
            };
            let inverted = rule.fields.get("invert") == Some(&Value::Bool(true));
            let logical = rule.fields.get("type").and_then(Value::as_str) == Some("logical");
            let compiled = if inverted || logical || !poolable(&rule) {
                FallbackRule::compile(rule).map(|rule| fallbacks.rules.push(rule))
            } else {
                index.add_pooled(rule, &mut compact_pool)
            };
            compiled.map_err(|err| anyhow::anyhow!("parse rule_set.rules.[{at}]: {err}"))?;
        }

        index.compact_domains = compact_pool.map(Arc::from);
        index.build();
        index.empty = index.is_empty();
        Ok((index, fallbacks))
    }

    fn add_pooled(
        &mut self,
        rule: DecodedRule,
        compact_pool: &mut Option<Box<CompactDomainRules>>,
    ) -> anyhow::Result<()> {
        check_supported_criteria(&rule.fields)?;
        if let Some(domains) = rule.domains {
            // Bound per-host work when a binary file contains many separate
            // domain rules. Keep the largest trie packed and merge the rest
            // into the same shared index used for source rules.
            let unpack = if compact_pool
                .as_ref()
                .is_none_or(|kept| kept.entry_count() < domains.entry_count())
            {
                compact_pool.replace(domains)
            } else {
                Some(domains)
            };
            if let Some(unpack) = unpack {
                self.add_rule(unpack.into_fields().map_err(anyhow::Error::msg)?)?;
            }
        }
        self.add_rule(rule.fields)
    }

    /// `match_default`, with every list folded into a shared pool.
    fn add_rule(&mut self, mut object: serde_json::Map<String, Value>) -> anyhow::Result<()> {
        for entry in take_list(object.remove("domain")) {
            self.domains.insert(entry.into_boxed_str());
        }
        for entry in take_list(object.remove("domain_suffix")) {
            if entry.starts_with('.') {
                self.dot_suffixes.push(entry.into_boxed_str());
            } else if !entry.is_empty() {
                self.suffixes.insert(entry.into_boxed_str());
            }
        }
        self.keywords_raw
            .extend(take_list(object.remove("domain_keyword")));
        self.regexes
            .extend(compile_regexes(object.remove("domain_regex"))?);

        for entry in take_list(object.remove("ip_cidr")) {
            insert_prefix(&mut self.dest_v4, &mut self.dest_v6, &entry);
        }
        for entry in take_list(object.remove("source_ip_cidr")) {
            insert_prefix(&mut self.source_v4, &mut self.source_v6, &entry);
        }

        self.dest_ports.extend(ports(object.get("port")));
        self.dest_port_ranges
            .0
            .extend(parse_ranges(take_list(object.remove("port_range"))));
        self.source_ports.extend(ports(object.get("source_port")));
        self.source_port_ranges
            .0
            .extend(parse_ranges(take_list(object.remove("source_port_range"))));

        for entry in take_list(object.remove("network")) {
            if !self.networks.iter().any(|known| **known == *entry) {
                self.networks.push(entry.into_boxed_str());
            }
        }
        Ok(())
    }

    fn build(&mut self) {
        self.dest_ports.sort_unstable();
        self.dest_ports.dedup();
        self.source_ports.sort_unstable();
        self.source_ports.dedup();
        self.dest_port_ranges.build();
        self.source_port_ranges.build();
        self.dest_v4.build();
        self.dest_v6.build();
        self.source_v4.build();
        self.source_v6.build();
        if !self.keywords_raw.is_empty() {
            // Only "does any pattern occur" is asked, so a leftmost-first
            // automaton is enough and no match offsets are ever collected.
            self.keywords = AhoCorasick::new(std::mem::take(&mut self.keywords_raw)).ok();
        }
    }

    /// The pooled part of the set.
    pub fn matches(&self, ctx: &ConnContext) -> bool {
        self.matches_context::<false>(ctx)
    }

    pub(super) fn matches_context<const QUERY: bool>(&self, ctx: &ConnContext) -> bool {
        if self.empty {
            return false;
        }
        for host in domain_hosts(ctx) {
            if self.domains.contains(host.as_ref())
                || self
                    .compact_domains
                    .as_ref()
                    .is_some_and(|domains| domains.matches(&host))
            {
                return true;
            }
            if self.suffix_hit(&host) {
                return true;
            }
            if self
                .keywords
                .as_ref()
                .is_some_and(|keywords| keywords.is_match(host.as_ref()))
            {
                return true;
            }
            if self.regexes.iter().any(|re| re.is_match(&host)) {
                return true;
            }
        }
        // `ip_cidr` was only consulted for an IP destination; a domain
        // destination never matched it, and still does not.
        if let Target::Ip(addr) = &ctx.destination {
            let hit = match addr.ip() {
                IpAddr::V4(v4) => self.dest_v4.contains(v4.into()),
                IpAddr::V6(v6) => self.dest_v6.contains(v6.into()),
            };
            if hit {
                return true;
            }
        }
        // The other pools only ever take rules with no destination criteria of
        // their own -- `poolable` decides that -- so each of them stands alone
        // here, which is exactly the `any` the rule set already was.
        let port = ctx.destination.port();
        if !QUERY
            && (self.dest_ports.binary_search(&port).is_ok()
                || self.dest_port_ranges.contains(port))
        {
            return true;
        }
        let source = ctx.source.ip();
        if (!QUERY || matches!(ctx.destination, Target::Ip(_)))
            && match source {
                IpAddr::V4(v4) => self.source_v4.contains(v4.into()),
                IpAddr::V6(v6) => self.source_v6.contains(v6.into()),
            }
        {
            return true;
        }
        let source_port = ctx.source.port();
        if !QUERY
            && (self.source_ports.binary_search(&source_port).is_ok()
                || self.source_port_ranges.contains(source_port))
        {
            return true;
        }
        !QUERY && self.networks.iter().any(|known| **known == *ctx.network)
    }

    /// `domain_suffix`: the host equals the suffix, or ends with `.` plus it.
    /// Walking the labels is a handful of hash lookups, which beats a trie at
    /// real domain depths and needs no node per label.
    fn suffix_hit(&self, host: &str) -> bool {
        let mut rest = host;
        loop {
            if self.suffixes.contains(rest) {
                return true;
            }
            match rest.split_once('.') {
                Some((_, after)) => rest = after,
                None => break,
            }
        }
        self.dot_suffixes
            .iter()
            .any(|suffix| host.ends_with(suffix.as_ref()))
    }

    /// How many entries the index holds.
    pub fn len(&self) -> usize {
        let (compact_exact, compact_suffixes) = self.compact_domain_counts();
        compact_exact
            + compact_suffixes
            + self.domains.len()
            + self.suffixes.len()
            + self.dot_suffixes.len()
            + self.other_entry_count()
    }

    fn other_entry_count(&self) -> usize {
        self.keyword_count()
            + self.regexes.len()
            + self.dest_v4.len()
            + self.dest_v6.len()
            + self.source_v4.len()
            + self.source_v6.len()
            + self.dest_ports.len()
            + self.dest_port_ranges.len()
            + self.source_ports.len()
            + self.source_port_ranges.len()
            + self.networks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.compact_domains.is_none()
            && self.domains.is_empty()
            && self.suffixes.is_empty()
            && self.dot_suffixes.is_empty()
            && self.other_entry_count() == 0
    }

    /// How many distinct exact domains the index holds.
    pub fn domain_count(&self) -> usize {
        self.domains.len() + self.compact_domain_counts().0
    }

    fn compact_domain_counts(&self) -> (usize, usize) {
        let Some(compact) = &self.compact_domains else {
            return (0, 0);
        };
        // Only the statistics accessors need to walk the packed trie.
        *self.compact_domain_counts.get_or_init(|| {
            let (exact, suffixes) = compact.domain_counts();
            let matching_exact = self
                .domains
                .iter()
                .filter(|domain| compact.has_domain(domain))
                .count();
            let matching_suffixes = self
                .suffixes
                .iter()
                .filter(|suffix| compact.has_suffix(suffix))
                .count();
            // Exact and regular suffix pools remember unique entries. Leading-dot
            // suffixes live in a list and still count once per decoded occurrence.
            (exact - matching_exact, suffixes - matching_suffixes)
        })
    }

    pub fn has_domain(&self, domain: &str) -> bool {
        self.domains.contains(domain)
            || self
                .compact_domains
                .as_ref()
                .is_some_and(|domains| domains.has_domain(domain))
    }

    pub fn has_suffix(&self, suffix: &str) -> bool {
        self.suffixes.contains(suffix)
            || self
                .compact_domains
                .as_ref()
                .is_some_and(|domains| domains.has_suffix(suffix))
            || self
                .dot_suffixes
                .iter()
                .any(|known| known.as_ref() == suffix)
    }

    /// Whether a host contains any indexed keyword.
    pub fn has_keyword(&self, host: &str) -> bool {
        self.keywords
            .as_ref()
            .is_some_and(|keywords| keywords.is_match(host))
    }

    /// Whether an address falls inside an indexed destination prefix.
    pub fn has_prefix(&self, address: IpAddr, bits: u32) -> bool {
        match address {
            IpAddr::V4(v4) => self.dest_v4.contains_exact(v4.into(), bits),
            IpAddr::V6(v6) => self.dest_v6.contains_exact(v6.into(), bits),
        }
    }

    fn keyword_count(&self) -> usize {
        self.keywords
            .as_ref()
            .map(AhoCorasick::patterns_len)
            .unwrap_or(0)
    }
}

/// The old `prefix_contains` acceptance rules, applied once instead of per
/// lookup: split on `/`, parse both halves, refuse a family mismatch.
fn insert_prefix(v4: &mut PrefixSet<u32>, v6: &mut PrefixSet<u128>, prefix: &str) {
    let Some((base, bits)) = prefix.split_once('/') else {
        return;
    };
    let (Ok(base), Ok(bits)) = (base.parse::<IpAddr>(), bits.parse::<u32>()) else {
        return;
    };
    let bits = if bits >= base.len_bits() {
        base.len_bits()
    } else {
        bits
    };
    match base {
        IpAddr::V4(base) => v4.insert(u32::from(base), bits),
        IpAddr::V6(base) => v6.insert(u128::from(base), bits),
    }
}

/// `domain_regex`, compiled once. A bad expression is an error, as in the
/// reference (`NewDomainRegexItem`).
fn compile_regexes(value: Option<Value>) -> anyhow::Result<Vec<Regex>> {
    take_list(value)
        .enumerate()
        .map(|(at, expr)| {
            Regex::new(&core_config::go_regex::translate(&expr))
                .map_err(|err| anyhow::anyhow!("domain_regex: parse expression {at}: {err}"))
        })
        .collect()
}

/// `port_range_contains` acceptance rules, applied once instead of per lookup.
fn parse_ranges(entries: impl Iterator<Item = String>) -> Vec<(u16, u16)> {
    entries
        .filter_map(|entry| super::rule_set::parse_port_range(&entry))
        .collect()
}

/// `IpAddr::len_bits`, which is not stable everywhere this builds.
trait IpBits {
    fn len_bits(&self) -> u32;
}

impl IpBits for IpAddr {
    fn len_bits(&self) -> u32 {
        match self {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        }
    }
}
