//! F3 rule sets: the loaded sets and the headless-rule matcher.
//!
//! A rule set is a named list of headless rules (the same shape the SRS
//! container and the source JSON carry). A route rule that references one or
//! more tags matches when any referenced set matches the connection, exactly
//! like `route/rule.RuleSetItem`.

use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::sync::RwLock;

use core_config::srs::{self, DecodedRule};
use serde_json::Value;

use super::rule_set_index::{Fallbacks, RuleSetIndex};
use crate::inbound::Target;
use crate::route::ConnContext;

/// A loaded rule set: its tags and the compiled form of the rules it holds.
/// The body sits behind a lock so a remote update is visible to the rules that
/// already hold an `Arc` to this set (reference `RemoteRuleSet.access` +
/// callbacks).
#[derive(Debug)]
pub struct RuleSet {
    tags: Vec<String>,
    body: RwLock<RuleSetBody>,
}

/// What a set holds once compiled. `count` is the number of rules as loaded,
/// not the number of pools, so `rule_count` still answers what it always did.
#[derive(Debug, Default)]
struct RuleSetBody {
    index: RuleSetIndex,
    fallbacks: Fallbacks,
    count: usize,
    mmap: Option<Arc<super::mmap_set::MmapRuleSet>>,
}

/// Both decoded inputs go through the same compiler. TSRS already contains
/// compiled tables and is handled by the mmap loader.
pub(crate) enum RuleSetSource {
    Json(Vec<Value>),
    Srs(Vec<DecodedRule>),
}

impl RuleSetSource {
    pub(crate) fn binary(data: &[u8], compile_to_mmap: bool) -> Result<Self, String> {
        // The TSRS compiler still consumes the original headless rule values.
        // A caller that explicitly asks for this conversion gets the same
        // validation and fallback as before.
        if compile_to_mmap {
            srs::read(data).map(Self::Json)
        } else {
            srs::read_for_matching(data).map(Self::Srs)
        }
    }

    fn compile(self) -> anyhow::Result<RuleSetBody> {
        let (count, (index, fallbacks)) = match self {
            Self::Json(rules) => (rules.len(), RuleSetIndex::compile(rules)?),
            Self::Srs(rules) => (rules.len(), RuleSetIndex::compile_decoded(rules)?),
        };
        Ok(RuleSetBody {
            count,
            index,
            fallbacks,
            mmap: None,
        })
    }
}

impl RuleSet {
    /// Fails when a rule does not compile (a bad `domain_regex`).
    pub fn new(tags: Vec<String>, rules: Vec<Value>) -> anyhow::Result<Self> {
        Self::from_source(tags, RuleSetSource::Json(rules))
    }

    /// Compile compact decoded SRS rules with the runtime matcher.
    pub fn from_srs_rules(tags: Vec<String>, rules: Vec<DecodedRule>) -> anyhow::Result<Self> {
        Self::from_source(tags, RuleSetSource::Srs(rules))
    }

    pub(crate) fn from_source(tags: Vec<String>, rules: RuleSetSource) -> anyhow::Result<Self> {
        Ok(Self {
            tags,
            body: RwLock::new(rules.compile()?),
        })
    }

    /// Construct a rule set backed directly by memory-mapped TSRS binary.
    pub fn new_with_mmap(tags: Vec<String>, mmap: Arc<super::mmap_set::MmapRuleSet>) -> Self {
        let count = mmap.rule_count();
        Self {
            tags,
            body: RwLock::new(RuleSetBody {
                count,
                mmap: Some(mmap),
                ..RuleSetBody::default()
            }),
        }
    }

    pub fn tags(&self) -> &[String] {
        &self.tags
    }

    /// The reference resolves `{tag}` per tag, so a multi-tag set matches under
    /// any of its names.
    pub fn has_tag(&self, tag: &str) -> bool {
        self.tags.iter().any(|known| known == tag)
    }

    /// `adapter.RuleSet.Match`: any headless rule of the set matches. The
    /// simple rules answer from the compiled pools or direct mmap tables;
    /// `logical` and `invert` rules from the compiled fallback tree.
    pub fn matches(&self, ctx: &ConnContext) -> bool {
        self.with(|body| {
            if let Some(mmap) = &body.mmap {
                mmap.matches(ctx) || body.fallbacks.matches(ctx)
            } else {
                body.index.matches(ctx) || body.fallbacks.matches(ctx)
            }
        })
    }

    /// Match a compiled source or SRS set against a domain/IP diagnostic query.
    /// An IP target also provides the source IP. Ports and transport are absent.
    pub fn matches_query(&self, ctx: &ConnContext) -> bool {
        self.with(|body| {
            body.index.matches_context::<true>(ctx) || body.fallbacks.matches_context::<true>(ctx)
        })
    }

    pub fn rule_count(&self) -> usize {
        self.with(|body| body.count)
    }

    pub fn mmap(&self) -> Option<Arc<super::mmap_set::MmapRuleSet>> {
        self.with(|body| body.mmap.clone())
    }

    /// `RemoteRuleSet.loadBytes`: swap the rule list in one step.
    ///
    /// The new rules are compiled *before* the lock is taken. Compiling a geo
    /// list is not free, and a write lock held across it would stall every
    /// matching connection behind an HTTP update. On a compile error the
    /// current rules stay in place.
    pub fn replace_rules(&self, rules: Vec<Value>) -> anyhow::Result<()> {
        self.replace_source(RuleSetSource::Json(rules))
    }

    pub(crate) fn replace_source(&self, rules: RuleSetSource) -> anyhow::Result<()> {
        self.replace_body(rules.compile()?);
        Ok(())
    }

    /// Atomically swap the rule-set pointer to a newly mmap'ed TSRS image.
    /// Zero heap allocation and instantaneous lock transition.
    pub fn replace_mmap(&self, mmap: Arc<super::mmap_set::MmapRuleSet>) {
        let count = mmap.rule_count();
        self.replace_body(RuleSetBody {
            count,
            mmap: Some(mmap),
            ..RuleSetBody::default()
        });
    }

    fn replace_body(&self, body: RuleSetBody) {
        match self.body.write() {
            Ok(mut current) => *current = body,
            Err(poisoned) => *poisoned.into_inner() = body,
        }
    }

    fn with<T>(&self, read: impl FnOnce(&RuleSetBody) -> T) -> T {
        match self.body.read() {
            Ok(body) => read(&body),
            Err(poisoned) => read(&poisoned.into_inner()),
        }
    }

    /// The compiled pools, for the CLI's `rule-set match` and for tests.
    pub fn index(&self) -> RuleSetIndexClone {
        self.with(|body| RuleSetIndexClone {
            index: body.index.clone(),
        })
    }

    /// How many rules had to keep the old interpreter (`logical` or `invert`).
    pub fn fallback_count(&self) -> usize {
        self.with(|body| body.fallbacks.len())
    }
}

/// A cheap handle for callers outside the lock: the index is immutable once
/// built, and cloning it costs one atomic bump per pool rather than a lock.
#[derive(Clone, Debug)]
pub struct RuleSetIndexClone {
    index: RuleSetIndex,
}

impl RuleSetIndexClone {
    pub fn domain_count(&self) -> usize {
        self.index.domain_count()
    }

    pub fn has_domain(&self, domain: &str) -> bool {
        self.index.has_domain(domain)
    }

    pub fn has_suffix(&self, suffix: &str) -> bool {
        self.index.has_suffix(suffix)
    }

    pub fn has_keyword(&self, host: &str) -> bool {
        self.index.has_keyword(host)
    }

    pub fn has_prefix(&self, address: std::net::IpAddr, bits: u32) -> bool {
        self.index.has_prefix(address, bits)
    }

    pub fn len(&self) -> usize {
        self.index.len()
    }

    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }
}

/// The tag → set registry built from `route.rule_set`.
#[derive(Debug, Default)]
pub struct RuleSetRegistry {
    sets: HashMap<String, Arc<RuleSet>>,
    remotes: Option<super::rule_set_remote::RemoteRegistry>,
    local_cache: std::sync::Mutex<super::rule_set_cache::CacheWrites>,
    /// Inline and local sets by what they were built from, so a hot reload
    /// can share a set whose declaration and file did not change.
    origins: HashMap<RuleSetOrigin, Arc<RuleSet>>,
}

/// What an inline or local set was built from: a digest of its `route.rule_set`
/// entry and, for a local set, the identity of the file it read.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct RuleSetOrigin {
    entry: [u8; 32],
    file: Option<FileStamp>,
}

/// Device, inode, size and both change times. `ctime` cannot be set back by
/// a writer, so a rewritten file never looks unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FileStamp {
    dev: u64,
    ino: u64,
    len: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl RuleSetOrigin {
    /// `None` when the file cannot be identified: such a set is always rebuilt.
    pub(crate) fn new(entry: &serde_json::Map<String, Value>, file: Option<&str>) -> Option<Self> {
        let file = match file {
            Some(path) => Some(FileStamp::from_metadata(std::fs::metadata(path).ok()?)?),
            None => None,
        };
        let entry = crate::json_digest(entry).into();
        Some(Self { entry, file })
    }

    pub(crate) fn from_open_file(
        entry: &serde_json::Map<String, Value>,
        file: &std::fs::File,
    ) -> Option<Self> {
        Some(Self {
            entry: crate::json_digest(entry).into(),
            file: Some(FileStamp::from_metadata(file.metadata().ok()?)?),
        })
    }

    pub(crate) fn matches_open_file(&self, file: &std::fs::File) -> bool {
        self.file == file.metadata().ok().and_then(FileStamp::from_metadata)
    }
}

impl FileStamp {
    #[cfg(unix)]
    fn from_metadata(meta: std::fs::Metadata) -> Option<Self> {
        use std::os::unix::fs::MetadataExt;
        Some(Self {
            dev: meta.dev(),
            ino: meta.ino(),
            len: meta.len(),
            mtime: (meta.mtime(), meta.mtime_nsec()),
            ctime: (meta.ctime(), meta.ctime_nsec()),
        })
    }

    #[cfg(not(unix))]
    fn from_metadata(_meta: std::fs::Metadata) -> Option<Self> {
        None
    }
}

impl RuleSetRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, set: Arc<RuleSet>) {
        for tag in set.tags() {
            self.sets.insert(tag.clone(), set.clone());
        }
    }

    pub(super) fn stage_mmap(
        &mut self,
        path: &std::path::Path,
        bytes: &[u8],
        mode: super::mmap_set::MmapMode,
    ) -> std::io::Result<super::mmap_set::MmapRuleSet> {
        self.local_cache
            .get_mut()
            .expect("local rule-set cache")
            .prepare_mmap(path, bytes, mode)
    }

    pub(crate) fn publish_local_cache(&self) {
        let writes = std::mem::take(&mut *self.local_cache.lock().expect("local rule-set cache"));
        writes.publish(None);
    }

    /// Insert a set and remember what it was built from.
    pub(crate) fn insert_built(&mut self, set: Arc<RuleSet>, origin: Option<RuleSetOrigin>) {
        if let Some(origin) = origin {
            self.origins.insert(origin, set.clone());
        }
        self.insert(set);
    }

    /// The set built earlier from exactly this origin.
    pub(crate) fn reusable(&self, origin: &RuleSetOrigin) -> Option<Arc<RuleSet>> {
        self.origins.get(origin).cloned()
    }

    /// The `path` values of local entries in `root` that this registry has
    /// already loaded from the same declarations and file. A path shared by
    /// multiple entries is exempt only if every one of them is unchanged.
    pub fn unchanged_local_paths(&self, root: &Value) -> std::collections::HashSet<String> {
        if self.origins.is_empty() {
            return std::collections::HashSet::new();
        }
        let mut paths = HashMap::new();
        let entries = root
            .get("route")
            .and_then(|route| route.get("rule_set"))
            .and_then(Value::as_array);
        for entry in entries.into_iter().flatten().filter_map(Value::as_object) {
            if entry.get("type").and_then(Value::as_str) != Some("local") {
                continue;
            }
            let Some(path) = entry.get("path").and_then(Value::as_str) else {
                continue;
            };
            // the check reads the literal path; only that one is vouched for
            if path.contains("{tag}") {
                continue;
            }
            let unchanged = RuleSetOrigin::new(entry, Some(path))
                .is_some_and(|o| self.origins.contains_key(&o));
            *paths.entry(path).or_insert(true) &= unchanged;
        }
        paths
            .into_iter()
            .filter(|(_, unchanged)| *unchanged)
            .map(|(path, _)| path.to_string())
            .collect()
    }

    pub fn get(&self, tag: &str) -> Option<&Arc<RuleSet>> {
        self.sets.get(tag)
    }

    pub fn is_empty(&self) -> bool {
        self.sets.is_empty()
    }

    /// Remote sets fetch during start; the registry keeps their state.
    pub fn attach_remotes(&mut self, remotes: super::rule_set_remote::RemoteRegistry) {
        if !remotes.is_empty() {
            self.remotes = Some(remotes);
        }
    }

    /// `RemoteRuleSet.StartContext` for every remote set, then the updaters.
    pub async fn start_remote(
        &self,
        router: &Arc<crate::route::Router>,
        cache: Option<crate::cache_file::SharedCacheFile>,
    ) -> anyhow::Result<()> {
        let prepared = self.prepare_remote(router, cache.as_ref()).await?;
        self.finish_remote(prepared, router, cache);
        Ok(())
    }

    pub(crate) async fn prepare_remote(
        &self,
        router: &crate::route::Router,
        cache: Option<&crate::cache_file::SharedCacheFile>,
    ) -> anyhow::Result<Option<super::rule_set_remote::PreparedRemotes>> {
        match &self.remotes {
            Some(remotes) => remotes.prepare_all(router, cache).await.map(Some),
            None => Ok(None),
        }
    }

    pub(crate) fn finish_remote(
        &self,
        prepared: Option<super::rule_set_remote::PreparedRemotes>,
        router: &Arc<crate::route::Router>,
        cache: Option<crate::cache_file::SharedCacheFile>,
    ) {
        if let (Some(remotes), Some(prepared)) = (&self.remotes, prepared) {
            remotes.finish_preparation(prepared, router, cache.as_ref());
            remotes.spawn_updaters(Arc::clone(router), cache);
        }
    }

    pub(crate) fn retire_cache_writes(&self) {
        if let Some(remotes) = &self.remotes {
            remotes.retire_cache_writes();
        }
    }

    /// `RuleSetItem.Start`: every referenced tag must exist.
    pub fn resolve(&self, tags: &[String]) -> anyhow::Result<Vec<Arc<RuleSet>>> {
        let mut out = Vec::with_capacity(tags.len());
        for tag in tags {
            match self.get(tag) {
                Some(set) => out.push(set.clone()),
                None => anyhow::bail!("rule-set not found: {tag}"),
            }
        }
        Ok(out)
    }
}

/// One headless rule against a connection.
pub fn match_rule(rule: &Value, ctx: &ConnContext) -> bool {
    let Some(rule) = rule.as_object() else {
        return false;
    };
    let matched = if rule.get("type").and_then(Value::as_str) == Some("logical") {
        let rules: Vec<Value> = rule
            .get("rules")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        match rule.get("mode").and_then(Value::as_str).unwrap_or("and") {
            "or" => rules.iter().any(|sub| match_rule(sub, ctx)),
            _ => !rules.is_empty() && rules.iter().all(|sub| match_rule(sub, ctx)),
        }
    } else {
        match_default(rule, ctx)
    };
    matched != (rule.get("invert") == Some(&Value::Bool(true)))
}

fn match_default(rule: &serde_json::Map<String, Value>, ctx: &ConnContext) -> bool {
    // 1. Destination criteria: domain, domain_suffix, domain_keyword,
    // domain_regex, ip_cidr
    let has_domain = rule.contains_key("domain")
        || rule.contains_key("domain_suffix")
        || rule.contains_key("domain_keyword")
        || rule.contains_key("domain_regex");
    let has_ip = rule.contains_key("ip_cidr");
    if has_domain || has_ip {
        let mut dest_matched = false;
        for domain in super::rule::domain_hosts(ctx).filter(|_| has_domain) {
            dest_matched |= list(rule.get("domain"))
                .iter()
                .any(|entry| entry == domain.as_ref())
                || list(rule.get("domain_suffix"))
                    .iter()
                    .any(|entry| super::rule::domain_suffix_match(&domain, entry))
                || list(rule.get("domain_keyword"))
                    .iter()
                    .any(|entry| domain.contains(entry.as_str()))
                // a bad expression never matches here; loading rejects it
                || list(rule.get("domain_regex")).iter().any(|entry| {
                    regex::Regex::new(&core_config::go_regex::translate(entry))
                        .is_ok_and(|re| re.is_match(&domain))
                });
        }
        if !dest_matched
            && has_ip
            && let Target::Ip(addr) = &ctx.destination
        {
            dest_matched = list(rule.get("ip_cidr"))
                .iter()
                .any(|entry| prefix_contains(entry, addr.ip()));
        }
        if !dest_matched {
            return false;
        }
    }

    // 2. Source IP criteria
    if rule.contains_key("source_ip_cidr")
        && !list(rule.get("source_ip_cidr"))
            .iter()
            .any(|entry| prefix_contains(entry, ctx.source.ip()))
    {
        return false;
    }

    // 3. Destination Port criteria
    let has_port = rule.contains_key("port");
    let has_port_range = rule.contains_key("port_range");
    if has_port || has_port_range {
        let destination_port = ctx.destination.port();
        let port_matched = (has_port && ports(rule.get("port")).contains(&destination_port))
            || (has_port_range
                && list(rule.get("port_range"))
                    .iter()
                    .any(|entry| port_range_contains(entry, destination_port)));
        if !port_matched {
            return false;
        }
    }

    // 4. Source Port criteria
    let has_source_port = rule.contains_key("source_port");
    let has_source_port_range = rule.contains_key("source_port_range");
    if has_source_port || has_source_port_range {
        let source_port = ctx.source.port();
        let port_matched = (has_source_port
            && ports(rule.get("source_port")).contains(&source_port))
            || (has_source_port_range
                && list(rule.get("source_port_range"))
                    .iter()
                    .any(|entry| port_range_contains(entry, source_port)));
        if !port_matched {
            return false;
        }
    }

    // 5. Network criteria
    !rule.contains_key("network")
        || list(rule.get("network"))
            .iter()
            .any(|entry| *entry == ctx.network)
}

/// `badoption.Listable[uint16]`: the SRS container stores numbers.
/// Shared with the compiled index, which folds these lists once at load.
pub(crate) fn ports(value: Option<&Value>) -> Vec<u16> {
    match value {
        Some(Value::Number(number)) => number
            .as_u64()
            .and_then(|value| u16::try_from(value).ok())
            .into_iter()
            .collect(),
        Some(Value::String(text)) => text.parse().into_iter().collect(),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| item.as_u64().and_then(|value| u16::try_from(value).ok()))
            .collect(),
        _ => Vec::new(),
    }
}

/// `badoption.Listable[string]`. Shared with the compiled index, which folds
/// these lists once at load instead of rebuilding them per lookup.
pub(crate) fn list(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::String(text)) => vec![text.clone()],
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| item.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    }
}

/// Decode the source container and move its rules out without cloning them.
pub(crate) fn parse_source(data: &[u8]) -> io::Result<Vec<Value>> {
    let invalid = |message: String| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("rule-set source: {message}"),
        )
    };
    let source =
        serde_json::from_slice(data).map_err(|error| invalid(format!("decode failed: {error}")))?;
    let Value::Object(mut object) = source else {
        return Err(invalid("expected an object".into()));
    };
    let versioned = if let Some(version) = object.remove("version") {
        if !version
            .as_u64()
            .is_some_and(|number| (1..=u64::from(srs::VERSION_CURRENT)).contains(&number))
        {
            return Err(invalid("invalid or unsupported version".into()));
        }
        true
    } else {
        false
    };
    let rules = match object.remove("rules") {
        Some(Value::Array(rules)) => rules,
        // A version-only source (optionally with null rules) denotes an empty
        // list. Other sources must carry an explicit array.
        Some(Value::Null) | None if versioned && object.is_empty() => Vec::new(),
        _ => return Err(invalid("expected a rules array".into())),
    };
    if let Some(index) = rules.iter().position(|rule| !rule.is_object()) {
        return Err(invalid(format!("rules[{index}] must be an object")));
    }
    Ok(rules)
}

/// `list`, taking the value: the strings are moved out, not cloned.
pub(crate) fn take_list(value: Option<Value>) -> impl Iterator<Item = String> {
    let (single, items) = match value {
        Some(Value::String(text)) => (Some(text), Vec::new()),
        Some(Value::Array(items)) => (None, items),
        _ => (None, Vec::new()),
    };
    single
        .into_iter()
        .chain(items.into_iter().filter_map(|item| match item {
            Value::String(text) => Some(text),
            _ => None,
        }))
}

fn prefix_contains(prefix: &str, address: std::net::IpAddr) -> bool {
    let Some((base, bits)) = prefix.split_once('/') else {
        return false;
    };
    let (Ok(base), Ok(bits)) = (base.parse::<std::net::IpAddr>(), bits.parse::<u32>()) else {
        return false;
    };
    match (base, address) {
        (std::net::IpAddr::V4(base), std::net::IpAddr::V4(address)) => {
            let mask = match bits {
                0 => 0,
                n if n >= 32 => u32::MAX,
                n => u32::MAX << (32 - n),
            };
            u32::from(base) & mask == u32::from(address) & mask
        }
        (std::net::IpAddr::V6(base), std::net::IpAddr::V6(address)) => {
            let mask = match bits {
                0 => 0,
                n if n >= 128 => u128::MAX,
                n => u128::MAX << (128 - n),
            };
            u128::from(base) & mask == u128::from(address) & mask
        }
        _ => false,
    }
}

/// Source JSON uses colon ranges; retain historical hyphen input as well.
pub(crate) fn parse_port_range(range: &str) -> Option<(u16, u16)> {
    let (from, to) = range.split_once(':').or_else(|| range.split_once('-'))?;
    if !range.contains(':') && (from.trim().is_empty() || to.trim().is_empty()) {
        return None;
    }
    let from = if from.trim().is_empty() {
        0
    } else {
        from.trim().parse().ok()?
    };
    let to = if to.trim().is_empty() {
        u16::MAX
    } else {
        to.trim().parse().ok()?
    };
    (from <= to).then_some((from, to))
}

fn port_range_contains(range: &str, port: u16) -> bool {
    parse_port_range(range).is_some_and(|(from, to)| port >= from && port <= to)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::net::SocketAddr;

    fn context(domain: &str) -> ConnContext {
        ConnContext::new(
            "mixed-in",
            "10.0.0.2:1234".parse::<SocketAddr>().expect("source"),
            Target::Domain(domain.to_string(), 443),
            "tcp",
        )
    }

    fn ip_context(destination: &str) -> ConnContext {
        // a bare address means port 443 for the ip rules
        ConnContext::new(
            "mixed-in",
            "10.0.0.2:1234".parse::<SocketAddr>().expect("source"),
            Target::Ip(
                format!("{destination}:443")
                    .parse::<SocketAddr>()
                    .expect("destination"),
            ),
            "tcp",
        )
    }

    #[test]
    fn domain_matchers() {
        let rule = json!({"domain_suffix": ["a.com"]});
        assert!(match_rule(&rule, &context("a.com")));
        assert!(match_rule(&rule, &context("cdn.a.com")));
        assert!(!match_rule(&rule, &context("b.com")));
        // the suffix is label-boundary
        assert!(!match_rule(&rule, &context("nota.com")));
        assert!(match_rule(&json!({"domain": ["a.com"]}), &context("a.com")));
        assert!(!match_rule(
            &json!({"domain": ["a.com"]}),
            &context("b.a.com")
        ));
        assert!(match_rule(
            &json!({"domain_keyword": ["ads"]}),
            &context("x.ads.net")
        ));
        // invert flips the outcome
        let inverted = json!({"domain_suffix": ["a.com"], "invert": true});
        assert!(!match_rule(&inverted, &context("a.com")));
        assert!(match_rule(&inverted, &context("b.com")));
    }

    #[test]
    fn ip_and_port_matchers() {
        assert!(match_rule(
            &json!({"ip_cidr": ["10.0.0.0/8"]}),
            &ip_context("10.1.2.3")
        ));
        assert!(!match_rule(
            &json!({"ip_cidr": ["10.0.0.0/8"]}),
            &ip_context("11.0.0.1")
        ));
        assert!(match_rule(
            &json!({"source_ip_cidr": ["10.0.0.0/8"]}),
            &ip_context("1.1.1.1")
        ));
        assert!(match_rule(&json!({"port": [443, 8443]}), &context("a.com")));
        assert!(!match_rule(&json!({"port": [80]}), &context("a.com")));
        assert!(match_rule(&json!({"port": 443}), &context("a.com")));
        assert!(match_rule(
            &json!({"port_range": ["400-500"]}),
            &context("a.com")
        ));
        assert!(!match_rule(
            &json!({"port_range": ["500-600"]}),
            &context("a.com")
        ));
        assert!(match_rule(
            &json!({"source_port": [1234]}),
            &context("a.com")
        ));
    }

    #[test]
    fn logical_rules() {
        let rule = json!({
            "type": "logical",
            "mode": "and",
            "rules": [{"domain_suffix": ["a.com"]}, {"port": [443]}]
        });
        assert!(match_rule(&rule, &context("a.com")));
        assert!(!match_rule(&rule, &context("b.com")));
        let rule = json!({
            "type": "logical",
            "mode": "or",
            "rules": [{"domain": ["a.com"]}, {"domain": ["b.com"]}]
        });
        assert!(match_rule(&rule, &context("b.com")));
        assert!(!match_rule(&rule, &context("c.com")));
    }

    #[test]
    fn registry_resolves_every_tag() {
        let mut registry = RuleSetRegistry::new();
        registry.insert(Arc::new(
            RuleSet::new(
                vec!["one".into(), "two".into()],
                vec![json!({"domain_suffix": ["a.com"]})],
            )
            .expect("rule set"),
        ));
        assert!(registry.get("one").is_some());
        assert!(registry.get("two").is_some());
        assert!(registry.get("three").is_none());
        let sets = registry.resolve(&["one".to_string()]).expect("resolve");
        assert!(sets[0].matches(&context("a.com")));
        let error = registry.resolve(&["three".to_string()]).unwrap_err();
        assert_eq!(error.to_string(), "rule-set not found: three");
    }

    #[test]
    fn compound_rule_matching() {
        let rule = json!({
            "network": "udp",
            "port_range": ["50000-65535"],
            "ip_cidr": ["10.0.0.0/8"]
        });
        let mut udp_match = ConnContext::new(
            "in",
            "192.168.1.100:1234".parse().unwrap(),
            Target::Ip("10.1.2.3:50001".parse().unwrap()),
            "udp",
        );
        assert!(match_rule(&rule, &udp_match));

        let set = RuleSet::new(vec!["test".into()], vec![rule]).expect("rule set");
        assert!(set.matches(&udp_match));

        // Wrong network (tcp) must fail
        udp_match.network = "tcp";
        assert!(!set.matches(&udp_match));

        // Wrong port (53) must fail
        udp_match.network = "udp";
        udp_match.destination = Target::Ip("10.1.2.3:53".parse().unwrap());
        assert!(!set.matches(&udp_match));

        // DNS query context to domain without IP must fail
        let dns_ctx = ConnContext::new(
            "",
            "127.0.0.1:0".parse().unwrap(),
            Target::Domain("yandex.ru".into(), 0),
            "udp",
        );
        assert!(!set.matches(&dns_ctx));
    }
}
