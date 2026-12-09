pub(crate) mod bufpool;
pub mod cache_file;
#[cfg(feature = "clash-api")]
pub mod clash_api;
pub mod clash_mode;
pub mod clash_state;
pub mod dns;
pub mod http_client;
pub mod inbound;
pub mod logging;
#[cfg(target_os = "linux")]
pub mod netns;
pub mod ntp;
pub mod outbound;
#[cfg(unix)]
pub mod protect;
pub mod route;
pub mod tls_client;
pub mod tls_utls;
#[cfg(test)]
mod tunnel_session_tests;
pub mod util;
pub mod ws;
#[cfg(feature = "clash-api")]
#[cfg(not(feature = "forkop-client-lite"))]
mod zip;

pub use core_crypto::env_var;

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Context;
use serde_json::Value;
use tokio::task::JoinHandle;

use crate::route::Router;

/// A started box instance: running inbound listeners plus their tasks.
pub struct BoxInstance {
    router: Arc<Router>,
    reload_boundary: Value,
    direct_proxy_task: Option<tokio::task::AbortHandle>,
    tasks: Vec<JoinHandle<()>>,
    inbounds: Vec<(String, SocketAddr)>,
    dns: Option<Arc<dns::DnsService>>,
    clash_api: Option<SocketAddr>,
    cache_file: Option<Arc<std::sync::Mutex<cache_file::CacheFile>>>,
}

/// Dialer options `check` accepts and the runtime does not read. The reference
/// applies each of them to the outbound's own sockets; saying so once per
/// entry beats leaving a mistyped `netns` looking like it worked.
///
/// Everything else in `DIALER_OUT_FIELDS` is honoured by
/// `outbound::dial::DialOptions`, which is the single place a socket is built.
const UNHONORED_DIALER_FIELDS: &[&str] = &[
    "fallback_network_type",
    "network_strategy",
    "network_type",
    // a Linux socket option and a Linux-only dial, applied by `outbound/dial.rs`
    // there and nowhere else
    #[cfg(not(target_os = "linux"))]
    "netns",
    #[cfg(not(target_os = "linux"))]
    "tcp_multi_path",
    // `protect_path` is a unix socket protocol, and a no-op off unix
    #[cfg(not(unix))]
    "protect_path",
];

/// One warning per entry per field, so a shared option is not repeated.
fn warn_unhonored_options(root: &Value) {
    for (section, index, field) in unhonored_options(root) {
        logging::warn(format_args!(
            "{section}[{index}].{field}: accepted by check, not applied at runtime (ignored)"
        ));
    }
}

/// Which entries carry an option we accept but do not apply.
fn unhonored_options(root: &Value) -> Vec<(&'static str, usize, &'static str)> {
    let mut out = Vec::new();
    for section in ["outbounds", "endpoints", "inbounds"] {
        let empty = Vec::new();
        for (i, entry) in root
            .get(section)
            .and_then(Value::as_array)
            .unwrap_or(&empty)
            .iter()
            .enumerate()
        {
            let Some(object) = entry.as_object() else {
                continue;
            };
            for field in UNHONORED_DIALER_FIELDS {
                if object.contains_key(*field) && !object[*field].is_null() {
                    out.push((section, i, *field));
                }
            }
        }
    }
    out
}

impl BoxInstance {
    /// Local addresses of all started inbounds.
    pub fn inbound_addrs(&self) -> &[(String, SocketAddr)] {
        &self.inbounds
    }

    /// The configured dns service (`None` without a `dns` section).
    pub fn dns(&self) -> Option<Arc<dns::DnsService>> {
        self.dns.clone()
    }

    /// The `experimental.cache_file` store (`None` when not configured).
    pub fn cache_file(&self) -> Option<cache_file::SharedCacheFile> {
        self.cache_file.clone()
    }

    /// Bound clash-api external controller (`None` when not configured).
    pub fn clash_api_addr(&self) -> Option<SocketAddr> {
        self.clash_api
    }

    /// Running router instance.
    pub fn router(&self) -> Arc<Router> {
        Arc::clone(&self.router)
    }

    /// Perform in-place hot reload without stopping inbounds or dropping connections.
    pub async fn reload_in_place(&mut self, new_root: &Value) -> anyhow::Result<()> {
        self.reload_in_place_with_payload_check(new_root, false)
            .await
    }

    async fn reload_in_place_with_payload_check(
        &mut self,
        new_root: &Value,
        check_deferred_srs: bool,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            can_reload_in_place(&self.reload_boundary, new_root),
            "configuration changes listeners or other restart-only settings"
        );
        // Bind a newly enabled Direct Proxy before publishing any new routing.
        // Other listeners remain immutable; a bind failure leaves the live core alone.
        let previous_direct = direct_proxy_inbound(&self.reload_boundary);
        let next_direct = direct_proxy_inbound(new_root);
        let staged_direct = match (previous_direct, next_direct) {
            (None, Some(config)) => {
                Some(inbound::mixed::Mixed::bind(config, Arc::clone(&self.router)).await?)
            }
            _ => None,
        };
        warn_unhonored_options(new_root);
        let log = LogSettings::read(new_root)?;

        // 1. Build and validate new router inner BEFORE mutating anything running
        let mut endpoints = self.router.prepare_endpoint_reload().await;
        let old_inner = self.router.inner();
        let prepared = Router::prepare(new_root, &self.router, check_deferred_srs)?;
        let mut prepared_tasks = UnpublishedReloadTasks(Some(&prepared));
        let new_inner = prepared.inner();

        // 2. Build and validate new DNS service BEFORE mutating anything running
        let new_dns = dns::DnsService::build_with_rule_sets(
            new_root,
            Some(new_inner.rule_sets()),
            self.dns.as_deref(),
        )
        .context("dns section")?;

        // Validate downloads before stopping a listener that has to be replaced.
        let ready = async {
            prepared
                .rule_sets()
                .start_remote(&prepared, self.cache_file.clone())
                .await?;
            endpoints.start(&old_inner, &new_inner).await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(error) = ready {
            stop_tasks(prepared.take_probe_tasks()).await;
            return Err(endpoints.rollback(error).await);
        }
        // Remote updater tasks remain tracked on the prepared inner.

        // 3. Migrate active DNS cache, server addrs, reverse mappings, and fakeip pools
        if let (Some(new_svc), Some(old_svc)) = (&new_dns, &self.dns) {
            new_svc.migrate_from(old_svc);
        }

        // 4. Atomically apply the new router inner (delay history, selectors, and urltest preserved)
        if let Err(error) = self.router.apply_prepared_inner(new_inner).await {
            return Err(endpoints.rollback(error).await);
        }
        endpoints.commit();
        prepared_tasks.0 = None;

        // 5. Connect DNS service to the shared router and publish globally
        if let Some(service) = &new_dns {
            service.attach_cache(self.cache_file.clone());
            service.set_router(Arc::clone(&self.router));
        }
        dns::set_service(new_dns.clone());
        self.dns = new_dns;

        // 7. Hot-apply log settings
        log.apply();
        if previous_direct.is_some() && next_direct.is_none() {
            if let Some(handle) = self.direct_proxy_task.take()
                && let Some(index) = self.tasks.iter().position(|task| task.id() == handle.id())
            {
                let task = self.tasks.remove(index);
                task.abort();
                let _ = task.await;
            }
            self.inbounds.retain(|(tag, _)| tag != "direct-proxy-in");
        }
        if let Some(listener) = staged_direct {
            let address = listener.local_addr()?;
            let task = tokio::spawn(listener.serve());
            self.direct_proxy_task = Some(task.abort_handle());
            self.tasks.push(task);
            self.inbounds.push(("direct-proxy-in".into(), address));
        }
        self.reload_boundary = reload_boundary(new_root);
        self.router.record_applied_config(new_root);

        Ok(())
    }

    /// Abort all listeners and connection tasks.
    pub fn shutdown(self) {
        for task in self.tasks.into_iter().chain(self.router.take_probe_tasks()) {
            task.abort();
        }
        flush_cache(&self.cache_file);
    }

    /// Wait until aborted listener tasks have released their sockets.
    pub async fn shutdown_wait(self) {
        let mut tasks = self.tasks;
        tasks.extend(self.router.take_probe_tasks());
        stop_tasks(tasks).await;
        flush_cache(&self.cache_file);
    }
}

fn flush_cache(cache: &Option<cache_file::SharedCacheFile>) {
    if let Some(cache) = cache
        && let Err(error) = cache.lock().expect("cache").flush()
    {
        logging::warn(format_args!("cache file: shutdown flush failed ({error})"));
    }
}

/// Candidate updaters own the prepared router. Cancel them if the reload
/// future is dropped before the routing generation is installed.
struct UnpublishedReloadTasks<'a>(Option<&'a Router>);

impl Drop for UnpublishedReloadTasks<'_> {
    fn drop(&mut self) {
        if let Some(router) = self.0 {
            for task in router.take_probe_tasks() {
                task.abort();
            }
        }
    }
}

async fn stop_tasks(tasks: Vec<JoinHandle<()>>) {
    for task in &tasks {
        task.abort();
    }
    for task in tasks {
        let _ = task.await;
    }
}

/// Build and start the data plane from a parsed configuration document.
pub async fn start(root: &Value) -> anyhow::Result<BoxInstance> {
    let mut tasks = Vec::new();
    let result = start_inner(root, &mut tasks).await;
    if result.is_err() {
        stop_tasks(tasks).await;
    }
    result
}

struct LogSettings<'a> {
    level: &'a str,
    output: Option<&'a str>,
    timestamp: bool,
    disabled: bool,
}

impl<'a> LogSettings<'a> {
    fn read(root: &'a Value) -> anyhow::Result<Self> {
        let log = &root["log"];
        let level = log["level"].as_str().unwrap_or("info");
        anyhow::ensure!(
            logging::Level::parse(level).is_some(),
            "unknown log level: {level}"
        );
        Ok(Self {
            level,
            output: log["output"].as_str(),
            timestamp: log["timestamp"].as_bool().unwrap_or(false),
            disabled: log["disabled"].as_bool().unwrap_or(false),
        })
    }

    fn apply(&self) {
        logging::init(self.output, Some(self.level), self.timestamp);
        if self.disabled {
            logging::set_disabled();
        }
    }
}

async fn start_inner(root: &Value, tasks: &mut Vec<JoinHandle<()>>) -> anyhow::Result<BoxInstance> {
    core_tls::install_default_provider();
    warn_unhonored_options(root);
    LogSettings::read(root)?.apply();

    // network_namespaces: every namespace has to be enterable before the first
    // dial asks for one, which is where the reference starts them too
    #[cfg(target_os = "linux")]
    if let Some(namespaces) = root.get("network_namespaces") {
        for line in netns::setup(&netns_from_config(namespaces)?)? {
            logging::info(format_args!("{line}"));
        }
    }

    // experimental.cache_file: the bbolt store for rule-sets, fakeip and DNS
    let cache_file: Option<cache_file::SharedCacheFile> = cache_file::CacheFile::open(
        cache_file::CacheFileOptions::from_config(root.get("experimental"))?,
    )?
    .map(|store| Arc::new(std::sync::Mutex::new(store)));
    // the clash mode is persisted like the reference persists bucketMode
    clash_mode::attach_store(cache_file.clone());
    let router = Router::new(root)?;
    router.attach_selection_cache(cache_file.clone());
    // remote rule sets fetch before the instance is up: a failed first fetch
    // aborts the start, exactly like `RemoteRuleSet.StartContext`
    let remote_result = router
        .rule_sets()
        .start_remote(&router, cache_file.clone())
        .await;
    tasks.extend(router.take_probe_tasks());
    remote_result?;
    router.start_endpoints().await?;
    let dns_service = dns::DnsService::build_with_rule_sets(root, Some(&router.rule_sets()), None)
        .context("dns section")?;
    if let Some(service) = &dns_service {
        service.attach_cache(cache_file.clone());
        // `dns.server.detour` dials through the outbounds
        service.set_router(Arc::clone(&router));
    }
    dns::set_service(dns_service.clone());

    tasks.extend(router.take_probe_tasks());
    #[allow(unused_mut)]
    let mut clash_api = None;
    #[cfg(feature = "clash-api")]
    if let Some(clash) = clash_api::ClashApi::build(root).context("experimental.clash_api")? {
        let (addr, handle) = clash.bind_and_spawn(Arc::clone(&router)).await?;
        logging::info(format_args!("clash-api: restful api listening at {addr}"));
        tasks.push(handle);
        clash_api = Some(addr);
    }
    if let Some(ntp) = ntp::NtpService::build(root)? {
        tasks.push(ntp.spawn());
    }
    let mut inbounds = Vec::new();
    let mut direct_proxy_task = None;
    let empty = Vec::new();
    let list = root
        .get("inbounds")
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    for (i, obj) in list.iter().enumerate() {
        let ty = obj
            .get("type")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("inbounds[{i}]: missing type"))?;
        let tag = obj
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        match ty {
            "mixed" | "socks" | "http" => {
                let flavor = match ty {
                    "http" => inbound::mixed::Flavor::Http,
                    _ => inbound::mixed::Flavor::Mixed,
                };
                let inbound = inbound::mixed::Mixed::bind_as(obj, Arc::clone(&router), flavor)
                    .await
                    .with_context(|| format!("inbounds[{i}]: {ty}"))?;
                let addr = inbound.local_addr()?;
                inbounds.push((tag.clone(), addr));
                let task = tokio::spawn(inbound.serve());
                if tag == "direct-proxy-in" && ty == "mixed" {
                    direct_proxy_task = Some(task.abort_handle());
                }
                tasks.push(task);
            }
            "direct" => {
                let inbound = inbound::direct::Direct::bind(obj, Arc::clone(&router))
                    .await
                    .with_context(|| format!("inbounds[{i}]: direct"))?;
                let addr = inbound.local_addr()?;
                inbounds.push((tag.clone(), addr));
                tasks.push(tokio::spawn(inbound.serve()));
            }
            "redirect" => {
                let inbound = inbound::redirect::Redirect::bind(obj, Arc::clone(&router))
                    .await
                    .with_context(|| format!("inbounds[{i}]: redirect"))?;
                let addr = inbound.local_addr()?;
                inbounds.push((tag.clone(), addr));
                tasks.push(tokio::spawn(inbound.serve()));
            }
            "tproxy" => {
                let inbound = inbound::tproxy::Tproxy::bind(obj, Arc::clone(&router))
                    .await
                    .with_context(|| format!("inbounds[{i}]: tproxy"))?;
                let addr = inbound.local_addr()?;
                inbounds.push((tag.clone(), addr));
                tasks.push(tokio::spawn(inbound.serve()));
            }
            #[cfg(feature = "server-inbounds")]
            "vless" => {
                let inbound = inbound::proxy::Vless::bind(obj, Arc::clone(&router))
                    .await
                    .with_context(|| format!("inbounds[{i}]: vless"))?;
                let addr = inbound.local_addr()?;
                inbounds.push((tag.clone(), addr));
                tasks.push(tokio::spawn(inbound.serve()));
            }
            "tun" => {
                let inbound = inbound::tun::Tun::bind(obj, Arc::clone(&router))
                    .await
                    .with_context(|| format!("inbounds[{i}]: tun"))?;
                let addr = inbound.local_addr()?;
                inbounds.push((tag.clone(), addr));
                tasks.push(tokio::spawn(inbound.serve()));
            }
            #[cfg(feature = "server-inbounds")]
            "hysteria2" => {
                let inbound = inbound::hysteria2::Hysteria2::bind(obj, Arc::clone(&router))
                    .await
                    .with_context(|| format!("inbounds[{i}]: hysteria2"))?;
                let addr = inbound.local_addr()?;
                inbounds.push((tag.clone(), addr));
                tasks.push(tokio::spawn(inbound.serve()));
            }
            #[cfg(not(feature = "server-inbounds"))]
            "vless" | "hysteria2" | "hysteria" | "cloudflared" => {
                anyhow::bail!(
                    "inbounds[{i}]: inbound type {ty:?} is unavailable without server inbounds"
                );
            }
            other => anyhow::bail!("inbounds[{i}]: inbound type {other:?} not implemented yet"),
        }
    }

    if let Some(cache) = &cache_file {
        let cache = Arc::clone(cache);
        tasks.push(tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(1));
            loop {
                interval.tick().await;
                cache.lock().expect("cache").flush_if_due();
            }
        }));
    }
    router.record_applied_config(root);
    Ok(BoxInstance {
        router,
        reload_boundary: reload_boundary(root),
        direct_proxy_task,
        tasks: std::mem::take(tasks),
        inbounds,
        dns: dns_service,
        clash_api,
        cache_file,
    })
}

/// Load a configuration file, run the box, and block until SIGINT/SIGTERM.
pub async fn run(config_path: &std::path::Path) -> anyhow::Result<()> {
    run_with_loader(|| {
        std::fs::read_to_string(config_path)
            .with_context(|| format!("read config {}", config_path.display()))
    })
    .await
}

/// Run the box from raw JSON configuration string, and block until SIGINT/SIGTERM.
pub async fn run_str(raw: &str) -> anyhow::Result<()> {
    run_with_loader(|| Ok(raw.to_string())).await
}

/// A single config source, or a document already parsed while merging sources.
pub enum ConfigInput {
    Json(String),
    Parsed(Value),
}

impl ConfigInput {
    pub fn into_value(self) -> serde_json::Result<Value> {
        match self {
            Self::Json(raw) => serde_json::from_str(&raw),
            Self::Parsed(value) => Ok(value),
        }
    }
}

fn checked_config(input: ConfigInput) -> anyhow::Result<Value> {
    let value = input.into_value()?;
    for warning in
        core_config::validate::validate_with_warnings(&value).map_err(anyhow::Error::msg)?
    {
        eprintln!("WARN[0000] {warning}");
    }
    Ok(value)
}

#[derive(Debug, PartialEq, Eq)]
enum ReloadMode {
    Cold,
    InPlace,
    InPlaceDeferredSrs,
}

fn may_write_local_mmap_cache(root: &Value) -> bool {
    root["route"]["rule_set"].as_array().is_some_and(|entries| {
        entries.iter().any(|entry| {
            entry["mmap"].as_bool() == Some(true)
                && matches!(
                    entry["type"].as_str().unwrap_or("inline"),
                    "inline" | "local"
                )
        })
    })
}

/// Check a reloaded file, sharing unchanged rule sets with the running core.
/// A cold reload or a candidate that can write a TSRS cache checks all changed
/// payloads here. A cache write during router construction must not replace a
/// later input or survive a rejection due to that input.
fn checked_reload_config(
    input: ConfigInput,
    running: &BoxInstance,
) -> Result<(Value, ReloadMode), (Option<Value>, anyhow::Error)> {
    let value = input
        .into_value()
        .map_err(|error| (None, anyhow::Error::new(error).context("decode config")))?;
    let unchanged = running.router.rule_sets().unchanged_local_paths(&value);
    let mode = if !can_reload_in_place(&running.reload_boundary, &value) {
        ReloadMode::Cold
    } else if may_write_local_mmap_cache(&value) {
        ReloadMode::InPlace
    } else {
        ReloadMode::InPlaceDeferredSrs
    };
    let check = if mode == ReloadMode::InPlaceDeferredSrs {
        core_config::check_value_for_hot_reload
    } else {
        core_config::check_value_with_loaded_rule_sets
    };
    match check(&value, &unchanged) {
        Ok(()) => Ok((value, mode)),
        Err(error) => Err((Some(value), anyhow::Error::msg(error))),
    }
}

async fn reload_instance(
    instance: BoxInstance,
    previous: &str,
    next: &Value,
) -> anyhow::Result<(BoxInstance, bool)> {
    instance.shutdown_wait().await;
    match start(next).await {
        Ok(instance) => Ok((instance, true)),
        Err(error) => {
            logging::warn(format_args!(
                "reload failed, restoring previous configuration: {error:#}"
            ));
            let previous = serde_json::from_str(previous)
                .context("decode previous configuration after reload failure")?;
            let restored = start(&previous)
                .await
                .context("restore previous configuration after reload failure")?;
            Ok((restored, false))
        }
    }
}

// Keep only immutable runtime settings, not a second copy of subscriptions.
fn reload_boundary(root: &Value) -> Value {
    let mut boundary = serde_json::Map::new();
    for key in ["inbounds", "ntp", "network_namespaces"] {
        if let Some(value) = root.get(key) {
            boundary.insert(key.to_string(), value.clone());
        }
    }
    if let Some(experimental) = root.get("experimental") {
        let mut immutable = serde_json::Map::new();
        for key in ["clash_api", "cache_file"] {
            if let Some(value) = experimental.get(key) {
                immutable.insert(key.into(), value.clone());
            }
        }
        boundary.insert("experimental".into(), Value::Object(immutable));
    }
    Value::Object(boundary)
}

/// Canonical parsed-config identity shared by the CLI planner and live API.
pub fn configuration_fingerprint(root: &Value) -> String {
    format!("{:x}", json_digest(root))
}

fn json_digest(value: &impl serde::Serialize) -> sha2::digest::Output<sha2::Sha256> {
    use sha2::{Digest, Sha256};
    use std::io::{BufWriter, Write};
    let mut digest = Sha256::new();
    let mut writer = BufWriter::new(&mut digest);
    serde_json::to_writer(&mut writer, value).expect("config JSON");
    writer.flush().expect("in-memory digest");
    drop(writer);
    digest.finalize()
}

fn direct_proxy_inbound(root: &Value) -> Option<&Value> {
    root.get("inbounds")?.as_array()?.iter().find(|value| {
        value.get("tag").and_then(Value::as_str) == Some("direct-proxy-in")
            && value.get("type").and_then(Value::as_str) == Some("mixed")
    })
}

fn stable_inbounds(root: &Value) -> Vec<&Value> {
    root.get("inbounds")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|value| Some(*value) != direct_proxy_inbound(root))
        .collect()
}

pub fn can_reload_in_place(old_root: &Value, new_root: &Value) -> bool {
    if stable_inbounds(old_root) != stable_inbounds(new_root)
        || matches!((direct_proxy_inbound(old_root), direct_proxy_inbound(new_root)),
            (Some(old), Some(new)) if old != new)
    {
        return false;
    }
    let old_clash = old_root
        .get("experimental")
        .and_then(|e| e.get("clash_api"));
    let new_clash = new_root
        .get("experimental")
        .and_then(|e| e.get("clash_api"));
    if old_clash != new_clash {
        return false;
    }
    let cache = |root: &Value| {
        root.get("experimental")
            .and_then(|e| e.get("cache_file"))
            .cloned()
    };
    if cache(old_root) != cache(new_root) {
        return false;
    }
    #[cfg(target_os = "linux")]
    if old_root.get("network_namespaces") != new_root.get("network_namespaces") {
        return false;
    }
    if old_root.get("ntp") != new_root.get("ntp") {
        return false;
    }
    true
}

/// Reload the original CLI configuration sources on SIGHUP.
pub async fn run_with_loader(
    mut load: impl FnMut() -> anyhow::Result<String>,
) -> anyhow::Result<()> {
    run_with_config_loader(|| load().map(ConfigInput::Json)).await
}

/// Reload single or merged configuration sources on SIGHUP.
pub async fn run_with_config_loader(
    mut load: impl FnMut() -> anyhow::Result<ConfigInput>,
) -> anyhow::Result<()> {
    // Register HUP before startup, including potentially slow remote downloads.
    #[cfg(unix)]
    let (mut term, mut hup) = {
        use tokio::signal::unix::{SignalKind, signal};
        (
            signal(SignalKind::terminate())?,
            signal(SignalKind::hangup())?,
        )
    };
    // The instance already keeps the settings needed to compare reloads.
    // Keep the full last accepted configuration as compact JSON for rollback.
    let (mut instance, mut applied_json) = {
        let root = checked_config(load()?)?;
        let instance = start(&root).await?;
        (instance, root.to_string().into_boxed_str())
    };
    loop {
        #[cfg(unix)]
        let reload = tokio::select! {
            _ = tokio::signal::ctrl_c() => false,
            _ = term.recv() => false,
            _ = hup.recv() => true,
        };
        #[cfg(not(unix))]
        let reload = {
            tokio::signal::ctrl_c().await?;
            false
        };
        if !reload {
            logging::info(format_args!("shutting down"));
            instance.shutdown_wait().await;
            return Ok(());
        }
        let checked = load()
            .map_err(|error| (None, error))
            .and_then(|input| checked_reload_config(input, &instance));
        let (next, mode) = match checked {
            Ok(next) => next,
            Err((parsed, error)) => {
                logging::warn(format_args!(
                    "reload configuration rejected; keeping current runtime: {error:#}"
                ));
                instance.router().record_rejected_reload(parsed.as_ref());
                continue;
            }
        };
        if mode != ReloadMode::Cold {
            match instance
                .reload_in_place_with_payload_check(&next, mode == ReloadMode::InPlaceDeferredSrs)
                .await
            {
                Ok(()) => applied_json = next.to_string().into_boxed_str(),
                Err(error) => {
                    logging::warn(format_args!("hot reload failed: {error:#}"));
                    instance.router().record_rejected_reload(Some(&next));
                }
            }
            continue;
        }
        let (reloaded, accepted) = reload_instance(instance, &applied_json, &next).await?;
        instance = reloaded;
        if accepted {
            applied_json = next.to_string().into_boxed_str();
            logging::info(format_args!("configuration reloaded after SIGHUP"));
        }
    }
}

/// The `network_namespaces` section as the manager wants it.
#[cfg(target_os = "linux")]
fn netns_from_config(value: &Value) -> anyhow::Result<Vec<netns::Namespace>> {
    let list = value
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("network_namespaces: must be a list"))?;
    list.iter()
        .map(|entry| {
            let kind = match entry.get("type").and_then(Value::as_str).unwrap_or("") {
                "" | "default" => netns::Kind::Default,
                "unshare" => netns::Kind::Unshare,
                other => anyhow::bail!("network namespace: unknown type: {other}"),
            };
            Ok(netns::Namespace {
                kind,
                tag: entry
                    .get("tag")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                path: entry
                    .get("path")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                pid_file: entry
                    .get("pid_file")
                    .and_then(Value::as_str)
                    .filter(|path| !path.is_empty())
                    .map(str::to_string),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    async fn socks_ready(port: u16) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        stream.write_all(&[5, 1, 0]).await.unwrap();
        let mut response = [0; 2];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            stream.read_exact(&mut response),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(response, [5, 0]);
    }

    #[tokio::test]
    async fn reload_rebinds_same_port_and_recovers_partial_start_failure() {
        let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let old = json!({"inbounds":[{"type":"mixed","tag":"old","listen":"127.0.0.1","listen_port":port}],
            "outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}});
        let instance = start(&old).await.unwrap();
        socks_ready(port).await;
        let mut next = old.clone();
        next["inbounds"][0]["tag"] = json!("new");
        let (instance, accepted) = reload_instance(instance, &old.to_string(), &next)
            .await
            .unwrap();
        assert!(accepted);
        assert_eq!(instance.inbound_addrs()[0].0, "new");
        socks_ready(port).await;
        let busy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut broken = next.clone();
        broken["inbounds"]
            .as_array_mut()
            .unwrap()
            .push(json!({"type":"mixed","tag":"busy",
            "listen":"127.0.0.1","listen_port":busy.local_addr().unwrap().port()}));
        let (instance, accepted) = reload_instance(instance, &next.to_string(), &broken)
            .await
            .unwrap();
        assert!(!accepted);
        assert_eq!(instance.inbound_addrs().len(), 1);
        assert_eq!(instance.inbound_addrs()[0].0, "new");
        socks_ready(port).await;
        instance.shutdown_wait().await;
        assert!(
            tokio::net::TcpListener::bind(("127.0.0.1", port))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn rejected_reload_is_reported_without_changing_the_applied_generation() {
        let root = json!({"outbounds":[{"type":"direct","tag":"old"}],"route":{"final":"old"}});
        let mut instance = start(&root).await.unwrap();
        let router = instance.router();
        let before = router.applied_config();
        assert_eq!(before["reload_attempt"], 1);
        let refused =
            json!({"outbounds":[{"type":"direct","tag":"x"}],"route":{"final":"missing"}});
        router.record_rejected_reload(Some(&refused));
        let after = router.applied_config();
        assert_eq!(after["generation"], before["generation"]);
        assert_eq!(after["config_sha256"], before["config_sha256"]);
        assert_eq!(after["reload_attempt"], 2);
        assert_eq!(
            after["rejected_sha256"],
            json!(configuration_fingerprint(&refused))
        );
        router.record_rejected_reload(None);
        assert_eq!(router.applied_config()["rejected_sha256"], Value::Null);
        // a later success clears the rejection
        let mut next = root.clone();
        next["outbounds"][0]["tag"] = json!("new");
        next["route"]["final"] = json!("new");
        instance.reload_in_place(&next).await.unwrap();
        let applied = router.applied_config();
        assert_eq!(applied["generation"], 2);
        assert_eq!(applied["reload_attempt"], 4);
        assert!(applied.get("rejected_sha256").is_none());
        instance.shutdown_wait().await;
    }

    #[test]
    fn reload_validation_rejects_bad_configuration() {
        assert!(checked_config(ConfigInput::Json("{broken".into())).is_err());
        assert!(
            checked_config(ConfigInput::Json(
                r#"{"inbounds":[{"type":"unknown"}]}"#.into()
            ))
            .is_err()
        );
    }

    #[tokio::test]
    async fn hot_reload_validates_the_new_srs_before_publishing_it() {
        let dir = std::env::temp_dir().join(format!("xrust-reload-srs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("domains.srs");
        let mut next = json!({
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"final": "direct", "rule_set": [
                {"type": "local", "tag": "domains", "path": path}
            ]}
        });
        let mut original = next.clone();
        original["route"]
            .as_object_mut()
            .unwrap()
            .remove("rule_set");
        let mut instance = start(&original).await.unwrap();
        let router = instance.router();
        let before = router.applied_config();

        let invalid = core_config::srs::compile(
            &json!({"rules": [{"type": "logical", "mode": "and", "rules": [
                {"domain_suffix": ["new.example"]},
                {"domain_regex": ["["]}
            ]}]}),
            3,
        )
        .unwrap();
        std::fs::write(&path, invalid).unwrap();

        // Full validation and a SIGHUP that needs new listeners still reject
        // the invalid payload before a new router is built.
        assert!(checked_config(ConfigInput::Parsed(next.clone())).is_err());
        let mut cold = next.clone();
        cold["inbounds"] = json!([{"type": "mixed", "listen": "127.0.0.1", "listen_port": 0}]);
        let (_, error) = checked_reload_config(ConfigInput::Parsed(cold), &instance).unwrap_err();
        assert!(error.to_string().contains("domain_regex"));
        let mut mmap = next.clone();
        mmap["route"]["rule_set"][0]["mmap"] = json!(true);
        assert!(checked_reload_config(ConfigInput::Parsed(mmap), &instance).is_err());
        let mut bad_format = next.clone();
        bad_format["route"]["rule_set"][0]["format"] = json!("BINARY");
        let (_, error) =
            checked_reload_config(ConfigInput::Parsed(bad_format), &instance).unwrap_err();
        assert!(error.to_string().contains("unknown rule-set format"));

        let (candidate, mode) =
            checked_reload_config(ConfigInput::Parsed(next.clone()), &instance).unwrap();
        assert_eq!(mode, ReloadMode::InPlaceDeferredSrs);
        let error = instance
            .reload_in_place_with_payload_check(&candidate, true)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("domain_regex"));
        assert_eq!(router.applied_config(), before);
        assert!(router.rule_sets().get("domains").is_none());

        let valid =
            core_config::srs::compile(&json!({"rules": [{"domain_suffix": ["new.example"]}]}), 3)
                .unwrap();
        std::fs::write(&path, valid).unwrap();
        next["route"]["rule_set"][0]["format"] = json!("binary");
        let (candidate, mode) =
            checked_reload_config(ConfigInput::Parsed(next.clone()), &instance).unwrap();
        assert_eq!(mode, ReloadMode::InPlaceDeferredSrs);
        instance
            .reload_in_place_with_payload_check(&candidate, true)
            .await
            .unwrap();
        let after = router.applied_config();
        assert_eq!(after["generation"], 2);
        let context = route::ConnContext::new(
            "in",
            "127.0.0.1:1".parse().unwrap(),
            inbound::Target::Domain("sub.new.example".into(), 443),
            "tcp",
        );
        assert!(router.rule_sets().get("domains").unwrap().matches(&context));

        std::fs::write(&path, b"SRS\x03invalid").unwrap();
        let (candidate, mode) =
            checked_reload_config(ConfigInput::Parsed(next), &instance).unwrap();
        assert_eq!(mode, ReloadMode::InPlaceDeferredSrs);
        assert!(
            instance
                .reload_in_place_with_payload_check(&candidate, true)
                .await
                .is_err()
        );
        assert_eq!(router.applied_config(), after);
        assert!(router.rule_sets().get("domains").unwrap().matches(&context));
        instance.shutdown_wait().await;
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn hot_reload_checks_srs_before_writing_mmap_caches() {
        let tag = format!("xrust-reload-mmap-{}", std::process::id());
        let dir = std::env::temp_dir().join(&tag);
        std::fs::create_dir_all(&dir).unwrap();
        let cache = route::rule_set_remote::default_tsrs_cache_path(&tag);
        let old_source = dir.join("old.json");
        let new_source = dir.join("new.json");
        let input = dir.join("input.srs");
        std::fs::write(
            &old_source,
            br#"{"version":3,"rules":[{"domain_suffix":["old.example"]}]}"#,
        )
        .unwrap();
        std::fs::write(
            &new_source,
            br#"{"version":3,"rules":[{"domain_suffix":["new.example"]}]}"#,
        )
        .unwrap();
        let original = json!({
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"final": "direct", "rule_set": [{
                "type": "local", "tag": tag, "mmap": true, "path": old_source
            }]}
        });
        checked_config(ConfigInput::Parsed(original.clone())).unwrap();
        let mut instance = start(&original).await.unwrap();
        let router = instance.router();
        let before = router.applied_config();
        let cached_bytes = std::fs::read(&cache).unwrap();
        assert!(cached_bytes.starts_with(b"TSRS"));
        let invalid = b"SRS\x03invalid";
        std::fs::write(&input, invalid).unwrap();

        let mut next = original;
        next["route"]["rule_set"][0]["path"] = json!(new_source);
        next["route"]["rule_set"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "type": "local", "tag": "later", "format": "binary", "path": input
            }));
        let (_, error) =
            checked_reload_config(ConfigInput::Parsed(next.clone()), &instance).unwrap_err();
        assert!(error.to_string().contains("parse rule-set[1]"), "{error:#}");
        assert_eq!(router.applied_config(), before);
        assert_eq!(std::fs::read(&cache).unwrap(), cached_bytes);

        // Make the later SRS path alias the earlier entry's implicit TSRS
        // cache, leaving the old mapped inode intact.
        let replacement = cache.with_extension("tmp");
        std::fs::write(&replacement, invalid).unwrap();
        std::fs::rename(&replacement, &cache).unwrap();
        next["route"]["rule_set"][1]["path"] = json!(cache);
        let (_, error) =
            checked_reload_config(ConfigInput::Parsed(next.clone()), &instance).unwrap_err();
        assert!(error.to_string().contains("parse rule-set[1]"), "{error:#}");
        assert_eq!(router.applied_config(), before);
        assert_eq!(std::fs::read(&cache).unwrap().as_slice(), invalid);

        // A valid candidate may still use mmap and reload without a restart.
        let valid =
            core_config::srs::compile(&json!({"rules": [{"domain_suffix": ["later.example"]}]}), 3)
                .unwrap();
        std::fs::write(&input, valid).unwrap();
        next["route"]["rule_set"][1]["path"] = json!(input);
        let (candidate, mode) =
            checked_reload_config(ConfigInput::Parsed(next), &instance).unwrap();
        assert_eq!(mode, ReloadMode::InPlace);
        instance.reload_in_place(&candidate).await.unwrap();
        assert_eq!(router.applied_config()["generation"], 2);
        let new_cache = std::fs::read(&cache).unwrap();
        assert!(new_cache.starts_with(b"TSRS"));
        assert_ne!(new_cache, cached_bytes);

        instance.shutdown_wait().await;
        std::fs::remove_file(cache).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn options_we_accept_but_do_not_apply_are_named() {
        let config = json!({
            "outbounds": [
                {"type": "direct", "tag": "d", "netns": "n", "network_strategy": "prefer_ipv4",
                 "routing_mark": 99, "bind_interface": "eth0"},
                {"type": "block", "tag": "b", "reuse_addr": true, "network_strategy": null}
            ],
            "inbounds": [
                {"type": "mixed", "tag": "in", "tcp_multi_path": true}
            ]
        });
        // `domain_strategy` and `fallback_delay` are applied everywhere;
        // `netns` and `tcp_multi_path` only on Linux, and the interface group
        // is not applied at all, which is what the reference does off Android
        let expected: Vec<(&str, usize, &str)> = if cfg!(target_os = "linux") {
            vec![("outbounds", 0, "network_strategy")]
        } else {
            vec![
                ("outbounds", 0, "network_strategy"),
                ("outbounds", 0, "netns"),
                ("inbounds", 0, "tcp_multi_path"),
            ]
        };
        assert_eq!(
            unhonored_options(&config),
            expected,
            "the honored options stay quiet and a null is not an option"
        );
    }
}
