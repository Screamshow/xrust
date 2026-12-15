//! Minimal Clash REST API (F4 slice, Yacd control plane).
//!
//! Implements the surface the FX track needs to show outbounds like
//! subscription nodes: `GET /version`, `GET /proxies`, `GET /proxies/{name}`,
//! `PUT /proxies/{name}` (selector switching) and `GET /proxies/{name}/delay`,
//! with reference-compatible auth, CORS and error bodies
//! (`experimental/clashapi` in the sing-box reference, probed against
//! `sing-box 1.14.2-lx.3`).
//!
//! Also serves the reference data views: `GET /logs` and `GET /traffic`,
//! `GET /connections` (with `DELETE /connections/{id}`), `GET /rules` and
//! `GET|PATCH /configs`. The three streaming endpoints answer a
//! `Upgrade: websocket` request with the RFC 6455 handshake and stream text
//! frames, exactly as the reference upgrades them; without the header they
//! stay chunked HTTP streams. `external_ui` is mounted under `/ui/` and,
//! when the directory is empty, filled once from `external_ui_download_url`
//! (Yacd-meta by default), the way `checkAndDownloadExternalUI` does it.
//!
//! Known gaps (roadmap): proxy/rule providers (404 — no provider runtime),
//! and cache.db persistence (the delay history is in-memory only).
//!
//! Known deviations (deliberate): HTTP keep-alive loop without `Date`
//! headers; version string reports `Xrust`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use crate::clash_state;
use crate::inbound::Target;
use crate::outbound::xray_balancer::{MANUAL_PROBE, Status as BalancerStatus};
use crate::route::{Outbound, Router, SelectError};
#[cfg(not(feature = "forkop-client-lite"))]
use crate::zip;
use crate::{logging, tls_client, ws};

const MAX_HEAD: usize = 16 * 1024;
const MAX_BODY: usize = 64 * 1024;
const DEFAULT_DELAY_URL: &str = "https://www.gstatic.com/generate_204";
const DEPRECATED_MSG: &str = "create clash-server: cache_file and related fields in Clash API \
     is deprecated in sing-box 1.8.0, use experimental.cache_file instead.";

const GET_ONLY: &[&str] = &["GET"];
const GET_PUT: &[&str] = &["GET", "PUT"];
const GET_DELETE: &[&str] = &["GET", "DELETE"];
const GET_PUT_PATCH: &[&str] = &["GET", "PUT", "PATCH"];
const PREFLIGHT_METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE"];

pub struct ClashApi {
    bind: String,
    secret: Option<String>,
    allow_origins: Vec<String>,
    allow_private_network: bool,
    /// `experimental.clash_api.external_ui` directory, mounted under `/ui/`.
    external_ui: Option<String>,
    /// `external_ui_download_url`: where an empty `external_ui` is filled
    /// from (the reference's default is the Yacd-meta bundle).
    external_ui_download_url: Option<String>,
    /// `external_ui_download_detour`: the outbound the fetch dials through.
    #[cfg(not(feature = "forkop-client-lite"))]
    external_ui_download_detour: Option<String>,
}

impl ClashApi {
    /// Parse `experimental.clash_api`; `None` without a listener address.
    pub fn build(root: &Value) -> anyhow::Result<Option<Self>> {
        let Some(clash) = root
            .get("experimental")
            .and_then(|e| e.get("clash_api"))
            .filter(|v| !v.is_null())
        else {
            return Ok(None);
        };
        let obj = clash
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("experimental.clash_api: must be a JSON object"))?;
        let truthy = |k: &str| obj.get(k) == Some(&Value::Bool(true));
        let nonempty = |k: &str| {
            obj.get(k)
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
        };
        if ["store_mode", "store_selected", "store_fakeip"]
            .iter()
            .any(|k| truthy(k))
            || ["cache_file", "cache_id"].iter().any(|k| nonempty(k))
        {
            anyhow::bail!("{DEPRECATED_MSG}");
        }
        let bind = obj
            .get("external_controller")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        if bind.is_empty() {
            return Ok(None);
        }
        let secret = obj
            .get("secret")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let allow_origins = match obj.get("access_control_allow_origin") {
            Some(Value::String(s)) => vec![s.clone()],
            Some(Value::Array(items)) => items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect(),
            _ => Vec::new(),
        };
        // Reference default is `*`. Without a secret that lets any web page
        // the user opens drive the controller (SEC-06), so an unconfigured
        // list stays empty there and only the controller's own host is
        // granted (see `browser_forbidden`).
        let allow_origins = if allow_origins.is_empty() && secret.is_some() {
            vec!["*".to_string()]
        } else {
            allow_origins
        };
        let allow_private_network = obj
            .get("access_control_allow_private_network")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        #[cfg(not(feature = "forkop-client-lite"))]
        let external_ui = obj
            .get("external_ui")
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
            .map(str::to_string);
        #[cfg(not(feature = "forkop-client-lite"))]
        let external_ui_download_url = obj
            .get("external_ui_download_url")
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
            .map(str::to_string);
        #[cfg(not(feature = "forkop-client-lite"))]
        let external_ui_download_detour = obj
            .get("external_ui_download_detour")
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
            .map(str::to_string);
        // Older configs may still specify a dashboard. Lite keeps the API
        // running and ignores these fields.
        #[cfg(feature = "forkop-client-lite")]
        let (external_ui, external_ui_download_url) = (None, None);
        // The directory may not exist yet: the reference creates it and
        // fills it on start (`checkAndDownloadExternalUI`).
        Ok(Some(Self {
            bind,
            secret,
            allow_origins,
            allow_private_network,
            external_ui,
            external_ui_download_url,
            #[cfg(not(feature = "forkop-client-lite"))]
            external_ui_download_detour,
        }))
    }

    /// Bind the controller address and spawn the accept loop.
    pub async fn bind_and_spawn(
        self,
        router: Arc<Router>,
    ) -> anyhow::Result<(SocketAddr, JoinHandle<()>)> {
        let (addr, serve) = self.prepare_listener(router).await?;
        Ok((addr, tokio::spawn(serve)))
    }

    pub(crate) async fn prepare_listener(
        self,
        router: Arc<Router>,
    ) -> anyhow::Result<(
        SocketAddr,
        impl std::future::Future<Output = ()> + Send + 'static,
    )> {
        // reference order: the dashboard is in place before the listener opens
        #[cfg(not(feature = "forkop-client-lite"))]
        self.ensure_external_ui(&router).await;
        let listener = TcpListener::bind(normalize_bind(&self.bind))
            .await
            .with_context(|| "external controller listen error")?;
        let addr = listener.local_addr()?;
        if self.secret.is_none() && !addr.ip().is_loopback() {
            logging::warn(format_args!(
                "clash-api: {addr} has no secret; any host that reaches it controls the proxy"
            ));
        }
        Ok((addr, serve(listener, Arc::new(self), router)))
    }

    /// Reference `checkAndDownloadExternalUI`: create the directory, and when
    /// it is still empty unpack `external_ui_download_url` into it.
    #[cfg(not(feature = "forkop-client-lite"))]
    async fn ensure_external_ui(&self, router: &Arc<Router>) {
        let Some(dir) = self.external_ui.as_deref() else {
            return;
        };
        if let Err(err) = std::fs::create_dir_all(dir) {
            logging::warn(format_args!("external_ui: cannot create {dir}: {err}"));
            return;
        }
        let empty = match std::fs::read_dir(dir) {
            Ok(mut entries) => entries.next().is_none(),
            Err(err) => {
                logging::warn(format_args!("external_ui: cannot read {dir}: {err}"));
                return;
            }
        };
        if !empty {
            return;
        }
        let url = self.external_ui_download_url.clone().unwrap_or_else(|| {
            "https://github.com/MetaCubeX/Yacd-meta/archive/gh-pages.zip".to_string()
        });
        let client = match download_client(self.external_ui_download_detour.as_deref()) {
            Ok(client) => client,
            Err(err) => {
                logging::warn(format_args!("external_ui: {err}"));
                return;
            }
        };
        logging::info(format_args!("downloading external ui from {url}"));
        match client.get(router, &url, &[]).await {
            Ok(response) if response.status == 200 => {
                if let Err(err) = zip::extract(&response.body, std::path::Path::new(dir)) {
                    logging::warn(format_args!("external_ui: {err}"));
                } else {
                    logging::info(format_args!("external_ui: installed into {dir}"));
                }
            }
            Ok(response) => {
                logging::warn(format_args!(
                    "external_ui: downloading {url} failed: HTTP {}",
                    response.status
                ));
            }
            Err(err) => {
                logging::warn(format_args!("external_ui: downloading {url} failed: {err}"));
            }
        }
    }

    /// `Access-Control-Allow-Origin` for this request, if any. `host` is the
    /// request's `Host` header: without a secret a page served from the
    /// controller's own host (LuCI on :80, the dashboard under /ui) is
    /// granted even when the configured list does not name it.
    fn allowed_origin(&self, origin: Option<&str>, host: Option<&str>) -> Option<String> {
        let origin = origin?;
        match self
            .allow_origins
            .iter()
            .find(|o| o.as_str() == "*" || o.as_str() == origin)
        {
            Some(o) if o.as_str() == "*" => Some("*".to_string()),
            Some(_) => Some(origin.to_string()),
            None if self.secret.is_none()
                && host.is_some_and(|host| {
                    origin_host(origin).is_some_and(|o| o == authority_host(host))
                }) =>
            {
                Some(origin.to_string())
            }
            None => None,
        }
    }
}

/// SEC-06: without a secret anything that reaches the listener is trusted,
/// so the browser — the one client a third-party page can steer — is held
/// to the controller's own host. Refused: a `Host` that is not an address
/// or a local name (DNS rebinding), an `Origin` that is neither configured
/// nor the controller's host, and an origin-less cross-site request
/// (`<img>`/no-cors) outside the static dashboard. Non-browser clients
/// (curl from the router, LAN tools) send none of these and are unaffected;
/// with a secret the reference behaviour is kept unchanged.
fn browser_forbidden(
    api: &ClashApi,
    headers: &[(String, String)],
    origin: Option<&str>,
    static_route: bool,
) -> bool {
    if api.secret.is_some() {
        return false;
    }
    let host = header_get(headers, "host");
    if host.is_some_and(|host| !local_host_name(&authority_host(host))) {
        return true;
    }
    match origin {
        Some(origin) => api.allowed_origin(Some(origin), host).is_none(),
        None => {
            !static_route
                && header_get(headers, "sec-fetch-site")
                    .is_some_and(|site| site.eq_ignore_ascii_case("cross-site"))
        }
    }
}

/// Host part of a `Host` header value (`h`, `h:port`, `[v6]:port`),
/// lower-cased, without brackets or one trailing dot.
fn authority_host(authority: &str) -> String {
    let authority = authority.trim();
    let host = if let Some(rest) = authority.strip_prefix('[') {
        rest.split_once(']').map_or(rest, |(h, _)| h)
    } else {
        match authority.rsplit_once(':') {
            Some((h, port)) if !h.contains(':') && port.bytes().all(|b| b.is_ascii_digit()) => h,
            _ => authority,
        }
    };
    let host = host.strip_suffix('.').unwrap_or(host);
    host.to_ascii_lowercase()
}

/// Host of a serialized `Origin` (`scheme://host[:port]`); `None` for
/// `null` and non-HTTP schemes.
fn origin_host(origin: &str) -> Option<String> {
    let rest = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))?;
    let authority = rest.split('/').next().unwrap_or(rest);
    let host = authority_host(authority);
    (!host.is_empty()).then_some(host)
}

/// Names a public DNS rebinding domain cannot take: IP literals,
/// `localhost`, single-label names and the local suffixes routers hand out
/// (`router.lan`, `host.local`, `*.home.arpa`, `*.internal`).
fn local_host_name(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    if host.parse::<std::net::IpAddr>().is_ok() || !host.contains('.') {
        return true;
    }
    [".localhost", ".lan", ".local", ".home.arpa", ".internal"]
        .iter()
        .any(|suffix| host.ends_with(suffix))
}

/// Headers every response carries (reference cors middleware): `Vary: Origin`
/// always, `Access-Control-Allow-Origin` when the request origin is allowed.
fn cors_base(api: &ClashApi, origin: Option<&str>, host: Option<&str>) -> Vec<String> {
    let mut headers = vec!["Vary: Origin".to_string()];
    if let Some(value) = api.allowed_origin(origin, host) {
        headers.push(format!("Access-Control-Allow-Origin: {value}"));
    }
    headers
}

/// Go `net.Listen` accepts bare `:9090`; Rust needs the wildcard host.
fn normalize_bind(addr: &str) -> String {
    if addr.starts_with(':') {
        format!("0.0.0.0{addr}")
    } else {
        addr.to_string()
    }
}

/// The fetch client for the dashboard bundle: `external_ui_download_detour`
/// picks the outbound, everything else is the runtime's own HTTP client.
#[cfg(not(feature = "forkop-client-lite"))]
fn download_client(detour: Option<&str>) -> anyhow::Result<crate::http_client::HttpClient> {
    let Some(detour) = detour else {
        return Ok(crate::http_client::HttpClient::default());
    };
    let mut wrapper = serde_json::Map::new();
    wrapper.insert("detour".into(), Value::String(detour.into()));
    crate::http_client::HttpClient::from_config(
        Some(&Value::Object(wrapper)),
        "experimental.clash_api.external_ui_download_detour",
    )
}

async fn serve(listener: TcpListener, api: Arc<ClashApi>, router: Arc<Router>) {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let api = Arc::clone(&api);
                let router = Arc::clone(&router);
                tokio::spawn(async move {
                    if let Err(e) = handle_conn(stream, &api, &router).await {
                        logging::debug(format_args!("clash-api: connection error: {e}"));
                    }
                });
            }
            // `EMFILE` and friends clear up; returning here would drop the
            // socket and leave the controller dark until a restart.
            Err(e) => crate::inbound::serve_stalled("clash-api accept", &e).await,
        }
    }
}

/// How long a client may take to deliver a request head, including the idle
/// gap before the next request on a kept-alive connection. The reference
/// `http.Server` sets no limit, so a LAN peer that connects and stays silent
/// pins a task and a descriptor for good. Ten seconds is ample for LuCI, curl
/// and dashboards (a common `ReadHeaderTimeout`). Covering the keep-alive gap
/// too keeps idle connections from piling up; HTTP clients reopen a closed
/// idle connection on their own. Responses, WebSocket streams and delay
/// probes are not covered by it.
/// `XRUST_CLASH_API_HEADER_TIMEOUT_MS` overrides it.
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);

fn header_timeout() -> Duration {
    static TIMEOUT: std::sync::OnceLock<Duration> = std::sync::OnceLock::new();
    *TIMEOUT.get_or_init(|| {
        if let Some(val) = crate::env_var("CLASH_API_HEADER_TIMEOUT_MS")
            && let Ok(ms) = val.parse::<u64>()
            && ms > 0
        {
            return Duration::from_millis(ms);
        }
        HEADER_TIMEOUT
    })
}

/// One client connection: the reference `http.Server` keeps it alive, so
/// requests are served until EOF (responses carry `Content-Length`).
async fn handle_conn(
    mut stream: TcpStream,
    api: &ClashApi,
    router: &Arc<Router>,
) -> std::io::Result<()> {
    loop {
        let Ok(head) = tokio::time::timeout(header_timeout(), read_head(&mut stream)).await else {
            return Ok(());
        };
        let Some(head) = head? else {
            return Ok(());
        };
        if !handle_request(&mut stream, api, router, &head).await? {
            return Ok(());
        }
    }
}

/// Result: `false` closes the connection (oversized/short body reads).
async fn handle_request(
    stream: &mut TcpStream,
    api: &ClashApi,
    router: &Arc<Router>,
    head: &[u8],
) -> std::io::Result<bool> {
    let Some((request_line, headers)) = split_head(head) else {
        respond_text(
            stream,
            400,
            "Bad Request",
            "Bad Request\n",
            &[],
            "text/plain; charset=utf-8",
        )
        .await?;
        return Ok(false);
    };
    let mut parts = request_line.split_whitespace();
    let (method, target) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let (raw_path, query) = match target.split_once('?') {
        Some((p, q)) => (p, parse_query(q)),
        None => (target, Vec::new()),
    };
    let path = percent_decode(raw_path);
    let origin = header_get(&headers, "origin").map(str::to_string);
    let host = header_get(&headers, "host");
    let cors = cors_base(api, origin.as_deref(), host);
    let (route, methods) = classify_with_ui(raw_path, api.external_ui.is_some());

    let static_route = match route {
        Route::Root => true,
        #[cfg(not(feature = "forkop-client-lite"))]
        Route::UiRoot | Route::Static(_) => true,
        _ => false,
    };
    if browser_forbidden(api, &headers, origin.as_deref(), static_route) {
        respond_json(
            stream,
            403,
            "Forbidden",
            &json!({"message": "Forbidden"}),
            &[],
        )
        .await?;
        return Ok(true);
    }

    // Reference: the chi `cors.Handler` middleware intercepts preflight
    // requests before authentication and routing.
    if method == "OPTIONS"
        && let Some(acrm) = header_get(&headers, "access-control-request-method")
    {
        let acrh = header_get(&headers, "access-control-request-headers");
        let acpn = header_get(&headers, "access-control-request-private-network");
        preflight(stream, api, origin.as_deref(), host, acrm, acrh, acpn).await?;
        return Ok(true);
    }

    // Unknown paths answer 404 outside the authenticated group (chi layout).
    if matches!(route, Route::Unknown) {
        let mut headers = cors;
        headers.push("X-Content-Type-Options: nosniff".to_string());
        respond_text(
            stream,
            404,
            "Not Found",
            "404 page not found\n",
            &headers,
            "text/plain; charset=utf-8",
        )
        .await?;
        return Ok(true);
    }

    // Direct routes (`/`, `/version`): method mismatch never reaches the
    // group middleware, so 405 comes before auth. Mounted `/proxies`
    // authenticates first (probed against the reference).
    let mounted = matches!(
        route,
        Route::Proxies
            | Route::Proxy(_)
            | Route::Delay(_)
            | Route::GroupDelay(_)
            | Route::Logs
            | Route::Traffic
            | Route::Connections
            | Route::Connection(_)
            | Route::Rules
            | Route::Configs
            | Route::Providers
    );
    if !mounted && !methods.contains(&method) {
        method_not_allowed(stream, methods, method == "OPTIONS", &cors).await?;
        return Ok(true);
    }
    if !authorized(
        api,
        &headers,
        &query,
        header_get(&headers, "upgrade").unwrap_or(""),
    ) {
        respond_json(stream, 401, "Unauthorized", &unauthorized(), &cors).await?;
        return Ok(true);
    }
    if !methods.contains(&method) {
        method_not_allowed(stream, methods, method == "OPTIONS", &cors).await?;
        return Ok(true);
    }

    // The three streaming endpoints upgrade when the client asks; the
    // handshake is validated the way the reference's upgrader does and a
    // rejection is written straight to the wire (Go hijacks first).
    let ws_key = if ws::wants_upgrade(&headers)
        && matches!(route, Route::Logs | Route::Traffic | Route::Connections)
    {
        match ws::validate(&headers) {
            Ok(key) => Some(key),
            Err(rejection) => {
                stream.write_all(rejection.response().as_bytes()).await?;
                return Ok(true);
            }
        }
    } else {
        None
    };

    match route {
        Route::Root => {
            // `hello(redirect)`: with a dashboard configured, a navigation
            // that did not ask for JSON is sent to /ui/
            #[cfg(not(feature = "forkop-client-lite"))]
            if api.external_ui.is_some()
                && header_get(&headers, "content-type") != Some("application/json")
            {
                respond_redirect(stream, 307, "/ui/", &cors).await?;
                return Ok(true);
            }
            respond_json(stream, 200, "OK", &json!({"hello": "clash"}), &cors).await?;
        }
        #[cfg(not(feature = "forkop-client-lite"))]
        Route::UiRoot => {
            respond_redirect(stream, 301, "/ui/", &cors).await?;
        }
        Route::Version => {
            let version = format!("Xrust {}", env!("CARGO_PKG_VERSION"));
            respond_json(
                stream,
                200,
                "OK",
                &json!({"version": version, "premium": true, "meta": true}),
                &cors,
            )
            .await?;
        }
        Route::Proxies => {
            let body = proxies_view(router);
            respond_text(
                stream,
                200,
                "OK",
                &body.to_string(),
                &cors,
                "text/plain; charset=utf-8",
            )
            .await?;
        }
        Route::Proxy(name) => {
            return handle_proxy_route(
                stream, router, method, &name, false, false, &headers, &query, &cors,
            )
            .await;
        }
        Route::Delay(name) => {
            return handle_proxy_route(
                stream, router, method, &name, true, false, &headers, &query, &cors,
            )
            .await;
        }
        Route::GroupDelay(name) => {
            return handle_proxy_route(
                stream, router, method, &name, true, true, &headers, &query, &cors,
            )
            .await;
        }
        Route::Logs => {
            return stream_logs(stream, &query, &cors, ws_key).await;
        }
        Route::Traffic => {
            return stream_traffic(stream, &cors, ws_key).await;
        }
        Route::Connections => {
            return handle_connections(stream, method, &query, &cors, ws_key).await;
        }
        Route::Connection(id) => {
            return handle_connection(stream, method, id, &cors).await;
        }
        Route::Rules => {
            let body = rules_view(router);
            respond_json(stream, 200, "OK", &body, &cors).await?;
        }
        Route::CheckProxy => {
            // Forkop may bind the API to the LAN address. Only the router
            // itself may request its egress IP, even without an API secret.
            let peer = stream.peer_addr()?.ip();
            if (!peer.is_loopback() && peer != stream.local_addr()?.ip()) || origin.is_some() {
                respond_json(stream, 403, "Forbidden", &json!({}), &cors).await?;
            } else {
                let tag = query
                    .iter()
                    .find(|(k, _)| k == "tag")
                    .map(|(_, v)| v.as_str())
                    .unwrap_or("");
                let probe = check_proxy_ip(router, tag, "https://ifconfig.me/ip");
                match tokio::time::timeout(Duration::from_secs(8), probe).await {
                    Ok(Some(ip)) => {
                        respond_text(stream, 200, "OK", &ip.to_string(), &cors, "text/plain")
                            .await?;
                    }
                    _ => respond_json(stream, 502, "Bad Gateway", &json!({}), &cors).await?,
                }
            }
        }
        Route::AppliedConfig => {
            respond_json(stream, 200, "OK", &router.applied_config(), &cors).await?;
        }
        Route::RevalidateConnections => {
            let body = clash_state::close_invalid_routes(router).await;
            respond_json(stream, 200, "OK", &body, &cors).await?;
        }
        Route::Configs => {
            return handle_configs(stream, method, &headers, api, &cors).await;
        }
        Route::Providers => {
            // The reference has no provider runtime either: it answers with an
            // empty map for proxies and an empty list for rules.
            let body = match path.as_str() {
                "/providers/rules" => json!({"providers": []}),
                _ => json!({"providers": {}}),
            };
            respond_json(stream, 200, "OK", &body, &cors).await?;
        }
        #[cfg(not(feature = "forkop-client-lite"))]
        Route::Static(asset) => {
            return serve_static(stream, api, &asset, &cors).await;
        }
        Route::Unknown => unreachable!("unknown route handled above"),
    }
    Ok(true)
}

enum Route {
    Root,
    Version,
    Proxies,
    Proxy(String),
    Delay(String),
    /// `/group/{name}/delay`: every member probed, answered as a map
    GroupDelay(String),
    Logs,
    Traffic,
    Connections,
    Connection(u64),
    Rules,
    Configs,
    AppliedConfig,
    CheckProxy,
    RevalidateConnections,
    Providers,
    /// `/ui`: the permanent redirect to `/ui/`
    #[cfg(not(feature = "forkop-client-lite"))]
    UiRoot,
    /// asset under `/ui/`
    #[cfg(not(feature = "forkop-client-lite"))]
    Static(String),
    Unknown,
}

/// URL → route class + allowed methods (reference chi router layout).
/// Unknown paths become static-asset lookups only when `external_ui` is set.
fn classify_with_ui(path: &str, external_ui: bool) -> (Route, &'static [&'static str]) {
    match path {
        "/" => (Route::Root, GET_ONLY),
        "/version" => (Route::Version, GET_ONLY),
        "/rust-x/check-proxy" => (Route::CheckProxy, &["POST"]),
        "/rust-x/applied-config" => (Route::AppliedConfig, GET_ONLY),
        "/rust-x/revalidate-connections" => (Route::RevalidateConnections, &["POST"]),
        "/proxies" | "/proxies/" => (Route::Proxies, GET_ONLY),
        "/logs" => (Route::Logs, GET_ONLY),
        "/traffic" => (Route::Traffic, GET_ONLY),
        "/connections" => (Route::Connections, GET_DELETE),
        "/rules" => (Route::Rules, GET_ONLY),
        "/configs" => (Route::Configs, GET_PUT_PATCH),
        "/providers/proxies" | "/providers/rules" => (Route::Providers, GET_ONLY),
        p => match p.strip_prefix("/connections/") {
            Some(rest) => {
                let rest = rest.strip_suffix('/').unwrap_or(rest);
                match rest.parse::<u64>() {
                    Ok(id) => (Route::Connection(id), GET_DELETE),
                    Err(_) => (Route::Unknown, GET_DELETE),
                }
            }
            None => match p.strip_prefix("/group/") {
                Some(rest) => classify_group(rest),
                None => match p.strip_prefix("/providers/") {
                    Some(_) => (Route::Providers, GET_ONLY),
                    None => classify_proxies(path, external_ui),
                },
            },
        },
    }
}

fn classify_proxies(path: &str, external_ui: bool) -> (Route, &'static [&'static str]) {
    #[cfg(feature = "forkop-client-lite")]
    let _ = external_ui;
    match path.strip_prefix("/proxies/") {
        Some(rest) => {
            let rest = rest.strip_suffix('/').unwrap_or(rest);
            match rest.rsplit_once('/') {
                Some((base, "delay")) if !base.is_empty() && !base.contains('/') => {
                    (Route::Delay(percent_decode(base)), GET_ONLY)
                }
                Some(_) => (Route::Unknown, GET_ONLY),
                None if !rest.is_empty() => (Route::Proxy(percent_decode(rest)), GET_PUT),
                None => (Route::Unknown, GET_ONLY),
            }
        }
        #[cfg(not(feature = "forkop-client-lite"))]
        None if external_ui => classify_ui(path),
        None => (Route::Unknown, GET_ONLY),
    }
}

/// `/group/{name}/delay`: urltest groups live on their own mount in the
/// reference, and the router UI probes them here rather than under `/proxies`.
fn classify_group(rest: &str) -> (Route, &'static [&'static str]) {
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    match rest.rsplit_once('/') {
        Some((base, "delay")) if !base.is_empty() && !base.contains('/') => {
            (Route::GroupDelay(percent_decode(base)), GET_ONLY)
        }
        _ => (Route::Unknown, GET_ONLY),
    }
}

/// `external_ui` is mounted where the reference mounts it: only under `/ui`,
/// with `/ui` itself redirected to `/ui/`.
#[cfg(not(feature = "forkop-client-lite"))]
fn classify_ui(path: &str) -> (Route, &'static [&'static str]) {
    let decoded = percent_decode(path);
    if decoded.contains("..") {
        return (Route::Unknown, GET_ONLY);
    }
    match decoded.strip_prefix("/ui") {
        Some("") => (Route::UiRoot, GET_ONLY),
        Some(rest) => match rest.strip_prefix('/') {
            Some(asset) => (Route::Static(asset.to_string()), GET_ONLY),
            // `/uixyz` is outside the mount
            None => (Route::Unknown, GET_ONLY),
        },
        None => (Route::Unknown, GET_ONLY),
    }
}

/// A live stream: an HTTP chunked body, or a websocket after the 101. The
/// reference writes the same JSON either way — `wsutil.WriteServerText` on
/// an upgraded connection, the flusher on a plain one.
struct Live<'a> {
    stream: &'a mut TcpStream,
    ws: bool,
}

impl<'a> Live<'a> {
    /// Open the stream: handshake first when the client upgraded, otherwise
    /// the chunked head of a JSON stream.
    async fn open(
        stream: &'a mut TcpStream,
        cors: &[String],
        ws_key: Option<String>,
    ) -> std::io::Result<Live<'a>> {
        if let Some(key) = ws_key {
            ws::accept(stream, &key).await?;
            return Ok(Live { stream, ws: true });
        }
        let mut headers = cors.to_vec();
        headers.push("Content-Type: application/json".to_string());
        send_chunked_head(stream, &headers).await?;
        Ok(Live { stream, ws: false })
    }

    async fn send(&mut self, body: &str) -> std::io::Result<()> {
        if self.ws {
            ws::write_text(self.stream, body.as_bytes()).await
        } else {
            write_chunk(self.stream, body).await
        }
    }
}

/// `GET /logs`: replay the ring buffer, then stream live lines.
async fn stream_logs(
    stream: &mut TcpStream,
    query: &[(String, String)],
    cors: &[String],
    ws_key: Option<String>,
) -> std::io::Result<bool> {
    let level_raw = query
        .iter()
        .find(|(k, _)| k == "level")
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    let level = if level_raw.is_empty() {
        logging::Level::Trace
    } else {
        match logging::Level::parse(level_raw) {
            Some(level) => level,
            None => {
                respond_json(stream, 400, "Bad Request", &bad_request(), cors).await?;
                return Ok(true);
            }
        }
    };
    let (id, mut live) = logging::subscribe();
    // every exit path — a failed upgrade, a broken socket — must drop the id,
    // or the subscriber (and its buffer) stays registered forever
    struct UnsubscribeOnDrop(u64);
    impl Drop for UnsubscribeOnDrop {
        fn drop(&mut self) {
            logging::unsubscribe(self.0);
        }
    }
    let _sub = UnsubscribeOnDrop(id);
    // the reference validates `level` before it upgrades: a bad level is a
    // plain 400, never a 101 followed by nothing
    let mut out = Live::open(stream, cors, ws_key).await?;
    for line in logging::recent(level) {
        out.send(&log_entry(level_raw, level, &line)).await?;
    }
    while let Some((entry_level, line)) = live.recv().await {
        if entry_level >= level {
            out.send(&log_entry(level_raw, level, &line)).await?;
        }
    }
    Ok(false)
}

fn log_entry(requested: &str, level: logging::Level, message: &str) -> String {
    let name = if requested.is_empty() {
        level.level_name()
    } else {
        requested
    };
    json!({"type": name, "payload": message}).to_string()
}

/// `GET /traffic`: one JSON object per second with bytes per elapsed second.
async fn stream_traffic(
    stream: &mut TcpStream,
    cors: &[String],
    ws_key: Option<String>,
) -> std::io::Result<bool> {
    let mut out = Live::open(stream, cors, ws_key).await?;
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    ticker.tick().await;
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let (mut prev_up, mut prev_down) = clash_state::traffic_totals();
    let mut previous = tokio::time::Instant::now();
    loop {
        ticker.tick().await;
        let now = tokio::time::Instant::now();
        let (up, down) = clash_state::traffic_totals();
        let elapsed = now.duration_since(previous);
        let rate_up = traffic_rate(up, prev_up, elapsed);
        let rate_down = traffic_rate(down, prev_down, elapsed);
        previous = now;
        prev_up = up;
        prev_down = down;
        out.send(&json!({"up": rate_up, "down": rate_down}).to_string())
            .await?;
    }
}

fn traffic_rate(current: u64, previous: u64, elapsed: Duration) -> u64 {
    let nanos = elapsed.as_nanos();
    if nanos == 0 {
        return 0;
    }
    ((u128::from(current.saturating_sub(previous)) * 1_000_000_000 / nanos)
        .min(u128::from(u64::MAX))) as u64
}

fn process_rss_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: sysconf reads a process-wide system constant.
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if page_size <= 0 {
            return 0;
        }
        std::fs::read_to_string("/proc/self/statm")
            .ok()
            .and_then(|raw| raw.split_whitespace().nth(1)?.parse::<u64>().ok())
            .unwrap_or(0)
            .saturating_mul(page_size as u64)
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// The `/connections` snapshot: totals, memory and one entry per live conn.
fn connections_snapshot() -> Value {
    let (views, up, down) = clash_state::snapshot();
    let mut body = json!({
        "downloadTotal": down,
        "uploadTotal": up,
        "connections": null,
        "memory": process_rss_bytes(),
    });
    body["connections"] = Value::Array(
        views
            .into_iter()
            .map(|view| connection_json(&view))
            .collect(),
    );
    body
}

/// `?interval=` for the websocket stream, in milliseconds (reference default
/// 1000). The reference rejects a non-integer after it has already hijacked
/// the connection, so the client never sees that 400 — we fall back instead.
fn connections_interval(query: &[(String, String)]) -> Duration {
    let raw = query
        .iter()
        .find(|(k, _)| k == "interval")
        .map(|(_, v)| v.as_str());
    match raw.and_then(|raw| raw.parse::<u64>().ok()) {
        // `time.NewTicker(0)` panics in the reference; 1ms is the same intent
        Some(0) => Duration::from_millis(1),
        Some(ms) => Duration::from_millis(ms),
        None => Duration::from_secs(1),
    }
}

/// `GET /connections` / `DELETE /connections`.
async fn handle_connections(
    stream: &mut TcpStream,
    method: &str,
    query: &[(String, String)],
    cors: &[String],
    ws_key: Option<String>,
) -> std::io::Result<bool> {
    match method {
        "GET" => match ws_key {
            Some(key) => {
                ws::accept(stream, &key).await?;
                let mut ticker = tokio::time::interval(connections_interval(query));
                loop {
                    ticker.tick().await;
                    ws::write_text(stream, connections_snapshot().to_string().as_bytes()).await?;
                }
            }
            None => {
                respond_json(stream, 200, "OK", &connections_snapshot(), cors).await?;
            }
        },
        _ => {
            let closed = clash_state::close_all();
            logging::info(format_args!("clash-api: closed {closed} connections"));
            respond_no_content(stream, cors).await?;
        }
    }
    Ok(true)
}

/// `GET|DELETE /connections/{id}`.
async fn handle_connection(
    stream: &mut TcpStream,
    method: &str,
    id: u64,
    cors: &[String],
) -> std::io::Result<bool> {
    match method {
        "GET" => match clash_state::connection(id) {
            Some(view) => {
                let body = connection_json(&view);
                respond_json(stream, 200, "OK", &body, cors).await?;
            }
            None => {
                respond_json(stream, 404, "Not Found", &not_found(), cors).await?;
            }
        },
        _ => {
            if clash_state::close(id) {
                respond_no_content(stream, cors).await?;
            } else {
                respond_json(stream, 404, "Not Found", &not_found(), cors).await?;
            }
        }
    }
    Ok(true)
}

fn connection_json(view: &clash_state::ConnView) -> Value {
    let (source_ip, source_port) = split_host_port(&view.meta.source);
    let (dest_ip, dest_port) = split_host_port(&view.meta.destination);
    json!({
        "id": view.id,
        "metadata": {
            "network": view.meta.network,
            "type": "Clash",
            "sourceIP": source_ip,
            "sourcePort": source_port,
            "host": view.meta.host,
            "destinationIP": dest_ip,
            "destinationPort": dest_port,
            "chains": view.meta.chains,
        },
        "upload": view.upload,
        "download": view.download,
        "start": rfc3339_utc(view.start.elapsed()),
        "chains": &view.meta.chains,
        "rule": view.meta.rule,
        "rulePayload": view.meta.rule_payload,
    })
}

fn split_host_port(value: &str) -> (String, String) {
    match value.rsplit_once(':') {
        Some((host, port)) => (host.trim_matches(['[', ']']).to_string(), port.to_string()),
        None => (value.to_string(), String::new()),
    }
}

/// Clash `start` field: RFC3339 UTC, derived from the elapsed age.
fn rfc3339_utc(elapsed: Duration) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let (year, month, day, hour, minute, second) = civil_from_epoch(now - elapsed.as_secs());
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Clash `DelayHistory.time`: RFC3339 UTC with nanoseconds, trailing
/// zeros trimmed (`time.RFC3339Nano`).
pub(crate) fn history_timestamp() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let (year, month, day, hour, minute, second) = civil_from_epoch(now.as_secs());
    let mut out = format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}");
    let nanos = now.subsec_nanos();
    if nanos != 0 {
        let frac: String = format!("{nanos:09}").trim_end_matches('0').to_string();
        out.push('.');
        out.push_str(&frac);
    }
    out.push('Z');
    out
}

/// Howard Hinnant's civil_from_days plus the time of day.
fn civil_from_epoch(secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (
        y,
        m as u32,
        d as u32,
        (rem / 3_600) as u32,
        ((rem % 3_600) / 60) as u32,
        (rem % 60) as u32,
    )
}

/// `GET /rules`: reference shape — `{type, payload, proxy}` per rule, where
/// payload is the sing-box item description (`rule.String()`).
fn rules_view(router: &Router) -> Value {
    let rules: Vec<Value> = router
        .clash_rules()
        .into_iter()
        .map(|(kind, payload, proxy)| json!({"type": kind, "payload": payload, "proxy": proxy}))
        .collect();
    json!({ "rules": rules })
}

/// `GET /configs` and `PATCH /configs {"log-level": "debug"}`.
async fn handle_configs(
    stream: &mut TcpStream,
    method: &str,
    headers: &[(String, String)],
    api: &ClashApi,
    cors: &[String],
) -> std::io::Result<bool> {
    match method {
        "GET" => {
            let body = json!({
                "port": 0,
                "socks-port": 0,
                "redir-port": 0,
                "tproxy-port": 0,
                "mixed-port": 0,
                "mode": crate::clash_mode::get(),
                "log-level": logging::level().map(logging::Level::level_name),
                "ipv6": false,
                "allow-lan": false,
                "external-controller": api.bind,
                "external-ui": api.external_ui,
                "external-ui-download-url": api.external_ui_download_url,
            });
            respond_json(stream, 200, "OK", &body, cors).await?;
        }
        "PATCH" => {
            let len: usize = header_get(headers, "content-length")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            if len > MAX_BODY {
                respond_json(stream, 400, "Bad Request", &bad_request(), cors).await?;
                return Ok(false);
            }
            let mut body = vec![0u8; len];
            if len > 0 && stream.read_exact(&mut body).await.is_err() {
                return Ok(false);
            }
            let Ok(value) = serde_json::from_slice::<Value>(&body) else {
                respond_json(stream, 400, "Bad Request", &bad_request(), cors).await?;
                return Ok(true);
            };
            let requested = value
                .get("log-level")
                .and_then(Value::as_str)
                .map(str::to_string);
            if let Some(level) = &requested
                && !logging::set_level(level)
            {
                respond_json(
                    stream,
                    400,
                    "Bad Request",
                    &json!({"message": "invalid log level"}),
                    cors,
                )
                .await?;
                return Ok(true);
            }
            if let Some(level) = &requested {
                logging::info(format_args!("clash-api: log level set to {level}"));
            }
            // the reference also takes the clash mode here
            if let Some(mode) = value.get("mode").and_then(Value::as_str) {
                if !crate::clash_mode::set(mode) {
                    respond_json(
                        stream,
                        400,
                        "Bad Request",
                        &json!({"message": "invalid mode"}),
                        cors,
                    )
                    .await?;
                    return Ok(true);
                }
                logging::info(format_args!("clash-api: mode set to {mode}"));
            }
            if requested.is_none() && value.get("mode").is_none() {
                respond_json(stream, 400, "Bad Request", &bad_request(), cors).await?;
                return Ok(true);
            }
            respond_no_content(stream, cors).await?;
        }
        // The reference answers a config upload with 204 and changes nothing:
        // it has no reload path either.
        _ => respond_no_content(stream, cors).await?,
    }
    Ok(true)
}

/// `external_ui` static files, mounted under `/ui/` the way the reference
/// mounts `http.FileServer`: a missing asset is a 404, there is no
/// single-page fallback to paper over it.
#[cfg(not(feature = "forkop-client-lite"))]
async fn serve_static(
    stream: &mut TcpStream,
    api: &ClashApi,
    asset: &str,
    cors: &[String],
) -> std::io::Result<bool> {
    let mut path = match api.external_ui.as_deref() {
        Some(dir) => std::path::PathBuf::from(dir),
        None => {
            respond_text(
                stream,
                404,
                "Not Found",
                "404 page not found\n",
                cors,
                "text/plain; charset=utf-8",
            )
            .await?;
            return Ok(true);
        }
    };
    for part in asset
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
    {
        if part == ".." {
            respond_text(
                stream,
                404,
                "Not Found",
                "404 page not found\n",
                cors,
                "text/plain; charset=utf-8",
            )
            .await?;
            return Ok(true);
        }
        path.push(part);
    }
    // a directory answers with its index.html, `/ui/` included
    if path.is_dir() {
        path.push("index.html");
    }
    let body = match std::fs::read(&path) {
        Ok(body) => body,
        Err(_) => {
            respond_text(
                stream,
                404,
                "Not Found",
                "404 page not found\n",
                cors,
                "text/plain; charset=utf-8",
            )
            .await?;
            return Ok(true);
        }
    };
    let mime = mime_for(&path);
    let mut headers = cors.to_vec();
    headers.push(format!("Content-Type: {mime}"));
    // `http.FileServer` always states a length, which is also what keeps the
    // connection reusable instead of read-until-close
    send(stream, 200, "OK", None, &headers, &body, true).await?;
    Ok(true)
}

#[cfg(not(feature = "forkop-client-lite"))]
fn mime_for(path: &std::path::Path) -> &'static str {
    match path.extension().and_then(|ext| ext.to_str()) {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") => "application/json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        _ => "application/octet-stream",
    }
}

/// Chunked response head (Go's flusher-based handlers).
async fn send_chunked_head(stream: &mut TcpStream, headers: &[String]) -> std::io::Result<()> {
    let mut head = String::from("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n");
    for header in headers {
        head.push_str(header);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await
}

async fn write_chunk(stream: &mut TcpStream, body: &str) -> std::io::Result<()> {
    stream
        .write_all(format!("{:x}\r\n{body}\r\n", body.len()).as_bytes())
        .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_proxy_route(
    stream: &mut TcpStream,
    router: &Arc<Router>,
    method: &str,
    name: &str,
    delay: bool,
    group: bool,
    headers: &[(String, String)],
    query: &[(String, String)],
    cors: &[String],
) -> std::io::Result<bool> {
    let generation = delay.then(|| router.generation());
    let inner = generation.as_ref().map_or_else(
        || router.inner(),
        |generation| Arc::clone(generation.inner()),
    );
    let Some(index) = inner.index_of(name) else {
        respond_json(stream, 404, "Not Found", &not_found(), cors).await?;
        return Ok(true);
    };
    let query_get = |field: &str| -> String {
        query
            .iter()
            .find(|(k, _)| k == field)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    match (method, delay) {
        ("GET", false) => {
            // Reference writes the proxy info via `w.Write` — Go sniffs the
            // JSON body as `text/plain`.
            let info = proxy_info_outbound(&inner, index, &inner.outbounds[index], name);
            respond_text(
                stream,
                200,
                "OK",
                &info.to_string(),
                cors,
                "text/plain; charset=utf-8",
            )
            .await?;
            Ok(true)
        }
        ("PUT", false) => {
            let len: usize = header_get(headers, "content-length")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            if len > MAX_BODY {
                respond_json(stream, 400, "Bad Request", &bad_request(), cors).await?;
                return Ok(false);
            }
            let mut body = vec![0u8; len];
            if len > 0 && stream.read_exact(&mut body).await.is_err() {
                return Ok(false);
            }
            let Ok(value) = serde_json::from_slice::<Value>(&body) else {
                respond_json(stream, 400, "Bad Request", &bad_request(), cors).await?;
                return Ok(true);
            };
            let Some(obj) = value.as_object() else {
                respond_json(stream, 400, "Bad Request", &bad_request(), cors).await?;
                return Ok(true);
            };
            let member = match obj.get("name") {
                Some(Value::String(s)) => s.clone(),
                Some(_) => {
                    respond_json(stream, 400, "Bad Request", &bad_request(), cors).await?;
                    return Ok(true);
                }
                None => String::new(),
            };
            match router.select_member(name, &member) {
                Ok(_) => {
                    // 204: no Content-Type and no Content-Length (Go behaviour).
                    respond_no_content(stream, cors).await?;
                }
                Err(SelectError::NotSelector) => {
                    respond_json(
                        stream,
                        400,
                        "Bad Request",
                        &json!({"message": "Must be a Selector"}),
                        cors,
                    )
                    .await?;
                }
                Err(_) => {
                    respond_json(
                        stream,
                        400,
                        "Bad Request",
                        &json!({"message": "Selector update error: not found"}),
                        cors,
                    )
                    .await?;
                }
            }
            Ok(true)
        }
        ("GET", true) => {
            // Reference `getGroupDelay`: `/group` serves groups only.
            if group
                && !matches!(
                    inner.outbounds[index],
                    Outbound::Selector(_) | Outbound::Urltest(_) | Outbound::XrayBalancer(_)
                )
            {
                respond_json(stream, 404, "Not Found", &not_found(), cors).await?;
                return Ok(true);
            }
            let timeout_text = query_get("timeout");
            let Ok(timeout) = timeout_text.parse::<u16>() else {
                respond_json(stream, 400, "Bad Request", &bad_request(), cors).await?;
                return Ok(true);
            };
            let mut url = query_get("url");
            if url.is_empty() {
                url = DEFAULT_DELAY_URL.to_string();
            }
            let probe = router.probe_snapshot(generation.expect("delay routing generation"));
            delay_test(stream, router, probe, index, &url, timeout, group, cors).await?;
            Ok(true)
        }
        _ => {
            method_not_allowed(stream, GET_ONLY, method == "OPTIONS", cors).await?;
            Ok(true)
        }
    }
}

/// `GET /proxies` — GLOBAL plus one entry per outbound (reference layout).
fn proxies_view(router: &Router) -> Value {
    let inner = router.inner();
    let entries: Vec<(usize, String, &Outbound)> = inner
        .outbound_table()
        .map(|(i, tag, outbound)| (i, tag.to_string(), outbound))
        .collect();
    let all: Vec<String> = entries
        .iter()
        .filter(|(_, _, outbound)| !matches!(outbound, Outbound::Direct(_) | Outbound::Block(_)))
        .map(|(_, tag, _)| tag.clone())
        .collect();
    // Reference keeps config order and omits direct/reject.
    let default_tag = inner.default_tag();

    let mut proxies = serde_json::Map::new();
    proxies.insert(
        "GLOBAL".to_string(),
        json!({
            "type": "Fallback",
            "name": "GLOBAL",
            "udp": true,
            "history": [],
            "all": all,
            "now": default_tag,
        }),
    );
    for (i, tag, outbound) in entries {
        let key = if tag.is_empty() {
            i.to_string()
        } else {
            tag.clone()
        };
        proxies.insert(key, proxy_info_outbound(&inner, i, outbound, &tag));
    }
    json!({"proxies": Value::Object(proxies)})
}

fn proxy_info_outbound(
    inner: &crate::route::RouterInner,
    index: usize,
    outbound: &Outbound,
    tag: &str,
) -> Value {
    let mut info = serde_json::Map::new();
    info.insert("type".into(), json!(clash_type_name(outbound)));
    info.insert("name".into(), json!(tag));
    info.insert("udp".into(), json!(udp_capable(outbound)));
    let history = match inner.delay_history(index) {
        Some((time, delay)) => json!([{ "time": time, "delay": delay }]),
        None => json!([]),
    };
    info.insert("history".into(), history);
    match outbound {
        Outbound::Selector(selector) => {
            info.insert("now".into(), json!(selector.now()));
            info.insert("all".into(), json!(selector.all()));
        }
        Outbound::Urltest(urltest) => {
            info.insert("now".into(), json!(urltest.now()));
            info.insert("all".into(), json!(urltest.all()));
        }
        Outbound::XrayBalancer(group) => {
            let selected = group.now().map_or("", |index| inner.tag_of(index));
            info.insert("now".into(), json!(selected));
            info.insert("all".into(), json!(group.all()));
            let status = match group.status(inner) {
                BalancerStatus::Available => "available",
                BalancerStatus::Unverified => "unverified",
                BalancerStatus::Unavailable => "unavailable",
                BalancerStatus::Fallback(index) => match inner.outbounds.get(index) {
                    Some(Outbound::Direct(_)) => "direct",
                    Some(Outbound::Block(_)) => "blocked",
                    Some(_) => "fallback",
                    None => "unavailable",
                },
            };
            info.insert("balancerStatus".into(), json!(status));
        }
        _ => {}
    }
    Value::Object(info)
}

/// Clash display names (`constant.ProxyDisplayName`), plus our own types.
fn clash_type_name(outbound: &Outbound) -> &'static str {
    match outbound {
        Outbound::Direct(_) => "Direct",
        // Reference maps TypeBlock to its clash display name "Reject".
        Outbound::Block(_) => "Reject",
        Outbound::Http(_) => "HTTP",
        Outbound::Socks5(_) => "Socks5",
        Outbound::Vless(_) => "VLESS",
        Outbound::Trojan(_) => "Trojan",
        Outbound::Hysteria2(_) => "Hysteria2",
        #[cfg(not(feature = "forkop-client-lite"))]
        Outbound::Masque(_) => "MASQUE",
        Outbound::WireGuard(_) => "WireGuard",
        Outbound::Urltest(_) => "URLTest",
        Outbound::XrayBalancer(_) => "LoadBalance",
        Outbound::Selector(_) => "Selector",
        #[cfg(not(feature = "forkop-client-lite"))]
        Outbound::Tailscale(_) => "Tailscale",
    }
}

fn udp_capable(outbound: &Outbound) -> bool {
    // Reference `SupportsUDP`: the HTTP client is the only one without it
    // (SOCKS dials UDP via associate).
    !matches!(outbound, Outbound::Http(_))
}

/// Priority consumes the same GET/2xx health criterion as URLTest.
/// For HTTPS, measure the request after the complete TLS handshake;
/// connection establishment still counts against the overall timeout.
///
/// `group` (`/group/{name}/delay`) answers like the reference `getGroupDelay`:
/// `200` with `{member: delay}` for the members that answered in time (a
/// nested group reports the delay of its selected member), never `{"delay"}`.
#[allow(clippy::too_many_arguments)]
async fn delay_test(
    stream: &mut TcpStream,
    router: &Arc<Router>,
    probe_router: Arc<Router>,
    index: usize,
    url: &str,
    timeout: u16,
    group: bool,
    cors: &[String],
) -> std::io::Result<()> {
    let deadline = Duration::from_millis(u64::from(timeout));
    crate::logging::debug(format_args!("delay[{index}]: start probing"));
    let inner = probe_router.inner();
    fn visit(
        inner: &crate::route::RouterInner,
        index: usize,
        list_xray_members: bool,
        seen: &mut std::collections::HashSet<usize>,
        order: &mut Vec<usize>,
    ) {
        if !seen.insert(index) {
            return;
        }
        let members: &[String] = match &inner.outbounds[index] {
            Outbound::Selector(group) => group.all(),
            Outbound::Urltest(group) => group.all(),
            Outbound::XrayBalancer(group) if list_xray_members => group.all(),
            _ => &[],
        };
        for tag in members {
            if let Some(child) = inner.index_of(tag) {
                visit(inner, child, false, seen, order);
            }
        }
        if !list_xray_members {
            order.push(index);
        }
    }
    let mut order = Vec::new();
    // A native balancer is dialled as a single outbound, including when a
    // parent group lists it as a member. Only /group on that balancer asks
    // for a separate measurement of each of its configured members.
    visit(
        &inner,
        index,
        group && matches!(inner.outbounds[index], Outbound::XrayBalancer(_)),
        &mut std::collections::HashSet::new(),
        &mut order,
    );
    enum Outcome {
        Delay(u16),
        /// the probe said why, where it got far enough to know
        Failed(Option<ProbeFail>),
        /// `/group`: member → delay
        Members(Value),
        Timeout,
    }
    let test = async {
        let expires = tokio::time::Instant::now() + deadline;
        let sem = Arc::new(tokio::sync::Semaphore::new(8));
        let mut tasks = tokio::task::JoinSet::new();
        for &leaf in &order {
            if matches!(
                inner.outbounds[leaf],
                Outbound::Selector(_) | Outbound::Urltest(_)
            ) {
                continue;
            }
            let router = Arc::clone(&probe_router);
            let url = url.to_string();
            let sem = sem.clone();
            tasks.spawn(async move {
                let probe = async {
                    let _permit = sem.acquire().await.map_err(|_| ProbeFail::Closed)?;
                    probe_delay(&router, leaf, &url).await
                };
                let result = tokio::time::timeout_at(expires, probe).await;
                let timed_out = result.is_err();
                let (ms, fail) = match result {
                    Ok(Ok(ms)) if ms > 0 => (Some(ms), None),
                    Ok(Ok(_)) => (None, None),
                    Ok(Err(fail)) => (None, Some(fail)),
                    Err(_) => (None, None),
                };
                (leaf, ms, timed_out, fail)
            });
        }
        let mut results = std::collections::HashMap::new();
        let mut fails: std::collections::HashMap<usize, ProbeFail> =
            std::collections::HashMap::new();
        let mut timed_out = false;
        while let Some(task) = tasks.join_next().await {
            if let Ok((leaf, ms, timeout, fail)) = task {
                timed_out |= timeout;
                results.insert(leaf, ms);
                if let Some(fail) = fail {
                    fails.insert(leaf, fail);
                }
            }
        }
        if !Arc::ptr_eq(&inner, &router.inner()) {
            return Outcome::Timeout;
        }
        for &node in &order {
            // a group answers with its selected member, and so does the
            // member's reason for having no answer
            let source = match &inner.outbounds[node] {
                // Manual probes may use an unrelated URL. Only the group's
                // own health checks are allowed to change traffic selection.
                Outbound::Urltest(group) => inner.index_of(group.now()),
                Outbound::Selector(group) => inner.index_of(group.now()),
                _ => Some(node),
            };
            let ms = source.and_then(|from| results.get(&from).copied().flatten());
            if ms.is_none()
                && let Some(fail) = source.and_then(|from| fails.get(&from).cloned())
            {
                fails.insert(node, fail);
            }
            results.insert(node, ms);
            // Group history follows the selected leaf. Never write through
            // a group (which may have switched) or a native balancer preview.
            if source != Some(node) || matches!(inner.outbounds[node], Outbound::XrayBalancer(_)) {
                continue;
            }
            if let Some(ms) = ms {
                inner.record_delay(node, ms.into());
            } else {
                inner.clear_delay(node);
            }
        }
        if group {
            let members: &[String] = match &inner.outbounds[index] {
                Outbound::Selector(members) => members.all(),
                Outbound::Urltest(members) => members.all(),
                Outbound::XrayBalancer(members) => members.all(),
                _ => &[],
            };
            let map: serde_json::Map<String, Value> = members
                .iter()
                .filter_map(|tag| {
                    let ms = results.get(&inner.index_of(tag)?).copied().flatten()?;
                    Some((tag.clone(), json!(ms)))
                })
                .collect();
            return Outcome::Members(Value::Object(map));
        }
        match results.get(&index).copied().flatten().filter(|ms| *ms > 0) {
            Some(ms) => Outcome::Delay(ms),
            None if timed_out => Outcome::Timeout,
            None => Outcome::Failed(fails.remove(&index)),
        }
    };
    match test.await {
        Outcome::Members(map) => respond_json(stream, 200, "OK", &map, cors).await,
        Outcome::Timeout => {
            respond_json(stream, 504, "Gateway Timeout", &timeout_err(), cors).await
        }
        Outcome::Failed(fail) => {
            respond_json(
                stream,
                503,
                "Service Unavailable",
                &delay_err(fail.as_ref()),
                cors,
            )
            .await
        }
        Outcome::Delay(delay) => {
            respond_json(stream, 200, "OK", &json!({"delay": delay}), cors).await
        }
    }
}

/// Snapshot the active group member once. Never redial the group or the
/// default route if that member fails, even during a concurrent reload.
async fn check_proxy_ip(router: &Router, tag: &str, url: &str) -> Option<std::net::IpAddr> {
    if tag.is_empty() {
        return None;
    }
    let generation = router.generation();
    let inner = generation.inner();
    let mut index = inner.index_of(tag)?;
    for _ in 0..inner.outbounds.len() {
        index = match inner.outbounds.get(index)? {
            Outbound::Selector(group) => inner.index_of(group.now())?,
            Outbound::Urltest(group) => inner.index_of(group.now())?,
            Outbound::Block(_) | Outbound::XrayBalancer(_) => return None,
            leaf => {
                let client = crate::http_client::HttpClient::default();
                let url = crate::http_client::Url::parse(url).ok()?;
                let target = crate::route::Target::Domain(url.host.clone(), url.port);
                let conn: crate::inbound::AnyStream = match leaf {
                    Outbound::Direct(direct) => {
                        // Only Linux enforces SO_BINDTODEVICE. An inherited WAN
                        // default must never turn plain Direct into a proxy.
                        let iface = direct.dial.bind_interface.as_deref()?;
                        if !cfg!(target_os = "linux")
                            || !direct.explicit_interface
                            || iface.is_empty()
                            || iface.len() >= 16
                            || iface.contains('\0')
                        {
                            return None;
                        }
                        let mut bound = direct.clone();
                        bound.dial.bind_loopback = true;
                        Box::new(generation.scope(bound.connect(&target)).await.ok()?)
                    }
                    _ => generation
                        .scope(router.connect_index(index, &target))
                        .await
                        .ok()?
                        .into_plain()
                        .ok()?,
                };
                // Single request only. Do not follow redirects or accept an HTML body.
                let response = generation
                    .scope(client.request_on(router, &url, conn, &[], false, 128))
                    .await
                    .ok()?;
                if response.status != 200 {
                    return None;
                }
                return std::str::from_utf8(&response.body)
                    .ok()?
                    .trim()
                    .parse()
                    .ok();
            }
        };
    }
    None
}

/// Why a delay probe came back without a number.
///
/// The reference answers the probe with its own error, and one message for
/// every outcome costs the operator the difference that matters: a node that
/// is down, a line that blocks the handshake, and a peer that answers with
/// nonsense all look the same from the UI otherwise.
#[derive(Clone)]
enum ProbeFail {
    Url,
    Dial(String),
    Tls(String),
    Write(String),
    Closed,
    Read(String),
    Status(String),
    TooSlow,
}

impl ProbeFail {
    fn message(&self) -> String {
        match self {
            Self::Url => "the probe url is not http or https".into(),
            Self::Dial(e) => format!("could not connect: {e}"),
            Self::Tls(e) => format!("TLS handshake failed: {e}"),
            Self::Write(e) => format!("could not send the request: {e}"),
            Self::Closed => "the peer closed before answering".into(),
            Self::Read(e) => format!("the connection broke while reading: {e}"),
            Self::Status(message) => message.clone(),
            Self::TooSlow => "the answer took longer than a delay can report".into(),
        }
    }
}

async fn probe_delay(router: &Router, index: usize, url: &str) -> Result<u16, ProbeFail> {
    let core_config::probe_url::ProbeUrl {
        tls,
        host,
        port,
        authority,
        path,
    } = core_config::probe_url::ProbeUrl::parse(url).ok_or(ProbeFail::Url)?;
    let target = Target::Domain(host.clone(), port);
    let mut start = Instant::now();
    let dialled = MANUAL_PROBE
        .scope((), router.connect_index(index, &target))
        .await;
    let conn = match dialled {
        Ok(crate::inbound::Conn::Plain(conn)) => conn,
        Err(e) => {
            crate::logging::debug(format_args!("delay[{index}]: dial {host}:{port}: {e}"));
            return Err(ProbeFail::Dial(e.to_string()));
        }
    };
    let dial_ms = start.elapsed();
    let mut stream: crate::inbound::AnyStream = if tls {
        match tls_client::wrap_probe(conn, &host, &router.inner().probe_tls).await {
            Ok(s) => s,
            Err(e) => {
                crate::logging::debug(format_args!("delay[{index}]: tls {host}: {e}"));
                return Err(ProbeFail::Tls(e.to_string()));
            }
        }
    } else {
        conn
    };
    if tls {
        start = Instant::now();
    }
    let request = format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| ProbeFail::Write(e.to_string()))?;
    stream
        .flush()
        .await
        .map_err(|e| ProbeFail::Write(e.to_string()))?;
    let code = crate::outbound::urltest::read_probe_status(&mut stream)
        .await
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::UnexpectedEof => ProbeFail::Closed,
            std::io::ErrorKind::InvalidData => ProbeFail::Status("invalid HTTP response".into()),
            _ => ProbeFail::Read(error.to_string()),
        })?;
    crate::logging::debug(format_args!(
        "delay[{index}]: dial {}ms status {code}",
        dial_ms.as_millis()
    ));
    if !(200..300).contains(&code) {
        return Err(ProbeFail::Status(format!("HTTP {code}")));
    }
    delay_ms(start.elapsed())
}

/// The delay a probe reports for an answer that took `elapsed`.
///
/// Floored at one millisecond: a probe that was answered is a success even
/// when the answer came back inside a millisecond, while zero is what the
/// delay store and this endpoint mean by "nothing measured". A near target
/// used to round to zero and be reported as a failure with no reason to give.
fn delay_ms(elapsed: Duration) -> Result<u16, ProbeFail> {
    u16::try_from(elapsed.as_millis())
        .map(|ms| ms.max(1))
        .map_err(|_| ProbeFail::TooSlow)
}

fn header_get<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Reference `authentication` middleware: `Bearer <secret>` header, or a
/// non-empty `?token=` on websocket upgrades only.
fn authorized(
    api: &ClashApi,
    headers: &[(String, String)],
    query: &[(String, String)],
    upgrade: &str,
) -> bool {
    let Some(secret) = &api.secret else {
        return true;
    };
    if upgrade.eq_ignore_ascii_case("websocket")
        && let Some(token) = query
            .iter()
            .find(|(k, v)| k == "token" && !v.is_empty())
            .map(|(_, v)| v)
    {
        return token == secret;
    }
    match header_get(headers, "authorization").and_then(|v| v.split_once(' ')) {
        Some(("Bearer", token)) => token == secret,
        _ => false,
    }
}

/// Preflight interception (reference `cors.Handler`): 200 with CORS headers
/// only when origin, method and every requested header are allowed —
/// otherwise a bare 200 with `Vary` only.
async fn preflight(
    stream: &mut TcpStream,
    api: &ClashApi,
    origin: Option<&str>,
    host: Option<&str>,
    acrm: &str,
    acrh: Option<&str>,
    acpn: Option<&str>,
) -> std::io::Result<()> {
    let mut headers = vec![
        "Vary: Origin".to_string(),
        "Vary: Access-Control-Request-Method".to_string(),
        "Vary: Access-Control-Request-Headers".to_string(),
    ];
    let requested = acrh.filter(|v| !v.is_empty());
    let headers_ok = requested.is_none_or(|list| {
        list.split(',')
            .map(str::trim)
            .all(is_allowed_preflight_header)
    });
    if api.allowed_origin(origin, host).is_some() && PREFLIGHT_METHODS.contains(&acrm) && headers_ok
    {
        if let Some(value) = api.allowed_origin(origin, host) {
            headers.push(format!("Access-Control-Allow-Origin: {value}"));
        }
        if let Some(list) = requested {
            let names: Vec<String> = list
                .split(',')
                .map(|h| canonical_header_name(h.trim()))
                .collect();
            headers.push(format!(
                "Access-Control-Allow-Headers: {}",
                names.join(", ")
            ));
        }
        headers.push(format!("Access-Control-Allow-Methods: {acrm}"));
        headers.push("Access-Control-Max-Age: 300".to_string());
        if api.allow_private_network && acpn == Some("true") {
            headers.push("Access-Control-Allow-Private-Network: true".to_string());
        }
    }
    send(stream, 200, "OK", None, &headers, b"", true).await
}

fn is_allowed_preflight_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("content-type") || name.eq_ignore_ascii_case("authorization")
}

/// MIME header canonical form (`Authorization`, `X-Custom`).
fn canonical_header_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut upper = true;
    for c in name.chars() {
        if upper {
            out.extend(c.to_uppercase());
            upper = false;
        } else if c == '-' {
            out.push('-');
            upper = true;
        } else {
            out.extend(c.to_lowercase());
        }
    }
    out
}

/// 405 with one `Allow` header per method (reference emits them in reverse
/// registration order for plain OPTIONS — probed against lx.3).
async fn method_not_allowed(
    stream: &mut TcpStream,
    methods: &[&str],
    options: bool,
    cors: &[String],
) -> std::io::Result<()> {
    let mut headers = cors.to_vec();
    if options {
        for m in methods.iter().rev() {
            headers.push(format!("Allow: {m}"));
        }
    } else {
        for m in methods {
            headers.push(format!("Allow: {m}"));
        }
    }
    send(stream, 405, "Method Not Allowed", None, &headers, b"", true).await
}

async fn read_head(stream: &mut TcpStream) -> std::io::Result<Option<Vec<u8>>> {
    let mut head = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        let read = stream.read(&mut byte).await?;
        if read == 0 {
            return if head.is_empty() {
                Ok(None)
            } else {
                Ok(Some(head))
            };
        }
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            return Ok(Some(head));
        }
        if head.len() > MAX_HEAD {
            return Ok(None);
        }
    }
}

/// Split raw head bytes into the request line and headers.
fn split_head(head: &[u8]) -> Option<(String, Vec<(String, String)>)> {
    let text = String::from_utf8_lossy(head);
    let (request_line, rest) = text.split_once("\r\n")?;
    let mut headers = Vec::new();
    for line in rest.split_terminator("\r\n") {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    Some((request_line.to_string(), headers))
}

fn parse_query(raw: &str) -> Vec<(String, String)> {
    raw.split('&')
        .filter(|part| !part.is_empty())
        .map(|part| match part.split_once('=') {
            Some((k, v)) => (percent_decode(k), percent_decode_plus(v)),
            None => (percent_decode(part), String::new()),
        })
        .collect()
}

fn percent_decode(input: &str) -> String {
    decode_impl(input, false)
}

fn percent_decode_plus(input: &str) -> String {
    decode_impl(input, true)
}

fn decode_impl(input: &str, plus_as_space: bool) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            // Work on bytes: slicing `input` here could split a multi-byte
            // character and panic before the request is authenticated.
            b'%' if i + 2 < bytes.len() => {
                if let (Some(high), Some(low)) = (hex_digit(bytes[i + 1]), hex_digit(bytes[i + 2]))
                {
                    out.push(high << 4 | low);
                    i += 3;
                    continue;
                }
                out.push(b'%');
                i += 1;
            }
            b'+' if plus_as_space => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn bad_request() -> Value {
    json!({"message": "Body invalid"})
}

fn unauthorized() -> Value {
    json!({"message": "Unauthorized"})
}

fn not_found() -> Value {
    json!({"message": "Resource not found"})
}

fn timeout_err() -> Value {
    json!({"message": "Timeout"})
}

/// The reference puts the probe's own error in `message`; the generic text is
/// the fallback for a node the probe never got to run against.
fn delay_err(fail: Option<&ProbeFail>) -> Value {
    match fail {
        Some(fail) => json!({"message": fail.message()}),
        None => json!({"message": "An error occurred in the delay test"}),
    }
}

async fn respond_json(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &Value,
    cors: &[String],
) -> std::io::Result<()> {
    let body = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    send(
        stream,
        status,
        reason,
        Some("application/json"),
        cors,
        &body,
        true,
    )
    .await
}

/// `http.Redirect` without its HTML body: CORS headers plus `Location`.
#[cfg(not(feature = "forkop-client-lite"))]
async fn respond_redirect(
    stream: &mut TcpStream,
    status: u16,
    location: &str,
    cors: &[String],
) -> std::io::Result<()> {
    let reason = match status {
        301 => "Moved Permanently",
        307 => "Temporary Redirect",
        _ => "Redirect",
    };
    let mut headers = cors.to_vec();
    headers.push(format!("Location: {location}"));
    respond_text(
        stream,
        status,
        reason,
        "",
        &headers,
        "text/plain; charset=utf-8",
    )
    .await
}

async fn respond_text(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &str,
    cors: &[String],
    content_type: &str,
) -> std::io::Result<()> {
    send(
        stream,
        status,
        reason,
        Some(content_type),
        cors,
        body.as_bytes(),
        true,
    )
    .await
}

async fn respond_no_content(stream: &mut TcpStream, cors: &[String]) -> std::io::Result<()> {
    send(stream, 204, "No Content", None, cors, b"", false).await
}

async fn send(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: Option<&str>,
    headers: &[String],
    body: &[u8],
    with_length: bool,
) -> std::io::Result<()> {
    let mut out = format!("HTTP/1.1 {status} {reason}\r\n");
    if let Some(content_type) = content_type {
        out.push_str(&format!("Content-Type: {content_type}\r\n"));
    }
    for header in headers {
        out.push_str(header);
        out.push_str("\r\n");
    }
    if with_length {
        out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    out.push_str("\r\n");
    stream.write_all(out.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await
}

#[cfg(test)]
mod tests {

    /// An answered probe is a delay, never a failure: zero is what the delay
    /// store and this endpoint mean by "nothing measured", so a sub-millisecond
    /// answer reports one millisecond rather than rounding into an error.
    #[test]
    fn a_sub_millisecond_answer_still_reports_a_delay() {
        assert_eq!(delay_ms(Duration::ZERO).ok(), Some(1));
        assert_eq!(delay_ms(Duration::from_micros(400)).ok(), Some(1));
        assert_eq!(delay_ms(Duration::from_millis(1)).ok(), Some(1));
        assert_eq!(delay_ms(Duration::from_millis(1500)).ok(), Some(1500));
        assert_eq!(delay_ms(Duration::from_millis(65535)).ok(), Some(65535));
        // past what a delay can carry the probe says so instead of wrapping
        assert!(delay_ms(Duration::from_millis(65536)).is_err());
    }
    #[test]
    fn traffic_rates_use_elapsed_time_and_handle_counter_reset() {
        assert_eq!(
            super::traffic_rate(3100, 100, std::time::Duration::from_secs(3)),
            1000
        );
        assert_eq!(
            super::traffic_rate(1100, 100, std::time::Duration::from_millis(500)),
            2000
        );
        assert_eq!(
            super::traffic_rate(0, 100, std::time::Duration::from_secs(1)),
            0
        );
        assert_eq!(
            super::traffic_rate(100, 100, std::time::Duration::from_secs(1)),
            0
        );
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn connections_snapshot_reports_live_rss() {
        assert!(super::connections_snapshot()["memory"].as_u64().unwrap() > 0);
    }

    use super::*;

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn check_proxy_ip_requires_the_selected_interface() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/ip", listener.local_addr().unwrap());
        let router = Router::prepare_startup(&json!({
            "route": {"default_interface": "lo"},
            "outbounds": [
                {"type":"direct", "tag":"wan"},
                {"type":"direct", "tag":"up", "bind_interface":"lo"},
                {"type":"direct", "tag":"down", "bind_interface":"xr-missing-917"},
                {"type":"selector", "tag":"chosen", "outbounds":["up","wan","down"]}
            ]
        }))
        .unwrap();
        let probe = || {
            tokio::time::timeout(
                Duration::from_secs(2),
                check_proxy_ip(&router, "chosen", &url),
            )
        };
        let serve = async {
            let (mut client, _) = listener.accept().await.unwrap();
            let head = read_head(&mut client).await.unwrap().unwrap();
            assert!(head.starts_with(b"GET /ip HTTP/1.1"));
            client
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n192.0.2.7")
                .await
                .unwrap();
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(probe(), serve)
        })
        .await
        .unwrap();
        assert_eq!(result.unwrap(), Some("192.0.2.7".parse().unwrap()));
        // The same server remains reachable via the default route. Even a
        // connection without an HTTP request would be queued on the listener.
        for tag in ["wan", "down"] {
            router.inner().select_member("chosen", tag).unwrap();
            assert!(probe().await.unwrap().is_none());
            assert!(
                tokio::time::timeout(Duration::from_millis(50), listener.accept())
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn check_proxy_ip_uses_live_member_without_direct_fallback() {
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let direct = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = direct.local_addr().unwrap();
        let url = format!("http://{address}/ip");
        let router = Router::prepare_startup(&json!({
            "outbounds": [
                {"type":"direct", "tag":"plain"},
                {"type":"http", "tag":"peer", "server":"127.0.0.1", "server_port":proxy.local_addr().unwrap().port()},
                {"type":"urltest", "tag":"auto", "outbounds":["plain", "peer"]},
                {"type":"selector", "tag":"chosen", "outbounds":["plain", "auto"]}
            ]
        })).unwrap();
        for tag in ["", "missing", "plain", "chosen"] {
            assert!(check_proxy_ip(&router, tag, &url).await.is_none());
        }
        let inner = router.inner();
        inner.select_member("chosen", "auto").unwrap();
        let Outbound::Urltest(auto) = &inner.outbounds[inner.index_of("auto").unwrap()] else {
            panic!("auto group missing")
        };
        assert!(auto.select("plain"));
        assert!(check_proxy_ip(&router, "chosen", &url).await.is_none());
        assert!(auto.select("peer"));
        let peer = tokio::spawn(async move {
            for response in [
                "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n192.0.2.7",
                "HTTP/1.1 302 Found\r\nLocation: /other\r\nContent-Length: 0\r\n\r\n",
                "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nbad",
            ] {
                let (mut client, _) = proxy.accept().await.unwrap();
                let connect = read_head(&mut client).await.unwrap().unwrap();
                assert!(connect.starts_with(format!("CONNECT {address} ").as_bytes()));
                client.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                let head = read_head(&mut client).await.unwrap().unwrap();
                assert!(head.starts_with(b"GET /ip HTTP/1.1"));
                client.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let probe = || {
            tokio::time::timeout(
                Duration::from_secs(2),
                check_proxy_ip(&router, "chosen", &url),
            )
        };
        assert_eq!(probe().await.unwrap(), Some("192.0.2.7".parse().unwrap()));
        assert!(probe().await.unwrap().is_none());
        assert!(probe().await.unwrap().is_none());
        peer.await.unwrap();
        // The proxy port is closed now.
        assert!(probe().await.unwrap().is_none());
        assert!(
            tokio::time::timeout(Duration::from_millis(50), direct.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn check_proxy_ip_api_uses_fixed_https_origin_and_rejects_plaintext() {
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let router = Router::prepare_startup(&json!({
            "outbounds": [
                {"type":"block", "tag":"reject"},
                {"type":"http", "tag":"peer +", "server":"127.0.0.1", "server_port":proxy.local_addr().unwrap().port()}
            ]
        })).unwrap();
        let (addr, server) = api(None).bind_and_spawn(router).await.unwrap();
        let mut socket = TcpStream::connect(addr).await.unwrap();
        let request = format!(
            "POST /rust-x/check-proxy?tag=peer+%2B&url=http://other.invalid HTTP/1.1\r\nHost: {addr}\r\n\r\n"
        );
        socket.write_all(request.as_bytes()).await.unwrap();
        let (mut client, _) = tokio::time::timeout(Duration::from_secs(2), proxy.accept())
            .await
            .unwrap()
            .unwrap();
        let connect = read_head(&mut client).await.unwrap().unwrap();
        assert!(connect.starts_with(b"CONNECT ifconfig.me:443 "));
        client.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), 0x16);
        client
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n192.0.2.7")
            .await
            .unwrap();
        let head = read_head(&mut socket).await.unwrap().unwrap();
        assert!(head.starts_with(b"HTTP/1.1 502 "));
        server.abort();
    }

    #[tokio::test]
    async fn check_proxy_ip_api_requires_auth_and_rejects_browser_requests() {
        let router = Router::prepare_startup(&json!({
            "outbounds": [{"type":"direct","tag":"plain"}]
        }))
        .unwrap();
        let (addr, server) = api(Some("test")).bind_and_spawn(router).await.unwrap();
        for (headers, status) in [
            ("", "401"),
            (
                "Authorization: Bearer test\r\nOrigin: http://localhost\r\n",
                "403",
            ),
            ("Authorization: Bearer test\r\n", "502"),
        ] {
            let mut socket = TcpStream::connect(addr).await.unwrap();
            let request = format!(
                "POST /rust-x/check-proxy?tag=plain HTTP/1.1\r\nHost: {addr}\r\n{headers}\r\n"
            );
            socket.write_all(request.as_bytes()).await.unwrap();
            let head = read_head(&mut socket).await.unwrap().unwrap();
            assert!(
                head.starts_with(format!("HTTP/1.1 {status} ").as_bytes()),
                "{head:?}"
            );
        }
        server.abort();
    }

    fn api(secret: Option<&str>) -> ClashApi {
        ClashApi {
            bind: "127.0.0.1:0".into(),
            secret: secret.map(str::to_string),
            allow_origins: vec!["*".into()],
            allow_private_network: false,
            external_ui: None,
            external_ui_download_url: None,
            #[cfg(not(feature = "forkop-client-lite"))]
            external_ui_download_detour: None,
        }
    }

    #[test]
    fn authorization_rules() {
        let auth = |value: &str| vec![("Authorization".to_string(), value.to_string())];
        let with_secret = api(Some("s3cr3t"));
        assert!(authorized(&with_secret, &auth("Bearer s3cr3t"), &[], ""));
        assert!(!authorized(&with_secret, &[], &[], ""));
        assert!(!authorized(&with_secret, &auth("Bearer wrong"), &[], ""));
        assert!(!authorized(&with_secret, &auth("Basic s3cr3t"), &[], ""));
        // websocket: non-empty token matches without a header…
        assert!(authorized(
            &with_secret,
            &[],
            &[("token".into(), "s3cr3t".into())],
            "websocket"
        ));
        assert!(!authorized(
            &with_secret,
            &[],
            &[("token".into(), "wrong".into())],
            "websocket"
        ));
        // …an empty token falls through to the header check (reference).
        assert!(!authorized(
            &with_secret,
            &[],
            &[("token".into(), String::new())],
            "websocket"
        ));
        assert!(authorized(
            &with_secret,
            &auth("Bearer s3cr3t"),
            &[("token".into(), String::new())],
            "websocket"
        ));
        // token without the websocket upgrade is ignored
        assert!(!authorized(
            &with_secret,
            &[],
            &[("token".into(), "s3cr3t".into())],
            ""
        ));
        assert!(authorized(&api(None), &[], &[], ""));
    }

    #[test]
    fn origin_matching() {
        let wildcard = api(None);
        assert_eq!(
            wildcard.allowed_origin(Some("http://x"), None).as_deref(),
            Some("*")
        );
        assert_eq!(wildcard.allowed_origin(None, None), None);
        let strict = ClashApi {
            allow_origins: vec!["http://allowed".into()],
            ..api(None)
        };
        assert_eq!(
            strict
                .allowed_origin(Some("http://allowed"), None)
                .as_deref(),
            Some("http://allowed")
        );
        assert_eq!(strict.allowed_origin(Some("http://evil"), None), None);
    }

    #[test]
    fn browser_guard_without_secret() {
        let open = ClashApi {
            allow_origins: Vec::new(),
            ..api(None)
        };
        let req = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        };
        // router-side curl and LAN tools: no Origin, address Host
        let curl = req(&[("Host", "192.168.1.1:9090")]);
        assert!(!browser_forbidden(&open, &curl, None, false));
        assert!(!browser_forbidden(&open, &[], None, false));
        // LuCI on :80 and the dashboard under /ui talk to their own host
        for (host, origin) in [
            ("192.168.1.1:9090", "http://192.168.1.1"),
            ("openwrt.lan:9090", "http://OpenWrt.lan"),
            ("[fd00::1]:9090", "https://[fd00::1]:8443"),
            ("localhost:9090", "http://localhost:9090"),
        ] {
            let headers = req(&[("Host", host)]);
            assert!(
                !browser_forbidden(&open, &headers, Some(origin), false),
                "{host}"
            );
            let granted = open.allowed_origin(Some(origin), Some(host));
            assert_eq!(granted.as_deref(), Some(origin));
        }
        // DNS rebinding: a public name pointed at the router
        let rebound = req(&[("Host", "rebind.attacker.example:9090")]);
        assert!(browser_forbidden(&open, &rebound, None, false));
        assert!(browser_forbidden(&open, &req(&[("Host", "")]), None, false));
        // drive-by page against the router address
        let lan = req(&[("Host", "192.168.1.1:9090")]);
        assert!(browser_forbidden(
            &open,
            &lan,
            Some("http://evil.example"),
            false
        ));
        assert!(browser_forbidden(&open, &lan, Some("null"), false));
        assert!(browser_forbidden(
            &open,
            &lan,
            Some("http://192.168.1.10"),
            false
        ));
        let evil = open.allowed_origin(Some("http://evil.example"), Some("192.168.1.1:9090"));
        assert_eq!(evil, None);
        let cross = req(&[
            ("Host", "192.168.1.1:9090"),
            ("Sec-Fetch-Site", "cross-site"),
        ]);
        assert!(browser_forbidden(&open, &cross, None, false));
        assert!(!browser_forbidden(&open, &cross, None, true));
        // an explicit list is still honoured without a secret
        let listed = ClashApi {
            allow_origins: vec!["http://yacd.example".into()],
            ..api(None)
        };
        assert!(!browser_forbidden(
            &listed,
            &lan,
            Some("http://yacd.example"),
            false
        ));
        assert!(browser_forbidden(
            &listed,
            &lan,
            Some("http://evil.example"),
            false
        ));
        // with a secret the reference behaviour is untouched
        let locked = api(Some("s3cr3t"));
        let rebound = req(&[
            ("Host", "rebind.attacker.example"),
            ("Sec-Fetch-Site", "cross-site"),
        ]);
        assert!(!browser_forbidden(
            &locked,
            &rebound,
            Some("http://evil.example"),
            false
        ));
    }

    #[test]
    fn host_name_helpers() {
        assert_eq!(authority_host("Router.LAN.:9090"), "router.lan");
        assert_eq!(authority_host("[FD00::1]:9090"), "fd00::1");
        assert_eq!(authority_host("fd00::1"), "fd00::1");
        assert_eq!(
            origin_host("http://192.168.1.1:80").as_deref(),
            Some("192.168.1.1")
        );
        assert_eq!(origin_host("null"), None);
        assert_eq!(origin_host("file://"), None);
        let local = [
            "192.168.1.1",
            "fd00::1",
            "localhost",
            "x",
            "openwrt.lan",
            "a.home.arpa",
        ];
        for ok in local {
            assert!(local_host_name(ok), "{ok}");
        }
        let public = [
            "",
            "evil.example",
            "lan.evil.example",
            "router.lan.evil.example",
        ];
        for bad in public {
            assert!(!local_host_name(bad), "{bad}");
        }
    }

    #[test]
    fn preflight_header_rules() {
        assert!(is_allowed_preflight_header("content-type"));
        assert!(is_allowed_preflight_header("Authorization"));
        assert!(!is_allowed_preflight_header("x-custom"));
        assert_eq!(canonical_header_name("authorization"), "Authorization");
        assert_eq!(canonical_header_name("content-type"), "Content-Type");
        assert_eq!(canonical_header_name("x-foo-bar"), "X-Foo-Bar");
    }

    #[test]
    fn route_classification() {
        assert!(matches!(classify_with_ui("/", false).0, Route::Root));
        assert!(matches!(
            classify_with_ui("/version", false).0,
            Route::Version
        ));
        assert!(matches!(
            classify_with_ui("/proxies", false).0,
            Route::Proxies
        ));
        assert!(matches!(
            classify_with_ui("/proxies/", false).0,
            Route::Proxies
        ));
        assert!(matches!(
            classify_with_ui("/proxies/sel", false).0,
            Route::Proxy(_)
        ));
        assert!(matches!(
            classify_with_ui("/proxies/sel/", false).0,
            Route::Proxy(_)
        ));
        assert!(matches!(
            classify_with_ui("/proxies/sel/delay", false).0,
            Route::Delay(_)
        ));
        assert!(matches!(
            classify_with_ui("/proxies/sel/delay/", false).0,
            Route::Delay(_)
        ));
        assert!(matches!(
            classify_with_ui("/proxies/a/b", false).0,
            Route::Unknown
        ));
        assert!(matches!(
            classify_with_ui("/group/sel/delay", false).0,
            Route::GroupDelay(_)
        ));
        assert!(matches!(
            classify_with_ui("/group/sel/delay/", false).0,
            Route::GroupDelay(_)
        ));
        assert!(matches!(
            classify_with_ui("/group/sel", false).0,
            Route::Unknown
        ));
        assert_eq!(classify_with_ui("/group/sel/delay", false).1, GET_ONLY);
        assert!(matches!(
            classify_with_ui("/proxies//sel", false).0,
            Route::Unknown
        ));
        assert!(matches!(
            classify_with_ui("/proxies/", false).0,
            Route::Proxies
        ));
        assert!(matches!(classify_with_ui("/nope", false).0, Route::Unknown));
        assert!(matches!(
            classify_with_ui("/version/", false).0,
            Route::Unknown
        ));
        assert_eq!(classify_with_ui("/proxies/sel", false).1, GET_PUT);
        assert_eq!(classify_with_ui("/version", false).1, GET_ONLY);
    }

    #[test]
    fn percent_decoding() {
        assert_eq!(percent_decode("a%20b%2Fc"), "a b/c");
        assert_eq!(percent_decode("plain"), "plain");
        assert_eq!(percent_decode_plus("a+b"), "a b");
        assert_eq!(percent_decode("%zz"), "%zz");
    }

    #[test]
    fn percent_decoding_never_splits_a_character() {
        // A hex pair cut short by a multi-byte character used to panic.
        assert_eq!(percent_decode("%aé"), "%aé");
        assert_eq!(percent_decode("/%a\u{fffd}x"), "/%a\u{fffd}x");
        assert_eq!(percent_decode("%é"), "%é");
        assert_eq!(percent_decode_plus("%aé+x"), "%aé x");
        // A sign is not a hex digit.
        assert_eq!(percent_decode("%+1"), "%+1");
        assert_eq!(percent_decode("%-1"), "%-1");
        assert_eq!(percent_decode("%4a%4A"), "JJ");
        assert_eq!(percent_decode("%d0%b9"), "й");
        assert_eq!(percent_decode("%"), "%");
        assert_eq!(percent_decode("%4"), "%4");
        assert_eq!(percent_decode("ab%"), "ab%");
    }

    #[test]
    fn normalize_bind_wildcard() {
        assert_eq!(normalize_bind(":9090"), "0.0.0.0:9090");
        assert_eq!(normalize_bind("127.0.0.1:9090"), "127.0.0.1:9090");
    }

    #[test]
    fn data_view_routes_classify() {
        assert!(matches!(classify_with_ui("/logs", false).0, Route::Logs));
        assert!(matches!(
            classify_with_ui("/traffic", false).0,
            Route::Traffic
        ));
        assert!(matches!(
            classify_with_ui("/connections", false).0,
            Route::Connections
        ));
        assert!(matches!(
            classify_with_ui("/connections/42", false).0,
            Route::Connection(42)
        ));
        assert!(matches!(
            classify_with_ui("/connections/abc", false).0,
            Route::Unknown
        ));
        assert!(matches!(classify_with_ui("/rules", false).0, Route::Rules));
        assert!(matches!(
            classify_with_ui("/configs", false).0,
            Route::Configs
        ));
        assert!(matches!(
            classify_with_ui("/providers/proxies", false).0,
            Route::Providers
        ));
        assert!(matches!(
            classify_with_ui("/providers/rule/abc", false).0,
            Route::Providers
        ));
        assert_eq!(classify_with_ui("/connections", false).1, GET_DELETE);
        assert_eq!(classify_with_ui("/configs", false).1, GET_PUT_PATCH);
        // external_ui turns unknown paths into static lookups.
        #[cfg(not(feature = "forkop-client-lite"))]
        assert!(matches!(
            classify_with_ui("/ui/app.js", true).0,
            Route::Static(_)
        ));
        #[cfg(feature = "forkop-client-lite")]
        assert!(matches!(
            classify_with_ui("/ui/app.js", true).0,
            Route::Unknown
        ));
        assert!(matches!(
            classify_with_ui("/ui/app.js", false).0,
            Route::Unknown
        ));
        // traversal attempts never become file lookups
        assert!(matches!(
            classify_with_ui("/../etc/passwd", true).0,
            Route::Unknown
        ));
        assert!(matches!(
            classify_with_ui("/ui/%2e%2e/etc/passwd", true).0,
            Route::Unknown
        ));
        // proxy and group names containing `/` (encoded as `%2F`) must route
        // before decoding the segment
        match classify_with_ui("/proxies/Fast%20%7C%2010%20Gbit%2Fs/delay", false) {
            (Route::Delay(name), methods) => {
                assert_eq!(name, "Fast | 10 Gbit/s");
                assert_eq!(methods, GET_ONLY);
            }
            _ => panic!("expected Route::Delay"),
        }
        match classify_with_ui("/proxies/Fast%20%7C%2010%20Gbit%2Fs", false) {
            (Route::Proxy(name), methods) => {
                assert_eq!(name, "Fast | 10 Gbit/s");
                assert_eq!(methods, GET_PUT);
            }
            _ => panic!("expected Route::Proxy"),
        }
        match classify_with_ui("/group/Group%2FA/delay", false) {
            (Route::GroupDelay(name), methods) => {
                assert_eq!(name, "Group/A");
                assert_eq!(methods, GET_ONLY);
            }
            _ => panic!("expected Route::GroupDelay"),
        }
    }

    #[test]
    fn rfc3339_and_ports() {
        assert_eq!(rfc3339_utc(Duration::from_secs(0)).len(), 20);
        assert!(rfc3339_utc(Duration::from_secs(0)).ends_with('Z'));
        // 2024-01-02T03:04:05Z
        let (y, m, d, hh, mm, ss) = civil_from_epoch(1_704_164_645);
        assert_eq!(
            (y, m, d, hh, mm, ss),
            (2024, 1, 2, 3, 4, 5),
            "civil_from_epoch"
        );
        assert_eq!(
            split_host_port("192.168.1.10:5000"),
            ("192.168.1.10".to_string(), "5000".to_string())
        );
        assert_eq!(
            split_host_port("[::1]:443"),
            ("::1".to_string(), "443".to_string())
        );
        assert_eq!(
            split_host_port("example.com"),
            ("example.com".to_string(), String::new())
        );
    }

    #[test]
    fn log_entry_shape() {
        // serde_json keeps the insertion order (preserve_order feature)
        assert_eq!(
            log_entry("", logging::Level::Info, "hello"),
            r#"{"type":"info","payload":"hello"}"#
        );
        assert_eq!(
            log_entry("warning", logging::Level::Warn, "careful"),
            r#"{"type":"warning","payload":"careful"}"#
        );
    }

    #[cfg(not(feature = "forkop-client-lite"))]
    #[test]
    fn mime_guesses() {
        assert_eq!(
            mime_for(std::path::Path::new("a/index.html")),
            "text/html; charset=utf-8"
        );
        assert_eq!(
            mime_for(std::path::Path::new("a/app.js")),
            "text/javascript; charset=utf-8"
        );
        assert_eq!(
            mime_for(std::path::Path::new("a/x.bin")),
            "application/octet-stream"
        );
    }
}
