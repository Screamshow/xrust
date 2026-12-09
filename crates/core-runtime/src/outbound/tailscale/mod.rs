//! Tailscale endpoint outbound implementation.
//!
//! Native TS2021 registration and initial network map over authenticated Noise.
//! Direct WireGuard UDP and DERP are connected to the stack. Discovery and incoming
//! router-service access remain unfinished.

pub mod access;
pub mod config;
pub mod connectivity;
pub mod control;
pub mod derp;
pub mod derp_client;
pub mod engine;
pub mod lan;
pub mod mesh;
pub mod noise;
pub mod peer_dns;
pub mod service;
pub mod session;
#[cfg(test)]
mod session_tests;
pub mod web;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use serde_json::{Map, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{OnceCell, mpsc, oneshot};

use crate::inbound::{AnyStream, Target};

use crate::outbound::quic::udp_loopback_pair;
use crate::outbound::tailscale::config::TailscaleConfig;
use crate::outbound::tailscale::control::{
    Hostinfo, RegisterRequest, RegisterResponse, load_or_create_keys, node_key_str,
};
use crate::outbound::tailscale::engine::{Cmd, TailscaleShared};
use crate::outbound::tailscale::session::{CAPABILITY_VERSION, ControlSession};

const CALLER_BUF: usize = 65_536;
const REPLY_QUEUE: usize = 32;
const SCRATCH_BUF: usize = 16_384;

/// Seconds before the next control attempt. A success sets the delay to 0
/// so the stream reads on at once; a failure after it must still wait.
fn retry_delay(previous: u64) -> u64 {
    (previous * 2).clamp(1, 30)
}
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

fn assigned_addresses(node: &control::NodeObj) -> io::Result<Vec<IpAddr>> {
    let mut addresses = node
        .addresses
        .iter()
        .map(|address| {
            let cidr = address.parse::<smoltcp::wire::IpCidr>().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "tailscale: invalid assigned address",
                )
            })?;
            let ip: IpAddr = cidr.address().into();
            if cidr.prefix_len() != if ip.is_ipv4() { 32 } else { 128 }
                || ip.is_unspecified()
                || ip.is_multicast()
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "tailscale: invalid assigned address",
                ));
            }
            Ok(ip)
        })
        .collect::<io::Result<Vec<_>>>()?;
    addresses.sort();
    addresses.dedup();
    if addresses.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "tailscale: server returned no assigned address",
        ));
    }
    if addresses.len() > 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "tailscale: missing or excessive assigned addresses",
        ));
    }
    Ok(addresses)
}

/// Tailscale endpoint outbound.
#[derive(Clone)]
pub struct Tailscale {
    cfg: TailscaleConfig,
    shared: Arc<OnceCell<TailscaleRuntime>>,
}

struct TailscaleRuntime {
    shared: Arc<TailscaleShared>,
    persistent_identity: Option<control::PublicIdentity>,
}

impl std::fmt::Debug for Tailscale {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tailscale")
            .field("tag", &self.cfg.tag)
            .field("control_url", &self.cfg.control_url)
            .finish()
    }
}

impl Tailscale {
    pub fn build(obj: &Map<String, Value>, at: &str) -> anyhow::Result<Self> {
        core_config::validate::check_standalone_tailscale_forwarding(obj)
            .map_err(|error| anyhow::anyhow!("{at}: {error}"))?;
        Self::build_managed(obj, at)
    }

    fn build_managed(obj: &Map<String, Value>, at: &str) -> anyhow::Result<Self> {
        let cfg = TailscaleConfig::parse(obj, at)?;
        Ok(Self {
            cfg,
            shared: Arc::new(OnceCell::new()),
        })
    }

    /// Keep a ready mesh, including its control session and fixed UDP port.
    /// Preparation leaves a dormant or still-initializing endpoint alone.
    pub(crate) fn reuse_runtime_from(&mut self, previous: &Self) {
        if self.cfg != previous.cfg {
            return;
        }
        let Some(runtime) = previous.shared.get() else {
            return;
        };
        if runtime.shared.cmd_tx.is_closed() {
            return;
        }
        if !self.cfg.ephemeral
            && let Some(directory) = self.cfg.state_directory.as_deref()
            && (runtime.persistent_identity.is_none()
                || control::read_persisted_identity(directory).ok() != runtime.persistent_identity)
        {
            return;
        }
        self.shared = Arc::clone(&previous.shared);
    }

    /// Register this identity. AuthURL is returned to the caller for browser login;
    /// an authorized registration is not evidence that the data plane is ready.
    pub async fn register(&self) -> io::Result<RegisterResponse> {
        self.register_followup(None).await
    }

    /// Complete browser authorization with the previously returned AuthURL.
    /// Persistent state is required so follow-up uses the same node identity.
    pub async fn register_followup(&self, followup: Option<&str>) -> io::Result<RegisterResponse> {
        self.register_context(followup)
            .await
            .map(|(response, _, _, _)| response)
    }

    async fn register_context(
        &self,
        followup: Option<&str>,
    ) -> io::Result<(
        RegisterResponse,
        Option<super::tailscale::control::MapResponse>,
        x25519_dalek::StaticSecret,
        x25519_dalek::StaticSecret,
    )> {
        if followup.is_some() && (self.cfg.ephemeral || self.cfg.state_directory.is_none()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "tailscale: browser follow-up requires persistent identity",
            ));
        }
        let (machine, node) =
            load_or_create_keys(self.cfg.state_directory.as_deref(), self.cfg.ephemeral)?;
        let mut session = ControlSession::connect(&self.cfg.control_url, machine.clone()).await?;
        let node_key = node_key_str(&x25519_dalek::PublicKey::from(&node));
        let mut response =
            session
                .register(&RegisterRequest {
                    version: CAPABILITY_VERSION,
                    node_key: node_key.clone(),
                    auth: self.cfg.auth_key.as_ref().map(|key| {
                        super::tailscale::control::AuthObj {
                            auth_key: key.clone(),
                        }
                    }),
                    hostinfo: Hostinfo::new(
                        self.cfg.hostname.as_deref().unwrap_or("rust-x"),
                        &self
                            .cfg
                            .offered_routes()
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>(),
                    ),
                    ephemeral: self.cfg.ephemeral,
                    followup: followup.map(ToString::to_string),
                })
                .await?;
        let map = if response.machine_authorized == Some(true) {
            let map = session
                .initial_map(&node_key, self.cfg.hostname.as_deref().unwrap_or("rust-x"))
                .await?;
            response.node = map.node.clone();
            Some(map)
        } else {
            None
        };
        Ok((response, map, node, machine))
    }

    pub async fn shared(&self) -> io::Result<Arc<TailscaleShared>> {
        // Keep registration and discovery state on the cold path.
        let runtime = self
            .shared
            .get_or_try_init(|| Box::pin(self.initialize_shared()))
            .await?;
        Ok(Arc::clone(&runtime.shared))
    }

    async fn initialize_shared(&self) -> io::Result<TailscaleRuntime> {
        let (response, map, node_key, machine) = self.register_context(None).await?;
        let persistent_identity = (!self.cfg.ephemeral && self.cfg.state_directory.is_some())
            .then(|| control::public_identity(&machine, &node_key));
        if response.machine_authorized != Some(true) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "tailscale: authorization required; retrieve AuthURL through register()",
            ));
        }
        let local = response
            .node
            .as_ref()
            .ok_or_else(|| io::Error::other("tailscale: registration has no assigned address"))?;
        let local_ips = assigned_addresses(local)?;
        let local_vip = local_ips[0];
        let mut expected_addresses = local_ips.clone();
        let (_cmd_tx, cmd_rx) = mpsc::channel(128);
        let mut mesh =
            mesh::DirectMesh::bind(node_key.clone(), local_ips, self.cfg.listen_port).await?;
        let mut derp_map = map
            .as_ref()
            .and_then(|m| m.derp_map.clone())
            .map(derp::DerpMap::from)
            .unwrap_or_default();
        let mut network_rx = mesh.discover(derp_map.clone()).await?;
        let home = network_rx.borrow().home_derp;
        mesh.set_relay(derp_client::RelayManager::new(
            node_key.clone(),
            derp_map.clone(),
            home,
        ));
        mesh.update_peers(map.as_ref().and_then(|m| m.peers.as_deref()).unwrap_or(&[]));
        crate::logging::debug(format_args!("tailscale: selected home relay {:?}", home));
        let disco = mesh.disco_public();
        let tun = if self.cfg.system_interface && !self.cfg.offered_routes().is_empty() {
            Some(lan::LanTun::open()?)
        } else {
            None
        };
        if tun.is_some() {
            mesh.set_local_routes(self.cfg.offered_routes());
        }
        let shared = engine::spawn_tailscale_engine_with_tun(
            self.cfg.clone(),
            local_vip,
            cmd_rx,
            Some(mesh),
            tun,
        );
        *shared.stable_tailnet_id.write().unwrap() = local.stable_tailnet_id().map(str::to_owned);
        let mut dns_config = map.as_ref().and_then(|map| map.dns_config.clone());
        shared.update_dns(
            dns_config.as_ref(),
            Some(local),
            map.as_ref()
                .and_then(|map| map.peers.as_deref())
                .unwrap_or(&[]),
        );
        let mut dns_self = local.clone();
        let weak = Arc::downgrade(&shared);
        let cfg = self.cfg.clone();
        let node = node_key_str(&x25519_dalek::PublicKey::from(&node_key));
        tokio::spawn(async move {
            let mut session = None;
            let mut delay = 1;
            let mut stream = None;
            let mut first_map = true;
            let mut peers = std::collections::HashMap::new();
            let mut named_rules = std::collections::HashMap::new();
            let mut addresses_valid = true;
            let mut approved_lan_routes = Vec::new();
            let mut network = network_rx.borrow_and_update().clone();
            loop {
                if weak.strong_count() == 0 {
                    break;
                }
                let result = async {
                    if session.is_none() {
                        session =
                            Some(ControlSession::connect(&cfg.control_url, machine.clone()).await?);
                    }
                    if stream.is_none() {
                        first_map = true;
                        stream = Some(
                            session
                                .as_mut()
                                .unwrap()
                                .map_stream_with_network(
                                    &node,
                                    cfg.hostname.as_deref().unwrap_or("rust-x"),
                                    disco,
                                    &cfg.offered_routes()
                                        .iter()
                                        .map(ToString::to_string)
                                        .collect::<Vec<_>>(),
                                    &network,
                                )
                                .await?,
                        );
                    }
                    loop {
                        tokio::select! {
                            result=stream.as_mut().unwrap().next()=>break result,
                            result=network_rx.changed()=>{
                                if result.is_err() {return Err(io::Error::other("tailscale: connectivity monitor stopped"));}
                                let next=network_rx.borrow_and_update().clone();
                                let changed=next.home_derp!=network.home_derp || next.endpoints!=network.endpoints || next.udp_available!=network.udp_available || next.mapping_varies!=network.mapping_varies;
                                network=next;
                                if changed {return Ok(None);}
                            }
                        }
                    }.and_then(|map| {
                        if first_map && !map.is_keep_alive_only() && map.node.is_none() {
                            return Err(io::Error::new(io::ErrorKind::InvalidData,
                                "tailscale: first map is missing the local node"));
                        }
                        Ok(Some(map))
                    })
                }
                .await;
                let Some(shared) = weak.upgrade() else {
                    break;
                };
                let mut retry_after = None;
                match result {
                    Ok(None) => {
                        stream = None;
                        named_rules.clear();
                        continue;
                    }
                    // Control sends one about every minute; rebuilding every
                    // peer for it only burned CPU.
                    Ok(Some(map)) if map.is_keep_alive_only() => delay = 0,
                    Ok(Some(mut map)) => {
                        if first_map {
                            named_rules.clear();
                            dns_config = None;
                        }
                        map.update_peers(&mut peers, std::mem::take(&mut first_map));
                        if let Some(config) = map.dns_config.take() {
                            dns_config = Some(config);
                        }
                        if let Some(filter) = map.packet_filter.clone() {
                            named_rules.insert("base".to_string(), filter);
                        }
                        if let Some(filters) = &map.packet_filters {
                            if filters.get("*").is_some_and(Option::is_none) {
                                named_rules.clear();
                            }
                            for (name, value) in filters {
                                if name == "*" {
                                    continue;
                                }
                                if let Some(value) = value {
                                    named_rules.insert(name.clone(), value.clone());
                                } else {
                                    named_rules.remove(name);
                                }
                            }
                        }
                        let rules = named_rules.values().flatten().cloned().collect();
                        let derp_update = map.derp_map.take().map(|update| {
                            update.apply(&mut derp_map);
                            derp_map.clone()
                        });
                        if shared
                            .cmd_tx
                            .send(Cmd::UpdateAccess { rules })
                            .await
                            .is_err()
                        {
                            break;
                        }
                        // A map may reassign our IP while retaining the node key.
                        // Wait for the data plane to apply it before reporting ready.
                        if let Some(local) = &map.node {
                            dns_self = local.clone();
                            *shared.stable_tailnet_id.write().unwrap() =
                                local.stable_tailnet_id().map(str::to_owned);
                            let next = assigned_addresses(local);
                            addresses_valid = false;
                            if let Ok(next) = next {
                                if next != expected_addresses {
                                    shared.control_connected.store(false, Ordering::Relaxed);
                                    let (resp, wait) = oneshot::channel();
                                    if shared
                                        .cmd_tx
                                        .send(Cmd::UpdateLocalAddresses {
                                            addresses: next.clone(),
                                            resp,
                                        })
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                    if matches!(wait.await, Ok(Ok(()))) {
                                        expected_addresses = next;
                                        addresses_valid = true;
                                    }
                                } else {
                                    addresses_valid = true;
                                }
                            }
                            let (lan, exit) = cfg.route_approvals(local.allowed_ips());
                            approved_lan_routes = if addresses_valid { lan } else { Vec::new() };
                            shared
                                .exit_approved
                                .store(addresses_valid && exit, Ordering::Relaxed);
                            shared.routes_approved.store(
                                !approved_lan_routes.is_empty()
                                    && approved_lan_routes.len() == cfg.advertise_routes.len(),
                                Ordering::Relaxed,
                            );
                            *shared.approved_lan_routes.write().unwrap() =
                                approved_lan_routes.clone();
                        }
                        let peers = if addresses_valid {
                            peers.values().cloned().collect()
                        } else {
                            vec![]
                        };
                        shared.update_dns(
                            dns_config.as_ref(),
                            addresses_valid.then_some(&dns_self),
                            &peers,
                        );
                        let _ = shared
                            .cmd_tx
                            .send(Cmd::UpdateLanApproval {
                                approved_routes: approved_lan_routes.clone(),
                                exit_approved: addresses_valid
                                    && shared.exit_approved.load(Ordering::Relaxed),
                            })
                            .await;
                        if shared
                            .cmd_tx
                            .send(Cmd::UpdatePeers {
                                peers,
                                derp_map: derp_update,
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                        delay = 0;
                        shared
                            .control_connected
                            .store(addresses_valid, std::sync::atomic::Ordering::Relaxed);
                    }
                    Err(error) => {
                        retry_after = session::retry_after(&error);
                        // Like the reference client, keep the last network map
                        // while control is away: peers, WireGuard sessions,
                        // access rules and route approvals stay as they were,
                        // so tailnet SSH/LuCI sessions survive a control
                        // reconnect. The next stream starts with a full map
                        // that replaces all of it.
                        shared
                            .control_connected
                            .store(false, std::sync::atomic::Ordering::Relaxed);
                        crate::logging::warn(format_args!(
                            "tailscale: map synchronization failed: {}",
                            error
                        ));
                        session = None;
                        stream = None;
                        // Filters arrive as deltas within one stream; a new
                        // stream must not inherit names the old one set.
                        named_rules.clear();
                        if retry_after.is_none() {
                            delay = retry_delay(delay);
                        }
                    }
                }
                drop(shared);
                tokio::time::sleep(retry_after.unwrap_or_else(|| Duration::from_secs(delay))).await;
            }
        });
        Ok(TailscaleRuntime {
            shared,
            persistent_identity,
        })
    }

    pub async fn connect(&self, target: &Target) -> io::Result<AnyStream> {
        let shared = self.shared().await?;
        let dst = shared.resolve_target(target).await?;
        let id = shared.next_id.fetch_add(1, Ordering::Relaxed);
        let (local, remote) = tokio::io::duplex(CALLER_BUF);
        let (caller_read, caller_write) = tokio::io::split(local);
        let (to_caller_tx, mut to_caller_rx) = mpsc::channel(REPLY_QUEUE);
        let (resp_tx, resp_rx) = oneshot::channel();

        let credit = Arc::new(tokio::sync::Semaphore::new(engine::CALLER_QUEUE_BYTES));
        shared
            .cmd_tx
            .send(Cmd::TcpConnect {
                id,
                dst,
                to_caller: to_caller_tx,
                resp: resp_tx,
                credit: Arc::clone(&credit),
            })
            .await
            .map_err(|_| io::Error::other("tailscale: engine task stopped"))?;

        // caller → stack
        let cmd_tx = shared.cmd_tx.clone();
        tokio::spawn(async move {
            let mut read = caller_read;
            let mut buf = vec![0u8; SCRATCH_BUF];
            loop {
                match read.read(&mut buf).await {
                    Ok(0) => {
                        let _ = cmd_tx.send(Cmd::TcpEof { id }).await;
                        break;
                    }
                    Ok(n) => {
                        // Closed once the stack dropped the connection.
                        match credit.acquire_many(n as u32).await {
                            Ok(permits) => permits.forget(),
                            Err(_) => break,
                        }
                        if cmd_tx
                            .send(Cmd::TcpData {
                                id,
                                bytes: buf[..n].to_vec(),
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(_) => {
                        let _ = cmd_tx.send(Cmd::TcpClose { id }).await;
                        break;
                    }
                }
            }
        });

        // stack → caller
        tokio::spawn(async move {
            let mut write = caller_write;
            while let Some(bytes) = to_caller_rx.recv().await {
                if write.write_all(&bytes).await.is_err() {
                    break;
                }
                let _ = write.flush().await;
            }
            let _ = write.shutdown().await;
        });

        match tokio::time::timeout(CONNECT_TIMEOUT, resp_rx).await {
            Ok(Ok(Ok(()))) => Ok(Box::new(remote)),
            Ok(Ok(Err(e))) => Err(io::Error::other(format!("tailscale: {e}"))),
            Ok(Err(_)) => Err(io::Error::other("tailscale: engine task stopped")),
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "tailscale: connect timeout",
            )),
        }
    }

    pub async fn connect_udp(&self, target: &Target) -> io::Result<UdpSocket> {
        Ok(self.connect_udp_with_destination(target).await?.0)
    }

    pub(crate) async fn connect_udp_with_destination(
        &self,
        target: &Target,
    ) -> io::Result<(UdpSocket, SocketAddr)> {
        let shared = self.shared().await?;
        let dst = shared.resolve_target(target).await?;
        let (local, peer) = udp_loopback_pair().await?;
        let (resp_tx, resp_rx) = oneshot::channel();

        shared
            .cmd_tx
            .send(Cmd::UdpOpen {
                target: dst,
                resp: resp_tx,
            })
            .await
            .map_err(|_| io::Error::other("tailscale: engine task stopped"))?;

        let (port, mut replies) = match tokio::time::timeout(Duration::from_secs(10), resp_rx).await
        {
            Ok(Ok(Ok(v))) => v,
            Ok(Ok(Err(e))) => return Err(io::Error::other(format!("tailscale: {e}"))),
            Ok(Err(_)) => return Err(io::Error::other("tailscale: engine task stopped")),
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "tailscale: udp session timeout",
                ));
            }
        };

        let cmd_tx = shared.cmd_tx.clone();
        let udp_timeout = self.cfg.udp_timeout;
        // Reset one idle timer for either direction of this UDP session.
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    reply = replies.recv() => {
                        let Some(bytes) = reply else { break; };
                        if peer.send(&bytes).await.is_err() { break; }
                    }
                    incoming = crate::inbound::udp::recv_with(&peer, <[u8]>::to_vec) => {
                        let Ok(bytes) = incoming else { break; };
                        if cmd_tx.send(Cmd::UdpSend { port, bytes }).await.is_err() { break; }
                    }
                    _ = tokio::time::sleep(udp_timeout) => break,
                }
            }
            let _ = cmd_tx.send(Cmd::UdpClose { port }).await;
        });

        Ok((local, dst))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn control_retry_waits_after_a_success() {
        // after a success the delay is 0: the first failure still waits
        assert_eq!(super::retry_delay(0), 1);
        assert_eq!(super::retry_delay(1), 2);
        assert_eq!(super::retry_delay(16), 30);
        assert_eq!(super::retry_delay(30), 30);
    }

    use super::*;

    #[test]
    fn system_interface_forwarding_requires_the_managed_service() {
        for mut options in [
            serde_json::json!({"system_interface":true,"advertise_routes":["192.168.1.0/24"]}),
            serde_json::json!({"system_interface":true,"advertise_exit_node":true}),
        ] {
            options["type"] = "tailscale".into();
            options["tag"] = "ts".into();
            let config = serde_json::json!({"endpoints":[options]});
            let error = core_config::validate::validate(&config).unwrap_err();
            assert!(error.contains("managed Tailscale service"), "{error}");
            let map = options.as_object().unwrap();
            assert!(
                Tailscale::build(map, "test")
                    .unwrap_err()
                    .to_string()
                    .contains("managed Tailscale service")
            );
            assert!(Tailscale::build_managed(map, "test").is_ok());
        }
        for options in [
            serde_json::json!({"system_interface":true,"advertise_routes":[]}),
            serde_json::json!({"advertise_exit_node":true}),
        ] {
            assert!(Tailscale::build(options.as_object().unwrap(), "test").is_ok());
        }
    }

    #[test]
    fn assigned_addresses_normalize_order_and_reject_subnets() {
        let node = |addresses: serde_json::Value| {
            serde_json::from_value::<control::NodeObj>(
                serde_json::json!({"ID":1,"Key":"nodekey:test","Addresses":addresses}),
            )
            .unwrap()
        };
        let a = node(serde_json::json!([
            "fd7a:115c:a1e0::1/128",
            "100.64.0.1/32"
        ]));
        let b = node(serde_json::json!([
            "100.64.0.1/32",
            "fd7a:115c:a1e0::1/128"
        ]));
        assert_eq!(
            assigned_addresses(&a).unwrap(),
            assigned_addresses(&b).unwrap()
        );
        let unavailable = node(serde_json::Value::Null);
        assert_eq!(
            assigned_addresses(&unavailable).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        for addresses in [
            serde_json::json!([]),
            serde_json::json!(["100.64.0.0/24"]),
            serde_json::json!(["bad"]),
        ] {
            assert!(assigned_addresses(&node(addresses)).is_err());
        }
    }

    #[tokio::test]
    async fn test_tailscale_build_and_engine_start() {
        let json_cfg = serde_json::json!({
            "type": "tailscale",
            "tag": "ts-out",
            "auth_key": "tskey-auth-test-key",
            "control_url": "https://controlplane.tailscale.com",
            "ephemeral": true,
            "hostname": "test-box",
            "listen_port": 41641
        });

        let map = json_cfg.as_object().unwrap();
        let ts = Tailscale::build(map, "endpoints[0]").unwrap();
        assert_eq!(ts.cfg.tag, "ts-out");
        assert_eq!(ts.cfg.hostname.as_deref(), Some("test-box"));
        assert!(ts.cfg.ephemeral);

        // Test engine startup
        let (_tx, rx) = mpsc::channel(128);
        let shared =
            engine::spawn_tailscale_engine(ts.cfg.clone(), "100.64.0.1".parse().unwrap(), rx);
        assert_eq!(shared.next_id.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn hot_reload_reuses_ready_tailscale_mesh_on_unchanged_endpoint() {
        use crate::route::{Outbound, Router};
        use serde_json::json;

        fn endpoint(inner: &crate::route::RouterInner, index: usize) -> &Tailscale {
            let Outbound::Tailscale(endpoint) = &inner.outbounds[index] else {
                panic!("expected Tailscale endpoint");
            };
            endpoint
        }

        for tagged in [true, false] {
            let local = "100.64.0.1".parse().unwrap();
            let key = x25519_dalek::StaticSecret::from([37; 32]);
            let mesh = mesh::DirectMesh::bind(key, vec![local], 0).await.unwrap();
            let port = mesh.local_addr().unwrap().port();
            let mut config = json!({"type":"tailscale","ephemeral":true,"listen_port":port});
            if tagged {
                config["tag"] = json!("tail");
            }
            let root = json!({"outbounds":[{"type":"direct","tag":"direct"}],"endpoints":[config]});
            let mut instance = crate::start(&root).await.unwrap();
            let router = instance.router();
            let mut next = root.clone();
            next["endpoints"][0]["control_url"] = json!(config::DEFAULT_CONTROL_URL);
            if tagged {
                next["endpoints"].as_array_mut().unwrap().insert(
                    0,
                    json!({"type":"tailscale","tag":"inactive","listen_port":0}),
                );
            }
            let new_index = if tagged { 2 } else { 1 };
            let expected = {
                let old = router.inner();
                let old = endpoint(&old, 1);
                let dormant = Router::prepare(&next, &router, false).unwrap();
                assert!(!Arc::ptr_eq(
                    &old.shared,
                    &endpoint(&dormant.inner(), new_index).shared
                ));

                let (_tx, rx) = mpsc::channel(1);
                let shared = engine::spawn_tailscale_engine_with_mesh(
                    old.cfg.clone(),
                    local,
                    rx,
                    Some(mesh),
                );
                let expected = Arc::downgrade(&shared);
                assert!(
                    old.shared
                        .set(TailscaleRuntime {
                            shared,
                            persistent_identity: None
                        })
                        .is_ok()
                );
                expected
            };

            // Staged work through this endpoint must see the ready engine,
            // not try to register again and bind its occupied port.
            let prepared = Router::prepare(&next, &router, false).unwrap();
            let inner = prepared.inner();
            let staged = endpoint(&inner, new_index).shared.get().unwrap();
            assert!(expected.ptr_eq(&Arc::downgrade(&staged.shared)));
            drop(inner);
            drop(prepared);

            instance.reload_in_place(&next).await.unwrap();
            let inner = router.inner();
            let current = endpoint(&inner, new_index).shared.get().unwrap();
            assert!(expected.ptr_eq(&Arc::downgrade(&current.shared)));
            drop(inner);
            assert!(
                tokio::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, port))
                    .await
                    .is_err()
            );

            next["endpoints"][new_index - 1]["hostname"] = json!("replacement");
            instance.reload_in_place(&next).await.unwrap();
            assert!(endpoint(&router.inner(), new_index).shared.get().is_none());
            instance.shutdown_wait().await;
        }
    }
}
