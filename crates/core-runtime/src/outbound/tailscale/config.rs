//! Configuration schema and parser for Tailscale endpoints.

use std::path::PathBuf;
use std::time::Duration;

use serde_json::{Map, Value};
use smoltcp::wire::IpCidr;

use crate::inbound::udp::DEFAULT_UDP_TIMEOUT;
use crate::outbound::urltest::parse_duration;

pub const DEFAULT_CONTROL_URL: &str = "https://controlplane.tailscale.com";
pub const DEFAULT_LISTEN_PORT: u16 = 41641;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TailscaleConfig {
    pub luci_access: bool,
    pub ssh_access: bool,
    pub tag: String,
    pub state_directory: Option<PathBuf>,
    pub auth_key: Option<String>,
    pub control_url: String,
    pub ephemeral: bool,
    pub hostname: Option<String>,
    pub advertise_routes: Vec<IpCidr>,
    pub advertise_exit_node: bool,
    pub listen_port: u16,
    pub system_interface: bool,
    pub system_interface_mtu: Option<u32>,
    pub udp_timeout: Duration,
}

impl TailscaleConfig {
    /// Routes offered to the control plane and accepted by the mesh. LAN and
    /// exit approval are evaluated independently in the forwarding engine.
    pub fn offered_routes(&self) -> Vec<IpCidr> {
        let mut routes = self.advertise_routes.clone();
        if self.advertise_exit_node {
            for route in ["0.0.0.0/0", "::/0"] {
                let route = route.parse().unwrap();
                if !routes.contains(&route) {
                    routes.push(route);
                }
            }
        }
        routes
    }

    pub fn route_approvals(&self, allowed: &[String]) -> (Vec<IpCidr>, bool) {
        let allowed: Vec<IpCidr> = allowed.iter().filter_map(|a| a.parse().ok()).collect();
        let lan = self
            .advertise_routes
            .iter()
            .copied()
            .filter(|route| allowed.contains(route))
            .collect();
        let exit = self.advertise_exit_node
            && ["0.0.0.0/0", "::/0"]
                .iter()
                .all(|r| allowed.contains(&r.parse().unwrap()));
        (lan, exit)
    }

    pub fn parse(obj: &Map<String, Value>, at: &str) -> anyhow::Result<Self> {
        let tag = obj
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or(at)
            .to_string();

        let state_directory = obj
            .get("state_directory")
            .and_then(Value::as_str)
            .map(PathBuf::from);

        let auth_key = obj
            .get("auth_key")
            .and_then(Value::as_str)
            .map(ToString::to_string);

        let control_url = obj
            .get("control_url")
            .and_then(Value::as_str)
            .unwrap_or(DEFAULT_CONTROL_URL)
            .to_string();

        let ephemeral = obj
            .get("ephemeral")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let hostname = obj
            .get("hostname")
            .and_then(Value::as_str)
            .map(ToString::to_string);

        let mut advertise_routes = Vec::new();
        if let Some(Value::Array(items)) = obj.get("advertise_routes") {
            for (i, v) in items.iter().enumerate() {
                if let Some(s) = v.as_str() {
                    let cidr = s.parse::<IpCidr>().map_err(|_| {
                        anyhow::anyhow!("{at}.advertise_routes[{i}]: invalid CIDR {s}")
                    })?;
                    advertise_routes.push(cidr);
                }
            }
        } else if let Some(Value::String(s)) = obj.get("advertise_routes") {
            let cidr = s
                .parse::<IpCidr>()
                .map_err(|_| anyhow::anyhow!("{at}.advertise_routes: invalid CIDR {s}"))?;
            advertise_routes.push(cidr);
        }

        let advertise_exit_node = obj
            .get("advertise_exit_node")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let listen_port = obj
            .get("listen_port")
            .and_then(Value::as_u64)
            .map(|p| p as u16)
            .unwrap_or(DEFAULT_LISTEN_PORT);

        let system_interface = obj
            .get("system_interface")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let system_interface_mtu = obj
            .get("system_interface_mtu")
            .and_then(Value::as_u64)
            .map(|m| m as u32);

        let udp_timeout = parse_duration(obj.get("udp_timeout"), DEFAULT_UDP_TIMEOUT, at)?;

        Ok(Self {
            ssh_access: obj
                .get("ssh_access")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            luci_access: obj
                .get("luci_access")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            tag,
            state_directory,
            auth_key,
            control_url,
            ephemeral,
            hostname,
            advertise_routes,
            advertise_exit_node,
            listen_port,
            system_interface,
            system_interface_mtu,
            udp_timeout,
        })
    }
}

#[cfg(test)]
mod exit_tests {
    use super::*;
    #[test]
    fn exit_and_subnet_approvals_are_independent() {
        let value = serde_json::json!({
            "advertise_exit_node": true,
            "advertise_routes": ["192.168.1.0/24", "192.168.2.0/24"]
        });
        let cfg = TailscaleConfig::parse(value.as_object().unwrap(), "test").unwrap();
        assert_eq!(cfg.offered_routes().len(), 4);
        assert_eq!(
            cfg.route_approvals(&["0.0.0.0/0".into(), "::/0".into()]),
            (vec![], true)
        );
        assert_eq!(
            cfg.route_approvals(&["192.168.1.0/24".into(), "192.168.0.0/16".into()]),
            (vec!["192.168.1.0/24".parse().unwrap()], false)
        );
        assert_eq!(
            cfg.route_approvals(&["192.168.2.0/24".into(), "0.0.0.0/0".into(), "::/0".into()]),
            (vec!["192.168.2.0/24".parse().unwrap()], true)
        );
        assert_eq!(cfg.route_approvals(&["0.0.0.0/0".into()]), (vec![], false));
        assert_eq!(cfg.route_approvals(&[]), (vec![], false));
    }
}
