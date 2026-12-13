//! Experimental OpenWrt service using the native Rust X Tailscale implementation.
//! Auth is read once from a root-only volatile file and never stored in config.
use super::Tailscale;
use std::{path::Path, sync::atomic::Ordering, time::Duration};
const STATUS: &str = "/var/run/forkop/ui-state/tailscale-status.json";
const AUTH: &str = "/var/run/forkop/ui-state/tailscale-auth";
const CONTROL_SERVER: &str = "/etc/forkop-tailscale/control-server";
const LAN_CONFIG: &str = "/etc/forkop-tailscale/lan.json";
const ROUTERICH_STATE: &str = "/etc/forkop-tailscale/routerich";
const ROUTERICH_REGISTERED: &str = "/etc/forkop-tailscale/routerich/registered";
const NATIVE_BINARY: &str = "/usr/bin/xrust";
#[cfg(feature = "full")]
const LEGACY_BINARY: &str = "/usr/lib/rust-x/sing-box";
#[cfg(feature = "full")]
const LEGACY_VARIANT: &str = "/etc/forkop/sing-box-variant";
fn safe_failure_reason(error: &std::io::Error) -> String {
    let reason = error.to_string();
    // Only fixed local protocol diagnostics may enter UI status. Never echo
    // arbitrary transport/server errors, which can contain credentials.
    if matches!(
        reason.as_str(),
        "tailscale: invalid control key response"
            | "tailscale: missing Noise public key"
            | "tailscale: zero control key"
            | "tailscale: control upgrade refused"
            | "tailscale: invalid upgrade response"
            | "tailscale: invalid Noise handshake response"
            | "tailscale: invalid Noise record"
            | "tailscale: invalid registration response"
            | "tailscale: truncated map header"
            | "tailscale: invalid map frame length"
            | "tailscale: invalid map response"
            | "tailscale: invalid assigned address"
            | "tailscale: missing or excessive assigned addresses"
            | "tailscale: registration has no assigned address"
    ) {
        reason
    } else {
        format!("{:?}", error.kind())
    }
}
#[cfg(feature = "full")]
fn legacy_compatible() -> bool {
    std::fs::read_to_string(LEGACY_VARIANT).is_ok_and(|v| v.trim() == "rust-x")
        && std::process::Command::new(LEGACY_BINARY)
            .arg("tailscale-native-capability")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
}

fn compatible() -> bool {
    let installed = Path::new(NATIVE_BINARY).is_file();
    #[cfg(feature = "full")]
    let installed = installed || legacy_compatible();
    installed
        && std::process::Command::new("ucode")
            .args(["/usr/lib/forkop/tailscale/compat.uc", "check"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
}
/// Identity of a file for change detection: inode, size and change times.
type FileStamp = (u64, u64, i64, i64, i64);

#[cfg(unix)]
fn file_stamp(path: &str) -> Option<FileStamp> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(path).ok()?;
    Some((
        meta.ino(),
        meta.len(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
    ))
}

#[cfg(not(unix))]
fn file_stamp(_path: &str) -> Option<FileStamp> {
    None
}

/// Re-run the compatibility check only when its inputs change.
fn compatibility_stamp() -> Vec<Option<FileStamp>> {
    [
        NATIVE_BINARY,
        #[cfg(feature = "full")]
        LEGACY_VARIANT,
        #[cfg(feature = "full")]
        LEGACY_BINARY,
        "/usr/lib/forkop/core/constants.uc",
        "/usr/lib/forkop/tailscale/compat.uc",
    ]
    .into_iter()
    .map(file_stamp)
    .collect()
}

/// Interface index of a device, `None` when it does not exist.
fn ifindex(device: &str) -> Option<u32> {
    std::fs::read_to_string(format!("/sys/class/net/{device}/ifindex"))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// Devices of the IPv4 and IPv6 default routes in /proc/net/route and
/// /proc/net/ipv6_route text.
fn default_route_devices(ipv4: &str, ipv6: &str) -> std::collections::BTreeSet<String> {
    let mut devices = std::collections::BTreeSet::new();
    for line in ipv4.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        // Iface Destination Gateway Flags RefCnt Use Metric Mask ...
        if fields.len() > 7 && fields[1] == "00000000" && fields[7] == "00000000" {
            devices.insert(fields[0].to_owned());
        }
    }
    for line in ipv6.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        // destination, prefix length, ..., device last
        if fields.len() >= 10 && fields[1] == "00" && fields[0].bytes().all(|b| b == b'0') {
            devices.insert(fields[9].to_owned());
        }
    }
    devices
}

/// What the network helpers set up against: the default route devices with
/// their interface indexes (a reconnected PPPoE link gets a new one), the
/// tailnet device, IPv4 forwarding, and the state file recreated by fw4.
fn network_signature() -> String {
    let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
    let devices = default_route_devices(&read("/proc/net/route"), &read("/proc/net/ipv6_route"));
    let mut signature = String::new();
    for device in devices.iter().map(String::as_str).chain(["forkop-tslan"]) {
        signature.push_str(&format!("{device}:{:?} ", ifindex(device)));
    }
    signature.push_str(&format!(
        "{} {:?}",
        read("/proc/sys/net/ipv4/ip_forward").trim(),
        file_stamp("/var/run/fw4.state")
    ));
    signature
}

/// Periodic recovery also covers rules deleted without a change to fw4 state.
const NETWORK_RESYNC: Duration = Duration::from_secs(10);

fn forwarding_readiness(
    success: bool,
    output: &[u8],
    lan_requested: bool,
    exit_requested: bool,
) -> (bool, bool, bool) {
    let (lan, exit, exit_icmp) = if success {
        match output {
            b"lan=1 exit=1 exit_icmp=1\n" => (true, true, true),
            b"lan=0 exit=1 exit_icmp=1\n" => (false, true, true),
            b"lan=1 exit=1\n" => (true, true, false),
            b"lan=1 exit=0\n" => (true, false, false),
            b"lan=0 exit=1\n" => (false, true, false),
            // Older packaged helpers treat setup-status as setup and report
            // a single success status without writing to stdout.
            b"" => (true, true, false),
            _ => (false, false, false),
        }
    } else {
        (false, false, false)
    };
    (
        lan_requested && lan,
        exit_requested && exit,
        exit_requested && exit_icmp,
    )
}

fn cleanup_network() {
    // Embedded: an old incoming Forkop package removes the newer helper files.
    let script = r#"
umask 077
mkdir -p /var/lock || exit 1
exec 9>/var/lock/forkop-tailscale-network.lock
flock -x 9 || exit 1
# /sbin/ip may still point to BusyBox on OpenWrt.
if [ -x /usr/libexec/ip-full ]; then
 ip() { /usr/libexec/ip-full "$@"; }
fi
nft -a list chain inet fw4 input 2>/dev/null | sed -n '/comment "forkop-native-tailscale-udp"/s/.*# handle \([0-9][0-9]*\).*/\1/p' | while read -r handle; do
 nft delete rule inet fw4 input handle "$handle" 2>/dev/null || true
done
rm -f /var/run/forkop/ui-state/tailscale-udp-owned
for chain in forward input; do
 nft -a list chain inet fw4 "$chain" 2>/dev/null | sed -n '/comment "forkop-native-tailscale"/s/.*# handle \([0-9][0-9]*\).*/\1/p' | while read -r handle; do
  nft delete rule inet fw4 "$chain" handle "$handle" 2>/dev/null || true
 done
done
nft flush chain inet fw4 forkop_native_ts_input 2>/dev/null || true
nft delete chain inet fw4 forkop_native_ts_input 2>/dev/null || true
owned=/var/run/forkop/ui-state/tailscale-lan-owned
# Keep in sync with Xrust cleanup_network. Retry routes without claiming nft ownership.
cleanup_owned_routes() {
    pending="$owned.routes"
    if [ -r "$owned" ]; then
        generation=legacy
        if grep -q '^p243 ' "$owned"; then
            generation=p243
        fi
        claims='rule-4 route-4 rule-6 route-6'
    elif [ ! -f "$owned" ] && [ -r "$pending" ]; then
        read -r generation claims < "$pending" || return 1
    else
        return 0
    fi
    case "$generation" in
        p243) rule_proto=243; route_proto=243;;
        legacy) rule_proto=0; route_proto=3;;
        *) return 1;;
    esac
    retry=''
    for family in -4 -6; do
        case " $claims " in *" rule$family "*)
            expected="104: from all fwmark 0x880000/0xff0000 lookup 52743 proto $rule_proto"
            if rows=$(ip "$family" -N -details rule show 2>/dev/null); then
                rule=$(printf '%s\n' "$rows" | awk '$1=="104:" {$1=$1; print}')
                if [ "$rule" = "$expected" ]; then
                    ip "$family" rule del priority 104 from all fwmark 0x880000/0xff0000 table 52743 protocol "$rule_proto" 2>/dev/null ||
                        retry="$retry rule$family"
                elif printf '%s\n' "$rule" | grep -Fxq "$expected"; then
                    retry="$retry rule$family"
                fi
            else
                retry="$retry rule$family"
            fi;;
        esac
        case " $claims " in *" route$family "*) ;; *) continue;; esac
        prefix=100.64.0.0/10
        attrs='scope 253'
        metric=0
        if [ "$family" = -6 ]; then
            prefix=fd7a:115c:a1e0::/48
            attrs='scope 0 metric 1024 pref medium'
            metric=1024
        fi
        expected="1 $prefix dev forkop-tslan proto $route_proto $attrs"
        if rows=$(LC_ALL=C ip "$family" -N -details route show table 52743 exact "$prefix" 2>&1); then
            route=$(printf '%s\n' "$rows" | awk '{sub(/ linkdown( |$)/," "); $1=$1; print}')
            if [ "$route" = "$expected" ]; then
                ip "$family" route del table 52743 "$prefix" dev forkop-tslan proto "$route_proto" metric "$metric" 2>/dev/null ||
                    retry="$retry route$family"
            elif printf '%s\n' "$route" | grep -Fxq "$expected"; then
                retry="$retry route$family"
            fi
        else
            case "$rows" in
                'Error: ipv4: FIB table does not exist.'*|'Error: ipv6: FIB table does not exist.'*) ;;
                *) retry="$retry route$family";;
            esac
        fi
    done
    if [ -n "$retry" ]; then
        printf '%s\n' "$generation$retry" > "$pending.new" && mv "$pending.new" "$pending"
    else
        rm -f "$pending"
    fi
}
# End owned route cleanup
cleanup_owned_routes
if [ -f "$owned" ]; then
 nft delete table inet forkop_native_tailscale 2>/dev/null || true
 table=$(ucode /usr/lib/forkop/core/constants.uc get NFT_TABLE_NAME 2>/dev/null)
 interfaces=$(ucode /usr/lib/forkop/core/constants.uc get NFT_INTERFACE_SET_NAME 2>/dev/null)
 nft flush chain inet "${table:-ForkopTable}" forkop_ts_exit_probe 2>/dev/null || true
 nft delete chain inet "${table:-ForkopTable}" forkop_ts_exit_probe 2>/dev/null || true
 configured=$(uci -q get forkop.settings.source_network_interfaces)
 case " $configured " in *' forkop-tslan '*) ;; *)
  nft delete element inet "${table:-ForkopTable}" "${interfaces:-forkop_interfaces}" '{ "forkop-tslan" }' 2>/dev/null || true;;
 esac
 rm -f "$owned"
fi
"#;
    let _ = std::process::Command::new("/bin/sh")
        .args(["-c", script])
        .status();
}
/// Remove the procd instance so it is not respawned. An exit alone is
/// restarted every 10 s; for a refused key that repeats the refusal against
/// the control server and flips the LuCI status. Connect starts it again.
fn stay_stopped() {
    let _ = std::process::Command::new("ubus")
        .args([
            "call",
            "service",
            "delete",
            "{\"name\":\"forkop-tailscale\"}",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}

fn status(value: serde_json::Value) -> std::io::Result<()> {
    std::fs::write(format!("{STATUS}.new"), value.to_string())?;
    std::fs::rename(format!("{STATUS}.new"), STATUS)
}

fn sync_lan_config() -> std::io::Result<Option<serde_json::Value>> {
    if Path::new(LAN_CONFIG).is_file() {
        // Older Forkop builds do not implement sync. Keep their saved snapshot.
        let _ = std::process::Command::new("ucode")
            .args([
                "-L",
                "/usr/lib/forkop",
                "/usr/lib/forkop/tailscale/action.uc",
                "lan",
                "sync",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    match std::fs::read_to_string(LAN_CONFIG) {
        Ok(contents) => Ok(Some(serde_json::from_str(&contents)?)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

enum RunOutcome {
    Stopped,
    LanChanged,
}

fn apply_lan_config(config: &mut serde_json::Value, lan: Option<&serde_json::Value>, exit: bool) {
    let routes = lan.and_then(|lan| lan["routes"].as_array());
    config["system_interface"] = (exit || routes.is_some_and(|routes| !routes.is_empty())).into();
    config["advertise_routes"] = serde_json::Value::Array(routes.cloned().unwrap_or_default());
}

pub async fn run() -> Result<(), Box<dyn std::error::Error>> {
    if !compatible() {
        cleanup_network();
        return Ok(());
    }
    let result = tokio::select! {
        result = async {
            while let RunOutcome::LanChanged = run_inner().await? {
                cleanup_network();
            }
            Ok(())
        } => result,
        _ = async {
            let mut checked = compatibility_stamp();
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                let now = compatibility_stamp();
                if now == checked { continue }
                checked = now;
                if !compatible() { break }
            }
        } => {
            cleanup_network();
            let _ = status(serde_json::json!({"state":"disconnected", "message":"Требуются Forkop 2.3.4 или новее и совместимый Rust X"}));
            stay_stopped();
            Ok(())
        }
    };
    cleanup_network();
    if result.is_err() {
        let _ = status(
            serde_json::json!({"state":"error", "message":"Не удалось запустить нативный Tailscale. Проверьте настройки Rust X."}),
        );
    }
    result
}
async fn run_inner() -> Result<RunOutcome, Box<dyn std::error::Error>> {
    status(serde_json::json!({"state":"connecting"}))?;
    let mut lan_config = sync_lan_config()?;
    let auth = match std::fs::read_to_string(AUTH) {
        Ok(value) => {
            std::fs::remove_file(AUTH)?;
            value.trim().to_owned()
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e.into()),
    };
    let mut config = serde_json::json!({"type":"tailscale", "tag":"luci",
        "hostname":"forkop-router", "state_directory":"/etc/forkop-tailscale",
        "listen_port":41642, "luci_access":true});
    let routerich = match std::fs::read_to_string(CONTROL_SERVER) {
        Ok(provider) if provider.trim() == "routerich" => true,
        Ok(_) => return Err("invalid Tailscale control server".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => return Err(error.into()),
    };
    if routerich {
        config["control_url"] = "https://rc.routerich.ru".into();
        config["state_directory"] = ROUTERICH_STATE.into();
    }
    config["ssh_access"] = Path::new("/etc/forkop-tailscale/ssh-enabled")
        .exists()
        .into();
    if !auth.is_empty() {
        let tailscale_key = auth.starts_with("tskey-auth-");
        if (routerich && tailscale_key) || (!routerich && !tailscale_key) {
            return Err("Tailscale auth key does not match the selected server".into());
        }
        config["auth_key"] = auth.into();
    }
    let exit_enabled = Path::new("/etc/forkop-tailscale/exit-enabled").exists();
    config["advertise_exit_node"] = exit_enabled.into();
    apply_lan_config(&mut config, lan_config.as_ref(), exit_enabled);
    let mut endpoint = Tailscale::build_managed(config.as_object().unwrap(), "tailscale")?;
    let mut delay = 2;
    let shared = loop {
        match endpoint.shared().await {
            Ok(shared) => break shared,
            Err(error) => {
                if error.kind() == std::io::ErrorKind::PermissionDenied {
                    status(serde_json::json!({"state":"error", "message":
                    if error.to_string() == "tailscale: server returned no assigned address" {
                        "Сервер Tailscale не назначил адрес устройству. Проверьте авторизацию и совместимость клиента."
                    } else {
                        "Ключ отклонён или требуется авторизация устройства в Tailscale."
                    }}))?;
                    stay_stopped();
                    return Ok(RunOutcome::Stopped);
                }
                let retry_after = super::session::retry_after(&error);
                let wait = retry_after.unwrap_or_else(|| Duration::from_secs(delay));
                status(
                    serde_json::json!({"state":"reconnecting", "message":"Ожидаем доступ к интернету и серверу Tailscale…",
                        "error_kind":format!("{:?}", error.kind()), "error_reason":safe_failure_reason(&error), "retry_in_seconds":wait.as_secs()}),
                )?;
                if !Path::new("/etc/forkop-tailscale/enabled").exists() {
                    return Ok(RunOutcome::Stopped);
                }
                tokio::time::sleep(wait).await;
                if !Path::new("/etc/forkop-tailscale/enabled").exists() {
                    return Ok(RunOutcome::Stopped);
                }
                if lan_config.is_some()
                    && let Ok(current) = sync_lan_config()
                    && current != lan_config
                {
                    lan_config = current;
                    apply_lan_config(&mut config, lan_config.as_ref(), exit_enabled);
                    endpoint = Tailscale::build_managed(config.as_object().unwrap(), "tailscale")?;
                }
                if retry_after.is_none() {
                    delay = (delay * 2).min(30);
                }
            }
        }
    };
    if routerich {
        std::fs::write(ROUTERICH_REGISTERED, "1")?;
    }
    let helper = |path: &str| {
        std::process::Command::new(path)
            .arg("setup")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    };
    let (mut udp_ready, mut lan_ready, mut exit_ready) = (false, false, false);
    let mut exit_icmp_ready = false;
    let mut synced: Option<(String, std::time::Instant)> = None;
    loop {
        if Path::new("/var/run/forkop/ui-state/tailscale-stopping").exists() {
            break;
        }
        // Run the helpers (a dozen processes each) when the network they set
        // up against changes and every NETWORK_RESYNC; a missing route or
        // tailnet device shows up as a change once it appears.
        let signature = network_signature();
        let due = synced
            .as_ref()
            .is_none_or(|(last, at)| *last != signature || at.elapsed() >= NETWORK_RESYNC);
        if due {
            if lan_config.is_some()
                && matches!(sync_lan_config(), Ok(current) if current != lan_config)
            {
                status(serde_json::json!({"state":"connecting"}))?;
                return Ok(RunOutcome::LanChanged);
            }
            udp_ready = helper("/usr/lib/forkop/tailscale/transport.sh");
            if lan_config.is_some() || exit_enabled {
                (lan_ready, exit_ready, exit_icmp_ready) =
                    std::process::Command::new("/usr/lib/forkop/tailscale/lan.sh")
                        .arg("setup-status")
                        // Older helpers leave the ICMP capability disabled for this request.
                        .arg("exit-icmp-v2")
                        .stderr(std::process::Stdio::null())
                        .output()
                        .map(|output| {
                            forwarding_readiness(
                                output.status.success(),
                                &output.stdout,
                                lan_config.is_some(),
                                exit_enabled,
                            )
                        })
                        .unwrap_or_default();
            }
            synced = Some((signature, std::time::Instant::now()));
        }
        if shared
            .cmd_tx
            .send(super::engine::Cmd::UpdateForwardingReady {
                lan_ready,
                exit_ready,
                exit_icmp_ready,
            })
            .await
            .is_err()
        {
            break;
        }
        let lan_approved_routes = shared
            .approved_lan_routes
            .read()
            .unwrap()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        let forwarding_failed = (lan_config.is_some() || exit_enabled) && !lan_ready && !exit_ready;
        status(
            serde_json::json!({"state":if shared.control_connected.load(Ordering::Relaxed) {"connected"} else {"reconnecting"}, "ip":shared.local_ip().to_string(),
            "udp_ready":udp_ready,"transport":shared.transport.read().unwrap().clone(),
            "stable_tailnet_id":&*shared.stable_tailnet_id.read().unwrap(),
            "lan_ready":lan_ready, "exit_ready":exit_ready, "exit_approved":shared.exit_approved.load(Ordering::Relaxed), "routes_approved":shared.routes_approved.load(Ordering::Relaxed),
            "lan_approved_routes":lan_approved_routes,
            "message":if forwarding_failed {Some("Не удалось настроить передачу трафика Tailscale")} else {None},
            "updated_at":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs()}),
        )?;
        // Service stop kills the process and closes every remote listener.
        if !Path::new("/etc/forkop-tailscale/enabled").exists() {
            break;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    Ok(RunOutcome::Stopped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refreshing_lan_updates_routes_without_changing_registration_config() {
        let mut config = serde_json::json!({"state_directory":"fixture", "auth_key":"fixture"});
        let lan = serde_json::json!({"device":"br-lan", "routes":["172.16.9.0/24"]});
        apply_lan_config(&mut config, Some(&lan), false);
        assert_eq!(config["advertise_routes"], lan["routes"]);
        assert_eq!(config["system_interface"], true);

        apply_lan_config(&mut config, None, true);
        assert_eq!(config["advertise_routes"], serde_json::json!([]));
        assert_eq!(config["system_interface"], true);
        apply_lan_config(&mut config, None, false);
        assert_eq!(config["system_interface"], false);
        assert_eq!(config["auth_key"], "fixture");
        assert_eq!(config["state_directory"], "fixture");
    }

    #[test]
    fn lan_and_exit_readiness_are_independent() {
        assert_eq!(
            forwarding_readiness(true, b"lan=1 exit=0\n", true, true),
            (true, false, false)
        );
        assert_eq!(
            forwarding_readiness(true, b"lan=0 exit=1\n", true, true),
            (false, true, false)
        );
        assert_eq!(
            forwarding_readiness(true, b"lan=1 exit=1\n", false, true),
            (false, true, false)
        );
        assert_eq!(
            forwarding_readiness(true, b"lan=0 exit=0\n", true, true),
            (false, false, false)
        );
        assert_eq!(
            forwarding_readiness(true, b"", true, true),
            (true, true, false)
        );
        assert_eq!(
            forwarding_readiness(false, b"lan=1 exit=1\n", true, true),
            (false, false, false)
        );
        assert_eq!(
            forwarding_readiness(true, b"invalid\n", true, true),
            (false, false, false)
        );
        assert_eq!(
            forwarding_readiness(true, b"lan=0 exit=1 exit_icmp=1\n", true, true),
            (false, true, true)
        );
        assert_eq!(
            forwarding_readiness(true, b"lan=1 exit=1 exit_icmp=1\n", true, false),
            (true, false, false)
        );
        assert_eq!(
            forwarding_readiness(false, b"lan=1 exit=1 exit_icmp=1\n", true, true),
            (false, false, false)
        );
    }

    #[test]
    fn default_route_devices_come_from_both_tables() {
        let ipv4 = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
            wan\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n\
            br-lan\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n";
        let ipv6 = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 pppoe-wan\n\
            fd000000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 br-lan\n";
        let devices: Vec<String> = default_route_devices(ipv4, ipv6).into_iter().collect();
        assert_eq!(devices, ["pppoe-wan", "wan"]);
        assert!(default_route_devices("", "").is_empty());
    }

    #[test]
    fn retry_status_does_not_echo_server_or_transport_secrets() {
        let secret_error = std::io::Error::other("server echoed tskey-auth-test-secret");
        assert_eq!(safe_failure_reason(&secret_error), "Other");
        let local = std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "tailscale: invalid map response",
        );
        assert_eq!(
            safe_failure_reason(&local),
            "tailscale: invalid map response"
        );
    }
}
