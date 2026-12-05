//! Optional Linux TUN for approved subnet forwarding; absent in LuCI-only mode.
use super::access::{Rule, allows_protocol};
use smoltcp::wire::IpCidr;
use std::sync::Arc;
use std::{
    io,
    net::{IpAddr, Ipv4Addr},
};
use tokio::sync::mpsc;

/// Internet forwarding must not implicitly grant access to LAN, router services
/// or other tailnet nodes. FakeIP pools are deliberately eligible for Forkop.
pub fn internet_destination(dst: IpAddr) -> bool {
    let excluded: &[&str] = match dst {
        IpAddr::V4(_) => &[
            "0.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "224.0.0.0/3",
        ],
        IpAddr::V6(_) => {
            // Forkop's existing IPv6 FakeIP pool is fc00::/18.
            if "fc00::/18"
                .parse::<IpCidr>()
                .unwrap()
                .contains_addr(&dst.into())
            {
                return true;
            }
            &[
                "::/96",
                "::ffff:0:0/96",
                "fc00::/7",
                "fe80::/10",
                "ff00::/8",
            ]
        }
    };
    !excluded
        .iter()
        .any(|r| r.parse::<IpCidr>().unwrap().contains_addr(&dst.into()))
}

pub fn exit_permitted(packet: &[u8], rules: &[Rule]) -> bool {
    let Some((src, dst, len)) = super::mesh::packet_ips(packet) else {
        return false;
    };
    if !internet_destination(dst) {
        return false;
    }
    // Reject fragments and IPv6 extension headers until explicitly supported;
    // transport grants must never be bypassed by an unparsed header.
    let (proto, offset) = match dst {
        IpAddr::V4(_) if packet[0] == 0x45 && packet[6] & 0x3f == 0 && packet[7] == 0 => {
            (packet[9] as u16, 20)
        }
        IpAddr::V6(_) => (packet[6] as u16, 40),
        _ => return false,
    };
    let port = match proto {
        6 if len >= offset + 20 => u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]),
        17 if len >= offset + 8 => u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]),
        1 if src.is_ipv4() && len >= offset + 8 => 0,
        58 if src.is_ipv6() && len >= offset + 8 => 0,
        _ => return false,
    };
    allows_protocol(rules, src, dst, port, proto)
}
fn approved_destination(
    address: IpAddr,
    advertised_routes: &[IpCidr],
    approved_routes: &[IpCidr],
) -> bool {
    if approved_routes.is_empty() {
        return false;
    }
    // Choose the most specific advertisement before checking approval. A broader
    // approved route cannot grant access to a narrower, unapproved advertisement.
    // For equally specific advertisements, an unapproved match takes precedence.
    let destination = address.into();
    let matching_route = advertised_routes
        .iter()
        .filter(|route| route.contains_addr(&destination))
        .max_by_key(|route| (route.prefix_len(), !approved_routes.contains(route)));
    matching_route.is_some_and(|route| approved_routes.contains(route))
}

pub(super) fn reply_permitted(
    packet: &[u8],
    lan_ready: bool,
    exit_ready_and_approved: bool,
    advertised_routes: &[IpCidr],
    approved_routes: &[IpCidr],
    exit_icmp_rules: Option<&[Rule]>,
) -> bool {
    let Some((source, destination, length)) = super::mesh::packet_ips(packet) else {
        return false;
    };
    let from_lan = advertised_routes
        .iter()
        .any(|route| route.contains_addr(&source.into()));
    if from_lan && lan_ready && approved_destination(source, advertised_routes, approved_routes) {
        return true;
    }
    // A private upstream hop can have an address inside an advertised LAN.
    // The v2 helper also verifies conntrack for these overlapping sources.
    exit_ready_and_approved
        && ((!from_lan && internet_destination(source))
            || exit_icmp_rules.is_some_and(|rules| {
                exit_icmp_permitted(
                    &packet[..length],
                    source,
                    destination,
                    advertised_routes,
                    rules,
                )
            }))
}

// The helper verifies conntrack association before the packet reaches the TUN.
// A quote can be truncated to the IP header and eight transport bytes.
fn exit_icmp_permitted(
    packet: &[u8],
    source: IpAddr,
    destination: IpAddr,
    advertised_routes: &[IpCidr],
    rules: &[Rule],
) -> bool {
    let IpAddr::V4(source) = source else {
        return false;
    };
    let [first, second, ..] = source.octets();
    if !(source.is_private() || first == 100 && (64..=127).contains(&second))
        || packet.len() < 56
        || packet[0] != 0x45
        || packet[6] & 0x3f != 0
        || packet[7] != 0
        || packet[9] != 1
        || !matches!((packet[20], packet[21]), (3, 4) | (11, 0))
    {
        return false;
    }

    let original = &packet[28..];
    if original[0] != 0x45 || original[6] & 0x3f != 0 || original[7] != 0 {
        return false;
    }
    let original_source = Ipv4Addr::new(original[12], original[13], original[14], original[15]);
    let original_destination: IpAddr =
        Ipv4Addr::new(original[16], original[17], original[18], original[19]).into();
    if IpAddr::from(original_source) != destination
        || !internet_destination(original_destination)
        || advertised_routes
            .iter()
            .any(|route| route.contains_addr(&original_destination.into()))
    {
        return false;
    }
    let length = u16::from_be_bytes([original[2], original[3]]);
    let protocol = original[9] as u16;
    let port = match protocol {
        6 if length >= 40 => u16::from_be_bytes([original[22], original[23]]),
        17 if length >= 28 => u16::from_be_bytes([original[22], original[23]]),
        1 if length >= 28 && original[20..22] == [8, 0] => 0,
        _ => return false,
    };
    allows_protocol(rules, destination, original_destination, port, protocol)
}

pub fn permitted(
    packet: &[u8],
    advertised_routes: &[IpCidr],
    approved_routes: &[IpCidr],
    rules: &[Rule],
) -> bool {
    let Some((src, dst, len)) = super::mesh::packet_ips(packet) else {
        return false;
    };
    if !approved_destination(dst, advertised_routes, approved_routes) {
        return false;
    }
    if !matches!(dst, IpAddr::V4(_))
        || packet[0] != 0x45
        || len < 20
        || packet[6] & 0x3f != 0
        || packet[7] != 0
    {
        return false;
    }
    let proto = packet[9] as u16;
    let port = match proto {
        6 if len >= 40 => u16::from_be_bytes([packet[22], packet[23]]),
        17 if len >= 28 => u16::from_be_bytes([packet[22], packet[23]]),
        1 if len >= 28 => 0,
        _ => return false,
    };
    allows_protocol(rules, src, dst, port, proto)
}
#[cfg(target_os = "linux")]
pub struct LanTun {
    fd: tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>,
}

#[cfg(target_os = "linux")]
impl LanTun {
    pub fn open() -> io::Result<Self> {
        use std::os::fd::{AsRawFd, FromRawFd};
        let fd = unsafe {
            libc::open(
                c"/dev/net/tun".as_ptr(),
                libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
        let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
        for (i, b) in b"forkop-tslan".iter().enumerate() {
            req.ifr_name[i] = *b as libc::c_char;
        }
        req.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
        if unsafe { libc::ioctl(fd.as_raw_fd(), libc::TUNSETIFF as _, &req) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            fd: tokio::io::unix::AsyncFd::new(fd)?,
        })
    }
    pub fn write(&self, bytes: &[u8]) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        let n = unsafe {
            libc::write(
                self.fd.get_ref().as_raw_fd(),
                bytes.as_ptr().cast(),
                bytes.len(),
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if n as usize != bytes.len() {
            return Err(io::Error::other("short TUN write"));
        }
        Ok(())
    }
    fn read_packet(fd: &std::os::fd::OwnedFd) -> io::Result<Vec<u8>> {
        use std::os::fd::AsRawFd;
        let mut bytes = vec![0; 1280];
        let n = unsafe { libc::read(fd.as_raw_fd(), bytes.as_mut_ptr().cast(), bytes.len()) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "TUN closed"));
        }
        bytes.truncate(n as usize);
        Ok(bytes)
    }
    pub fn read(&self) -> io::Result<Option<Vec<u8>>> {
        match self
            .fd
            .try_io(tokio::io::Interest::READABLE, Self::read_packet)
        {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e),
        }
    }
    pub(super) fn read_direct(&self) -> io::Result<Option<Vec<u8>>> {
        // Check the kernel queue even if the async readiness event is still pending.
        match Self::read_packet(self.fd.get_ref()) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(error),
        }
    }
    pub(super) fn start_reader(self: &Arc<Self>, batch_size: usize) -> Option<TunReader> {
        if tokio::runtime::Handle::current().metrics().num_workers() == 1 {
            return None;
        }
        Some(self.spawn_reader(batch_size))
    }
    fn spawn_reader(self: &Arc<Self>, batch_size: usize) -> TunReader {
        let tun = Arc::clone(self);
        let (send, batches) = mpsc::channel(2);
        let task = tokio::spawn(async move {
            // Reserve capacity before reading so the reader cannot build an
            // additional backlog when the mesh is blocked on UDP or DERP.
            while let Ok(permit) = send.reserve().await {
                let Ok(mut ready) = tun.fd.readable().await else {
                    break;
                };
                let mut batch = Vec::with_capacity(batch_size);
                let mut failed = false;
                for _ in 0..batch_size {
                    match ready.try_io(|fd| Self::read_packet(fd.get_ref())) {
                        Ok(Ok(packet)) => batch.push(packet),
                        Ok(Err(_)) => {
                            failed = true;
                            break;
                        }
                        Err(_) => break,
                    }
                }
                if !batch.is_empty() {
                    permit.send(batch);
                }
                if failed {
                    break;
                }
            }
        });
        TunReader {
            batches,
            pending: None,
            task,
        }
    }
    pub async fn readable(&self) -> io::Result<()> {
        let _ready = self.fd.readable().await?;
        Ok(())
    }
}
#[cfg(not(target_os = "linux"))]
pub struct LanTun;
#[cfg(not(target_os = "linux"))]
impl LanTun {
    pub fn open() -> io::Result<Self> {
        Err(io::Error::other("LAN forwarding requires Linux"))
    }
    pub fn write(&self, _: &[u8]) -> io::Result<()> {
        Ok(())
    }
    pub fn read(&self) -> io::Result<Option<Vec<u8>>> {
        Ok(None)
    }
    pub(super) fn read_direct(&self) -> io::Result<Option<Vec<u8>>> {
        Ok(None)
    }
    pub(super) fn start_reader(self: &Arc<Self>, _: usize) -> Option<TunReader> {
        None
    }
    pub async fn readable(&self) -> io::Result<()> {
        std::future::pending().await
    }
}

pub(super) struct TunReader {
    batches: mpsc::Receiver<Vec<Vec<u8>>>,
    pending: Option<Vec<Vec<u8>>>,
    task: tokio::task::JoinHandle<()>,
}

impl TunReader {
    pub(super) fn try_recv(&mut self) -> Result<Vec<Vec<u8>>, mpsc::error::TryRecvError> {
        match self.pending.take() {
            Some(batch) => Ok(batch),
            None => self.batches.try_recv(),
        }
    }

    pub(super) async fn wait(&mut self) {
        if self.pending.is_none() {
            self.pending = self.batches.recv().await;
        }
    }

    pub(super) async fn stop(mut self) {
        self.task.abort();
        let _ = (&mut self.task).await;
    }
}

impl Drop for TunReader {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn tun_readiness_wakes_on_packets_and_clears_after_draining() {
        let (left, right) = std::os::unix::net::UnixDatagram::pair().unwrap();
        left.set_nonblocking(true).unwrap();
        right.set_nonblocking(true).unwrap();
        let tun = LanTun {
            fd: tokio::io::unix::AsyncFd::new(std::os::fd::OwnedFd::from(left)).unwrap(),
        };
        right.send(b"already queued").unwrap();
        assert_eq!(tun.read_direct().unwrap().unwrap(), b"already queued");
        assert!(tun.read_direct().unwrap().is_none());
        assert!(tun.read().unwrap().is_none());
        right.send(b"packet").unwrap();
        tokio::time::timeout(std::time::Duration::from_millis(100), tun.readable())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(tun.read().unwrap().unwrap(), b"packet");
        assert!(tun.read().unwrap().is_none());
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(10), tun.readable())
                .await
                .is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn tun_reader_bounds_backlog_and_drops_pending_batches_on_stop() {
        use std::time::Duration;

        let (left, right) = std::os::unix::net::UnixDatagram::pair().unwrap();
        left.set_nonblocking(true).unwrap();
        let tun = Arc::new(LanTun {
            fd: tokio::io::unix::AsyncFd::new(std::os::fd::OwnedFd::from(left)).unwrap(),
        });
        let reader = tun.spawn_reader(2);
        for sequence in 0u8..8 {
            right.send(&[sequence]).unwrap();
        }
        tokio::time::timeout(Duration::from_secs(1), async {
            while reader.batches.len() < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        reader.stop().await;
        assert_eq!(Arc::strong_count(&tun), 1);

        // A full queue prevented any additional packets being read, and
        // reopening the reader cannot return packets from the old queue.
        let mut reader = tun.spawn_reader(2);
        for expected in [[4u8, 5], [6, 7]] {
            tokio::time::timeout(Duration::from_secs(1), reader.wait())
                .await
                .unwrap();
            assert_eq!(reader.try_recv().unwrap(), expected.map(|byte| vec![byte]));
        }
        reader.stop().await;
        assert_eq!(Arc::strong_count(&tun), 1);
        assert!(tun.read().unwrap().is_none());
    }

    #[test]
    fn exit_does_not_grant_lan_tailnet_or_special_networks() {
        for ip in [
            "0.0.0.0",
            "127.0.0.1",
            "10.0.0.1",
            "172.16.1.2",
            "192.168.1.1",
            "100.100.100.100",
            "169.254.1.1",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::ffff:192.168.1.1",
            "fd7a:115c:a1e0::1",
            "fd26:4417:c71c::1",
            "fe80::1",
            "ff02::1",
        ] {
            assert!(!internet_destination(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "1.1.1.1",
            "8.8.8.8",
            "198.18.1.1",
            "2606:4700:4700::1111",
            "fc00::1234",
        ] {
            assert!(internet_destination(ip.parse().unwrap()), "{ip}");
        }
    }
    #[test]
    fn exit_ipv4_ipv6_obeys_grants_and_rejects_fragments() {
        let rules: Vec<Rule> = serde_json::from_value(serde_json::json!([{"SrcIPs":["100.64.0.0/10", "fd7a:115c:a1e0::/48"],"IPProto":[17],"DstPorts":[{"IP":"*","Ports":{"First":53,"Last":53}}]}])).unwrap();
        let mut packet = vec![0; 28];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&28u16.to_be_bytes());
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[100, 64, 0, 2]);
        packet[16..20].copy_from_slice(&[1, 1, 1, 1]);
        packet[22..24].copy_from_slice(&53u16.to_be_bytes());
        assert!(exit_permitted(&packet, &rules));
        assert!(!exit_permitted(&packet, &[]));
        packet[22..24].copy_from_slice(&443u16.to_be_bytes());
        assert!(!exit_permitted(&packet, &rules));
        packet[22..24].copy_from_slice(&53u16.to_be_bytes());
        packet[6] = 0x20;
        assert!(!exit_permitted(&packet, &rules));
        let mut v6 = vec![0; 48];
        v6[0] = 0x60;
        v6[4..6].copy_from_slice(&8u16.to_be_bytes());
        v6[6] = 17;
        v6[8..24].copy_from_slice(
            &"fd7a:115c:a1e0::2"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        v6[24..40].copy_from_slice(
            &"2606:4700:4700::1111"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        v6[42..44].copy_from_slice(&53u16.to_be_bytes());
        assert!(exit_permitted(&v6, &rules));
        v6[6] = 44;
        assert!(!exit_permitted(&v6, &rules));
    }
    #[test]
    fn subnet_acl_rejects_other_destinations_protocols_and_fragments() {
        let rules: Vec<Rule> = serde_json::from_value(serde_json::json!([{"SrcIPs":["100.64.0.0/10"],"IPProto":[17],"DstPorts":[{"IP":"192.168.1.0/24","Ports":{"First":53,"Last":53}}]}])).unwrap();
        let routes = vec!["192.168.1.0/24".parse().unwrap()];
        let mut packet = vec![0; 28];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&28u16.to_be_bytes());
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[100, 64, 0, 2]);
        packet[16..20].copy_from_slice(&[192, 168, 1, 2]);
        packet[22..24].copy_from_slice(&53u16.to_be_bytes());
        assert!(permitted(&packet, &routes, &routes, &rules));
        assert!(!permitted(&packet, &routes, &routes, &[]));
        packet[22..24].copy_from_slice(&54u16.to_be_bytes());
        assert!(!permitted(&packet, &routes, &routes, &rules));
        packet[22..24].copy_from_slice(&53u16.to_be_bytes());
        packet[16] = 8;
        assert!(!permitted(&packet, &routes, &routes, &rules));
        packet[16] = 192;
        packet[6] = 0x20;
        assert!(!permitted(&packet, &routes, &routes, &rules));
    }

    #[test]
    fn subnet_approvals_apply_independently_to_the_most_specific_route() {
        let rules: Vec<Rule> = serde_json::from_value(serde_json::json!([{
            "SrcIPs": ["100.64.0.0/10"],
            "DstPorts": [{"IP":"192.168.0.0/16","Ports":{"First":53,"Last":53}}]
        }]))
        .unwrap();
        let broad = "192.168.0.0/16".parse().unwrap();
        let nested = "192.168.1.0/24".parse().unwrap();
        let separate = "192.168.2.0/24".parse().unwrap();
        let routes = [nested, broad, separate];
        let mut packet = [0; 28];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&28u16.to_be_bytes());
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[100, 64, 0, 2]);
        packet[16..20].copy_from_slice(&[192, 168, 1, 2]);
        packet[22..24].copy_from_slice(&53u16.to_be_bytes());

        assert!(permitted(&packet, &routes, &[nested], &rules));
        assert!(!permitted(&packet, &routes, &[broad], &rules));
        assert!(!permitted(&packet, &routes, &[separate], &rules));
        packet[18] = 2;
        assert!(permitted(&packet, &routes, &[separate], &rules));
        assert!(!permitted(&packet, &routes, &[nested], &rules));
        packet[18] = 3;
        assert!(permitted(&packet, &routes, &[broad], &rules));
        assert!(!permitted(&packet, &routes, &[], &rules));
    }

    #[test]
    fn queued_replies_require_current_readiness_and_approval() {
        let broad = "192.168.0.0/16".parse().unwrap();
        let nested = "192.168.1.0/24".parse().unwrap();
        let public_advertised = "1.1.1.0/24".parse().unwrap();
        let advertised = [broad, nested, public_advertised];
        let mut packet = [0; 28];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&28u16.to_be_bytes());
        packet[9] = 17;
        packet[16..20].copy_from_slice(&[100, 64, 0, 2]);

        packet[12..16].copy_from_slice(&[192, 168, 1, 2]);
        assert!(reply_permitted(
            &packet,
            true,
            false,
            &advertised,
            &[nested],
            None,
        ));
        assert!(!reply_permitted(
            &packet,
            true,
            false,
            &advertised,
            &[broad],
            None,
        ));
        assert!(!reply_permitted(
            &packet,
            true,
            true,
            &advertised,
            &[broad],
            None
        ));
        assert!(!reply_permitted(
            &packet,
            false,
            true,
            &advertised,
            &[nested],
            None,
        ));

        packet[12..16].copy_from_slice(&[1, 1, 1, 1]);
        assert!(!reply_permitted(
            &packet,
            true,
            true,
            &advertised,
            &[],
            None
        ));
        packet[12..16].copy_from_slice(&[8, 8, 8, 8]);
        assert!(reply_permitted(
            &packet,
            false,
            true,
            &advertised,
            &[],
            None
        ));
        assert!(!reply_permitted(
            &packet,
            true,
            false,
            &advertised,
            &[broad],
            None,
        ));
        packet[12..16].copy_from_slice(&[10, 0, 0, 2]);
        assert!(!reply_permitted(
            &packet,
            true,
            true,
            &advertised,
            &[broad],
            None
        ));
    }

    #[test]
    fn exit_icmp_errors_require_the_guard_and_current_exit_grant() {
        let rules: Vec<Rule> = serde_json::from_value(serde_json::json!([{
            "SrcIPs": ["100.64.1.2/32"],
            "IPProto": [17],
            "DstPorts": [{"IP":"203.0.113.0/24","Ports":{"First":25442,"Last":25442}}]
        }]))
        .unwrap();
        let mut packet = [0; 56];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&56u16.to_be_bytes());
        packet[9] = 1;
        packet[12..16].copy_from_slice(&[100, 72, 16, 1]);
        packet[16..20].copy_from_slice(&[100, 64, 1, 2]);
        packet[20..22].copy_from_slice(&[3, 4]);
        packet[28] = 0x45;
        packet[30..32].copy_from_slice(&1028u16.to_be_bytes());
        packet[37] = 17;
        packet[40..44].copy_from_slice(&[100, 64, 1, 2]);
        packet[44..48].copy_from_slice(&[203, 0, 113, 2]);
        packet[50..52].copy_from_slice(&25442u16.to_be_bytes());
        let allowed = |packet: &[u8]| reply_permitted(packet, false, true, &[], &[], Some(&rules));
        assert!(allowed(&packet));
        assert!(!reply_permitted(&packet, false, true, &[], &[], None));
        assert!(!reply_permitted(
            &packet,
            false,
            false,
            &[],
            &[],
            Some(&rules)
        ));
        assert!(!reply_permitted(&packet, false, true, &[], &[], Some(&[])));

        let advertised = ["203.0.113.0/24".parse().unwrap()];
        assert!(!reply_permitted(
            &packet,
            true,
            true,
            &advertised,
            &[],
            Some(&rules)
        ));
        let advertised = ["100.72.16.0/24".parse().unwrap()];
        assert!(reply_permitted(
            &packet,
            false,
            true,
            &advertised,
            &[],
            Some(&rules)
        ));
        assert!(!reply_permitted(
            &packet,
            true,
            true,
            &advertised,
            &[],
            None
        ));
        assert!(!reply_permitted(
            &packet,
            false,
            true,
            &advertised,
            &[],
            Some(&[])
        ));

        packet[12..16].copy_from_slice(&[192, 168, 1, 1]);
        packet[20..22].copy_from_slice(&[11, 0]);
        assert!(allowed(&packet));
        assert!(!allowed(&packet[..55]));
        packet[21] = 1;
        assert!(!allowed(&packet));
        packet[21] = 0;
        packet[43] = 3;
        assert!(!allowed(&packet));
        packet[43] = 2;
        packet[35] = 1;
        assert!(!allowed(&packet));
        packet[35] = 0;
        packet[51] ^= 1;
        assert!(!allowed(&packet));
    }
}
