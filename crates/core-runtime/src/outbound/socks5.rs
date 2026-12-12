use std::net::{IpAddr, SocketAddr};
use std::{future, io};

use serde_json::{Map, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::time::{Instant, timeout};

use super::dial::{self, DialOptions};
use super::packet::{CloseUdpFlowOnDrop, UdpBridgePolicy, wait_bridge_idle};
use super::proxy::{encode_target_with, server_endpoint};
use super::quic::udp_loopback_pair;
use crate::inbound::{AnyStream, Target, udp::recv_with};

const CONNECT: u8 = 0x01;
const UDP_ASSOCIATE: u8 = 0x03;
const DOMAIN: u8 = 0x03;

pub struct Socks5 {
    server: String,
    port: u16,
    auth: Option<Vec<u8>>,
    pub dial: DialOptions,
}

impl Socks5 {
    pub fn build(obj: &Map<String, Value>, at: &str) -> anyhow::Result<Self> {
        let (server, port) = server_endpoint(obj, at)?;
        let user = obj.get("username").and_then(Value::as_str).unwrap_or("");
        let pass = obj.get("password").and_then(Value::as_str).unwrap_or("");
        let auth = match (user.len(), pass.len()) {
            (0, 0) => None,
            (1..=255, 1..=255) => {
                let mut packet = Vec::with_capacity(3 + user.len() + pass.len());
                packet.extend_from_slice(&[0x01, user.len() as u8]);
                packet.extend_from_slice(user.as_bytes());
                packet.push(pass.len() as u8);
                packet.extend_from_slice(pass.as_bytes());
                Some(packet)
            }
            _ => anyhow::bail!("{at}: invalid SOCKS5 credentials"),
        };
        Ok(Self {
            server,
            port,
            auth,
            dial: DialOptions::parse(obj)?,
        })
    }

    pub async fn connect(&self, target: &Target) -> io::Result<AnyStream> {
        let (stream, _) = self.request(CONNECT, target).await?;
        Ok(Box::new(stream))
    }

    pub async fn connect_udp(&self, target: &Target) -> io::Result<UdpSocket> {
        let mut header = vec![0, 0, 0];
        header.extend(encode_target_with(target, DOMAIN)?);
        // The socket endpoint is still unknown when opening the association.
        let (mut control, bound) = self
            .request(UDP_ASSOCIATE, &Target::Ip(([0, 0, 0, 0], 0).into()))
            .await?;
        let peer_ip = control.peer_addr()?.ip();
        let relay = match bound {
            Target::Ip(addr) if addr.ip().is_unspecified() => SocketAddr::new(peer_ip, addr.port()),
            Target::Ip(addr) => addr,
            Target::Domain(host, port) => dial::resolve_for(
                &host,
                port,
                self.dial.domain_strategy,
                self.dial.domain_resolver.as_deref(),
            )
            .await?
            .into_iter()
            .min_by_key(|addr| addr.is_ipv4() != peer_ip.is_ipv4())
            .ok_or_else(|| io::Error::other("SOCKS5 UDP relay name has no address"))?,
        };
        if relay.port() == 0 {
            return Err(io::Error::other("SOCKS5 UDP relay port is zero"));
        }
        // The largest non-jumbo IP datagram, minus the IP and UDP headers.
        let max_datagram = if relay.is_ipv4() { 65507 } else { 65527 };
        let relay = dial::connect_udp(relay, &self.dial).await?;
        let (local, peer) = udp_loopback_pair().await?;
        let policy = UdpBridgePolicy::current();
        let close_flow = CloseUdpFlowOnDrop(policy.flow_close.clone());
        let target = target.clone();
        tokio::spawn(async move {
            let _close_flow = close_flow;
            let (activity, idle) = watch::channel(Instant::now());
            let mut end = [0];
            let flow_closed = async {
                match policy.flow_close {
                    Some(signal) => signal.wait().await,
                    None => future::pending().await,
                }
            };
            tokio::select! {
                _ = flow_closed => {},
                _ = control.read(&mut end) => {},
                _ = send_datagrams(&peer, &relay, &header, max_datagram, &activity) => {},
                _ = receive_datagrams(&relay, &peer, &target, &activity) => {},
                _ = wait_bridge_idle(idle, policy.timeout) => {},
            }
        });
        Ok(local)
    }

    async fn request(&self, command: u8, target: &Target) -> io::Result<(TcpStream, Target)> {
        let mut request = vec![0x05, command, 0x00];
        request.extend(encode_target_with(target, DOMAIN)?);
        let mut stream = dial::connect_tcp(&self.server, self.port, &self.dial).await?;
        let bound = timeout(self.dial.connect_timeout(), async {
            self.authenticate(&mut stream).await?;
            stream.write_all(&request).await?;
            read_reply(&mut stream).await
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 handshake timed out"))??;
        Ok((stream, bound))
    }

    async fn authenticate(&self, stream: &mut TcpStream) -> io::Result<()> {
        let method = if self.auth.is_some() { 0x02 } else { 0x00 };
        stream.write_all(&[0x05, 0x01, method]).await?;
        let mut selected = [0; 2];
        stream.read_exact(&mut selected).await?;
        if selected != [0x05, method] {
            return Err(io::Error::other(
                "SOCKS5 server rejected the offered method",
            ));
        }
        if let Some(auth) = &self.auth {
            stream.write_all(auth).await?;
            let mut reply = [0; 2];
            stream.read_exact(&mut reply).await?;
            if reply != [0x01, 0x00] {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "SOCKS5 username/password authentication failed",
                ));
            }
        }
        Ok(())
    }
}

async fn read_reply(stream: &mut TcpStream) -> io::Result<Target> {
    let mut reply = [0; 4];
    stream.read_exact(&mut reply).await?;
    if reply[0] != 0x05 || reply[2] != 0x00 {
        return Err(io::Error::other("invalid SOCKS5 reply header"));
    }
    if reply[1] != 0x00 {
        return Err(io::Error::other(format!(
            "SOCKS5 request failed: {}",
            reply[1]
        )));
    }
    match reply[3] {
        0x01 => {
            let mut address = [0; 4];
            stream.read_exact(&mut address).await?;
            let port = stream.read_u16().await?;
            Ok(Target::Ip(SocketAddr::new(IpAddr::from(address), port)))
        }
        0x04 => {
            let mut address = [0; 16];
            stream.read_exact(&mut address).await?;
            let port = stream.read_u16().await?;
            Ok(Target::Ip(SocketAddr::new(IpAddr::from(address), port)))
        }
        DOMAIN => {
            let len = stream.read_u8().await?;
            let mut domain = vec![0; usize::from(len)];
            stream.read_exact(&mut domain).await?;
            let host = String::from_utf8(domain)
                .map_err(|_| io::Error::other("invalid domain in SOCKS5 reply"))?;
            let port = stream.read_u16().await?;
            Ok(Target::Domain(host, port))
        }
        _ => Err(io::Error::other("invalid address type in SOCKS5 reply")),
    }
}

async fn send_datagrams(
    peer: &UdpSocket,
    relay: &UdpSocket,
    header: &[u8],
    max_datagram: usize,
    activity: &watch::Sender<Instant>,
) -> io::Result<()> {
    let mut packet = Vec::new();
    loop {
        recv_with(peer, |payload| {
            packet.clear();
            packet.extend_from_slice(header);
            packet.extend_from_slice(payload);
        })
        .await?;
        if packet.len() <= max_datagram {
            match relay.send(&packet).await {
                Ok(_) => {
                    activity.send_replace(Instant::now());
                }
                // Linux path MTU discovery can refuse a single datagram after
                // encapsulation. Keep the association open for later packets.
                #[cfg(unix)]
                Err(error) if error.raw_os_error() == Some(libc::EMSGSIZE) => {}
                Err(error) => return Err(error),
            }
        }
        if packet.capacity() > 16 * 1024 {
            packet = Vec::new();
        }
    }
}

async fn receive_datagrams(
    relay: &UdpSocket,
    peer: &UdpSocket,
    target: &Target,
    activity: &watch::Sender<Instant>,
) -> io::Result<()> {
    let mut packet = Vec::new();
    loop {
        if recv_with(relay, |data| {
            let Some(payload) = udp_payload(data, target) else {
                return false;
            };
            packet.clear();
            packet.extend_from_slice(payload);
            true
        })
        .await?
        {
            peer.send(&packet).await?;
            activity.send_replace(Instant::now());
            if packet.capacity() > 16 * 1024 {
                packet = Vec::new();
            }
        }
    }
}

fn udp_payload<'a>(data: &'a [u8], target: &Target) -> Option<&'a [u8]> {
    // Both reserved bytes and FRAG must be zero. RFC 1928 permits dropping
    // fragments when reassembly is unsupported.
    let [0, 0, 0, kind, address @ ..] = data else {
        return None;
    };
    let (source, rest) = match *kind {
        0x01 => address.split_at_checked(4)?,
        0x04 => address.split_at_checked(16)?,
        DOMAIN => {
            let (&len, address) = address.split_first()?;
            if len == 0 {
                return None;
            }
            address.split_at_checked(usize::from(len))?
        }
        _ => return None,
    };
    let [port_hi, port_lo, payload @ ..] = rest else {
        return None;
    };
    if u16::from_be_bytes([*port_hi, *port_lo]) != target.port() {
        return None;
    }

    // The local flow can report replies from just this destination. A relay
    // may resolve a hostname itself and report the resulting IP.
    let matches_target = match (target, *kind) {
        (Target::Domain(host, _), DOMAIN) => source.eq_ignore_ascii_case(host.as_bytes()),
        (Target::Domain(..), _) => true,
        (Target::Ip(addr), 0x01) => {
            IpAddr::from(<[u8; 4]>::try_from(source).ok()?) == addr.ip().to_canonical()
        }
        (Target::Ip(addr), 0x04) => {
            IpAddr::from(<[u8; 16]>::try_from(source).ok()?).to_canonical()
                == addr.ip().to_canonical()
        }
        _ => false,
    };
    matches_target.then_some(payload)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::json;
    use tokio::net::TcpListener;

    use super::*;
    use crate::outbound::packet::UDP_BRIDGE_POLICY;

    async fn read_expected(stream: &mut TcpStream, expected: &[u8]) {
        let mut actual = vec![0; expected.len()];
        stream.read_exact(&mut actual).await.unwrap();
        assert_eq!(actual, expected);
    }

    fn client(port: u16, auth: bool) -> Socks5 {
        let mut config = json!({"server": "127.0.0.1", "server_port": port});
        if auth {
            config["username"] = json!("u+");
            config["password"] = json!("p@");
        }
        Socks5::build(config.as_object().unwrap(), "test").unwrap()
    }

    async fn accept_method(stream: &mut TcpStream, auth: bool) {
        let method = if auth { 2 } else { 0 };
        read_expected(stream, &[5, 1, method]).await;
        stream.write_all(&[5, method]).await.unwrap();
        if auth {
            read_expected(stream, b"\x01\x02u+\x02p@").await;
            stream.write_all(&[1, 0]).await.unwrap();
        }
    }

    #[tokio::test]
    async fn connect_carries_data_with_and_without_authentication() {
        timeout(Duration::from_secs(3), async {
            for auth in [false, true] {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let client = client(listener.local_addr().unwrap().port(), auth);
                let server = async {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    accept_method(&mut stream, auth).await;
                    read_expected(&mut stream, b"\x05\x01\x00\x03\x09only.test\x01\xbb")
                        .await;
                    // Bound IPv6 address and immediate data in the same write.
                    stream
                        .write_all(b"\x05\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x1f\x90hello")
                        .await
                        .unwrap();
                    read_expected(&mut stream, b"world").await;
                };
                let relay = async {
                    let target = Target::Domain("only.test".into(), 443);
                    let mut stream = client.connect(&target).await.unwrap();
                    let mut hello = [0; 5];
                    stream.read_exact(&mut hello).await.unwrap();
                    assert_eq!(&hello, b"hello");
                    stream.write_all(b"world").await.unwrap();
                };
                tokio::join!(server, relay);
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn connect_rejects_downgrade_and_unsuccessful_authentication() {
        timeout(Duration::from_secs(3), async {
            for verdict in [None, Some([1, 1]), Some([5, 0])] {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let client = client(listener.local_addr().unwrap().port(), true);
                let server = async {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    read_expected(&mut stream, &[5, 1, 2]).await;
                    if let Some(verdict) = verdict {
                        stream.write_all(&[5, 2]).await.unwrap();
                        read_expected(&mut stream, b"\x01\x02u+\x02p@").await;
                        stream.write_all(&verdict).await.unwrap();
                    } else {
                        stream.write_all(&[5, 0]).await.unwrap();
                    }
                    let mut command = [0; 1];
                    assert_eq!(stream.read(&mut command).await.unwrap(), 0);
                };
                let relay = async {
                    let target = Target::Ip(([127, 0, 0, 1], 443).into());
                    assert!(client.connect(&target).await.is_err());
                };
                tokio::join!(server, relay);
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn udp_datagrams_and_control_lifecycle() {
        timeout(Duration::from_secs(3), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let client = client(listener.local_addr().unwrap().port(), true);
            let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let port = relay.local_addr().unwrap().port().to_be_bytes();
            let server = async {
                let (mut stream, _) = listener.accept().await.unwrap();
                accept_method(&mut stream, true).await;
                read_expected(&mut stream, &[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                // An unspecified relay IP means the TCP server's address.
                stream
                    .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, port[0], port[1]])
                    .await
                    .unwrap();
                let mut packet = [0; 1500];
                let (len, client) = relay.recv_from(&mut packet).await.unwrap();
                assert_eq!(&packet[..len], b"\x00\x00\x00\x03\x09only.test\x00\x35ping");
                // Invalid framing and replies to a different flow are dropped.
                relay
                    .send_to(b"\x00\x00\x01\x01\x7f\x00\x00\x01\x00\x35bad", client)
                    .await
                    .unwrap();
                relay
                    .send_to(b"\x00\x00\x00\x03\x03xy", client)
                    .await
                    .unwrap();
                relay
                    .send_to(b"\x00\x00\x00\x01\x7f\x00\x00\x01\x00\x36bad", client)
                    .await
                    .unwrap();
                relay
                    .send_to(b"\x00\x00\x00\x03\x09else.test\x00\x35bad", client)
                    .await
                    .unwrap();
                relay
                    .send_to(b"\x00\x00\x00\x01\x7f\x00\x00\x01\x00\x35pong", client)
                    .await
                    .unwrap();
                // The bridge should close both directions and the control
                // socket after the last datagram's idle deadline.
                let mut end = [0; 1];
                assert_eq!(stream.read(&mut end).await.unwrap(), 0);
            };
            let receiver = async {
                let target = Target::Domain("only.test".into(), 53);
                let socket = UDP_BRIDGE_POLICY
                    .scope(
                        UdpBridgePolicy {
                            timeout: Duration::from_secs(1),
                            flow_close: None,
                        },
                        client.connect_udp(&target),
                    )
                    .await
                    .unwrap();
                socket.send(b"ping").await.unwrap();
                let mut packet = [0; 8];
                let len = socket.recv(&mut packet).await.unwrap();
                assert_eq!(&packet[..len], b"pong");
            };
            tokio::join!(server, receiver);
        })
        .await
        .unwrap();
    }

    #[test]
    fn udp_payload_matches_connected_destination() {
        let target = Target::Ip("192.0.2.1:53".parse().unwrap());
        let domain = Target::Domain("Only.test".into(), 53);
        for (requested, source, expected) in [
            (&target, target.clone(), true),
            (&target, Target::Ip("192.0.2.1:54".parse().unwrap()), false),
            (&target, Target::Ip("192.0.2.2:53".parse().unwrap()), false),
            (
                &target,
                Target::Ip("[::ffff:192.0.2.1]:53".parse().unwrap()),
                true,
            ),
            (&target, domain.clone(), false),
            (&domain, target.clone(), true),
            (&domain, Target::Domain("only.TEST".into(), 53), true),
            (&domain, Target::Domain("else.test".into(), 53), false),
        ] {
            let mut datagram = vec![0, 0, 0];
            datagram.extend(encode_target_with(&source, DOMAIN).unwrap());
            datagram.extend_from_slice(b"ok");
            assert_eq!(
                udp_payload(&datagram, requested),
                expected.then_some(b"ok".as_slice()),
                "request {requested}, source {source}",
            );
        }
    }
}
