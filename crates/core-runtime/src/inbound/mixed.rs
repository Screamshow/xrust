use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use crate::inbound::udp::{DEFAULT_UDP_TIMEOUT, DatagramFrame, UdpHub};
use crate::inbound::{
    ClientConn, Target, network_includes_udp, pump_conn_tracked_owned, require_u16,
    socks_failure_reply, socks_success_reply,
};
use crate::logging;
use crate::route::{ConnContext, Decision, Router, hijack_routed_dns};

/// Which protocols a listener of this shape speaks. `mixed` (and `socks`, which
/// is bound as one) answers both; the plain `http` inbound refuses SOCKS.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Flavor {
    Mixed,
    Http,
}

impl Flavor {
    fn name(self) -> &'static str {
        match self {
            Flavor::Mixed => "mixed",
            Flavor::Http => "http",
        }
    }
}

/// mixed inbound: SOCKS4/4a/5 + HTTP CONNECT on one port (and, with a flavor,
/// the same listener as the plain `socks` or `http` inbound).
pub struct Mixed {
    listener: TcpListener,
    tag: String,
    users: Vec<(String, String)>,
    router: Arc<Router>,
    /// Shared UDP ASSOCIATE relay hub (`network` allows UDP).
    udp: Option<Arc<UdpHub>>,
    flavor: Flavor,
}

impl Mixed {
    pub async fn bind(obj: &Value, router: Arc<Router>) -> anyhow::Result<Self> {
        Self::bind_as(obj, router, Flavor::Mixed).await
    }

    pub async fn bind_as(obj: &Value, router: Arc<Router>, flavor: Flavor) -> anyhow::Result<Self> {
        let obj = obj
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("inbound: must be an object"))?;
        let tag = obj
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or(flavor.name());
        let at = format!("inbound[{tag}]");
        let port = require_u16(obj, "listen_port", &at)?;
        let host = obj
            .get("listen")
            .and_then(Value::as_str)
            .unwrap_or("127.0.0.1");
        let ip: IpAddr = host
            .parse()
            .map_err(|_| anyhow::anyhow!("{at}: invalid listen address {host:?}"))?;
        let listener = super::bind_tcp(SocketAddr::new(ip, port))?;
        let users = obj
            .get("users")
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .filter_map(|u| {
                        let username = u.get("username")?.as_str()?.to_string();
                        let password = u.get("password")?.as_str()?.to_string();
                        Some((username, password))
                    })
                    .collect()
            })
            .unwrap_or_default();
        logging::info(format_args!(
            "inbound {}[{tag}] listening at {ip}:{port}",
            flavor.name()
        ));
        // an HTTP-only listener has no UDP ASSOCIATE to serve
        let udp = (flavor != Flavor::Http && network_includes_udp(obj)).then(|| {
            UdpHub::new(
                Arc::clone(&router),
                DEFAULT_UDP_TIMEOUT,
                DatagramFrame::Socks,
            )
        });
        Ok(Self {
            listener,
            tag: tag.to_string(),
            users,
            router,
            udp,
            flavor,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub async fn serve(self) {
        loop {
            match self.listener.accept().await {
                Ok((stream, peer)) => {
                    let _ = stream.set_nodelay(true);
                    super::keep_alive_accepted(&stream);
                    let router = Arc::clone(&self.router);
                    let users = self.users.clone();
                    let tag = self.tag.clone();
                    let udp = self.udp.clone();
                    let flavor = self.flavor;
                    tokio::spawn(async move {
                        if let Err(err) =
                            handle_conn(stream, peer, &tag, &users, &router, udp.as_ref(), flavor)
                                .await
                        {
                            logging::debug(format_args!("mixed[{tag}] {peer}: {err}"));
                        }
                    });
                }
                Err(err) => {
                    super::serve_stalled(&format!("mixed[{}] accept", self.tag), &err).await;
                }
            }
        }
    }
}

async fn handle_conn(
    mut stream: TcpStream,
    peer: SocketAddr,
    tag: &str,
    users: &[(String, String)],
    router: &Arc<Router>,
    udp: Option<&Arc<UdpHub>>,
    flavor: Flavor,
) -> io::Result<()> {
    let mut first = [0u8; 1];
    stream.read_exact(&mut first).await?;
    match first[0] {
        0x05 if flavor != Flavor::Http => socks5(stream, peer, tag, users, router, udp).await,
        0x04 if flavor != Flavor::Http => socks4(stream, peer, tag, users, router).await,
        0x04 | 0x05 => Err(io::Error::other("socks request on an http inbound")),
        byte => super::http_proxy::serve(stream, byte, peer, tag, users, router).await,
    }
}

/// SOCKS4 / SOCKS4a CONNECT: `[4][1][port:2][ip:4][userid]\0`, and for 4a an ip
/// of `0.0.0.x` followed by `[domain]\0`. The reply is `[0][code][port:2][ip:4]`
/// with 90 for granted and 91 for rejected, written once the upstream is up.
/// With users configured the userid has to name a user whose password is empty,
/// because SOCKS4 has nowhere to put one (the reference verifies `(userid, "")`).
async fn socks4(
    mut stream: TcpStream,
    peer: SocketAddr,
    tag: &str,
    users: &[(String, String)],
    router: &Arc<Router>,
) -> io::Result<()> {
    const GRANTED: u8 = 90;
    const REJECTED: u8 = 91;
    let mut head = [0u8; 7];
    stream.read_exact(&mut head).await?;
    // best effort: the client may be gone already
    async fn reject(stream: &mut TcpStream) {
        let _ = stream.write_all(&[0u8, REJECTED, 0, 0, 0, 0, 0, 0]).await;
    }
    if head[0] != 1 {
        reject(&mut stream).await;
        return Err(io::Error::other("only CONNECT is supported"));
    }
    let port = u16::from_be_bytes([head[1], head[2]]);
    let ip = [head[3], head[4], head[5], head[6]];
    let userid = read_cstring(&mut stream).await?;
    let domain = if ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] != 0 {
        Some(read_cstring(&mut stream).await?)
    } else {
        None
    };
    let mut auth_user = None;
    if !users.is_empty() {
        let name = String::from_utf8_lossy(&userid).into_owned();
        if !users.iter().any(|(u, p)| *u == name && p.is_empty()) {
            reject(&mut stream).await;
            return Err(io::Error::other("auth failed"));
        }
        auth_user = Some(name);
    }
    let target = match domain {
        Some(host) => Target::Domain(
            String::from_utf8(host).map_err(|_| io::Error::other("bad domain"))?,
            port,
        ),
        None => Target::Ip(SocketAddr::new(IpAddr::V4(ip.into()), port)),
    };
    let granted = [0u8, GRANTED, head[1], head[2], ip[0], ip[1], ip[2], ip[3]];

    // no lazy SOCKS5 reply on this connection: the reply is ours to write
    let mut client = ClientConn::http(stream);
    let mut ctx = ConnContext::new(tag, peer, target, "tcp");
    ctx.auth_user = auth_user;
    let generation = router.generation();
    let decision = match generation.scope(router.route(&mut client, &mut ctx)).await {
        Ok(decision) => decision,
        Err(err) => {
            let _ = client
                .write_all(&[0u8, REJECTED, head[1], head[2], ip[0], ip[1], ip[2], ip[3]])
                .await;
            return Err(err);
        }
    };
    match decision {
        Decision::HijackDns => {
            client.write_all(&granted).await?;
            hijack_routed_dns(&mut client, &ctx, router, generation).await
        }
        Decision::Outbound(idx) => {
            let dest = ctx.destination.clone();
            let connected = generation
                .scope(super::connect_tracked(router, idx, &ctx))
                .await;
            drop(generation);
            match connected {
                Ok((conn, tracker)) => {
                    client.write_all(&granted).await?;
                    logging::info(format_args!("socks[{tag}] {peer} CONNECT {dest}"));
                    pump_conn_tracked_owned(
                        client,
                        conn,
                        std::mem::take(&mut ctx.sniff_prefix),
                        Some(&tracker),
                    )
                    .await
                }
                Err(err) => {
                    let _ = client
                        .write_all(&[0u8, REJECTED, head[1], head[2], ip[0], ip[1], ip[2], ip[3]])
                        .await;
                    Err(err)
                }
            }
        }
    }
}

/// A NUL-terminated field of a SOCKS4 request, without the NUL. Capped, because
/// the peer controls how long it runs.
async fn read_cstring(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    const MAX: usize = 1024;
    let mut out = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        stream.read_exact(&mut byte).await?;
        if byte[0] == 0 {
            return Ok(out);
        }
        if out.len() >= MAX {
            return Err(io::Error::other("socks4 field too long"));
        }
        out.push(byte[0]);
    }
}

async fn socks5(
    mut stream: TcpStream,
    peer: SocketAddr,
    tag: &str,
    users: &[(String, String)],
    router: &Arc<Router>,
    udp: Option<&Arc<UdpHub>>,
) -> io::Result<()> {
    let mut greeting = vec![0x05];
    let mut nmethods = [0u8; 1];
    stream.read_exact(&mut nmethods).await?;
    let mut methods = vec![0u8; usize::from(nmethods[0])];
    stream.read_exact(&mut methods).await?;
    greeting.extend_from_slice(&methods);

    let auth_ok = if users.is_empty() {
        methods.contains(&0x00)
    } else {
        methods.contains(&0x02)
    };
    if !auth_ok {
        stream.write_all(&[0x05, 0xFF]).await?;
        return Err(io::Error::other("no acceptable auth method"));
    }

    let mut auth_user: Option<String> = None;
    if users.is_empty() {
        stream.write_all(&[0x05, 0x00]).await?;
    } else {
        stream.write_all(&[0x05, 0x02]).await?;
        let mut head = [0u8; 2];
        stream.read_exact(&mut head).await?;
        if head[0] != 0x01 {
            stream.write_all(&[0x01, 0x01]).await?;
            return Err(io::Error::other("unsupported auth subnegotiation"));
        }
        let mut username = vec![0u8; usize::from(head[1])];
        stream.read_exact(&mut username).await?;
        let mut plen = [0u8; 1];
        stream.read_exact(&mut plen).await?;
        let mut password = vec![0u8; usize::from(plen[0])];
        stream.read_exact(&mut password).await?;
        let ok = users.iter().any(|(u, p)| {
            u.as_bytes() == username.as_slice() && p.as_bytes() == password.as_slice()
        });
        stream.write_all(&[0x01, u8::from(!ok)]).await?;
        if !ok {
            return Err(io::Error::other("auth failed"));
        }
        auth_user = String::from_utf8(username).ok();
    }

    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Err(io::Error::other("bad socks version in request"));
    }
    if head[1] == 0x03 {
        // UDP ASSOCIATE — the requested address is only a client hint; the
        // relay replies from its own socket and reads the real source from
        // each datagram (reference socks inbound `ListenPacket`).
        consume_socks_addr(&mut stream, head[3]).await?;
        let hub = match udp {
            Some(hub) => Arc::clone(hub),
            None => {
                stream.write_all(&socks_failure_reply(0x07)).await?;
                return Err(io::Error::other("udp not enabled in network field"));
            }
        };
        return socks_udp_associate(stream, peer, tag, hub).await;
    }
    if head[1] != 0x01 {
        stream.write_all(&socks_failure_reply(0x07)).await?;
        return Err(io::Error::other("only CONNECT is supported"));
    }
    let target = match head[3] {
        0x01 => {
            let mut raw = [0u8; 6];
            stream.read_exact(&mut raw).await?;
            let ip = IpAddr::V4(std::net::Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]));
            let port = u16::from_be_bytes([raw[4], raw[5]]);
            Target::Ip(SocketAddr::new(ip, port))
        }
        0x04 => {
            let mut raw = [0u8; 18];
            stream.read_exact(&mut raw).await?;
            let ip = IpAddr::V6(std::net::Ipv6Addr::from(
                <[u8; 16]>::try_from(&raw[0..16]).expect("fixed slice"),
            ));
            let port = u16::from_be_bytes([raw[16], raw[17]]);
            Target::Ip(SocketAddr::new(ip, port))
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut host = vec![0u8; usize::from(len[0])];
            stream.read_exact(&mut host).await?;
            let mut port_raw = [0u8; 2];
            stream.read_exact(&mut port_raw).await?;
            let host = String::from_utf8(host).map_err(|_| io::Error::other("bad domain"))?;
            Target::Domain(host, u16::from_be_bytes(port_raw))
        }
        _ => {
            stream
                .write_all(&crate::inbound::socks_failure_reply(0x08))
                .await?;
            return Err(io::Error::other("unsupported address type"));
        }
    };

    let local = stream.local_addr()?;
    let mut client = ClientConn::socks(stream, socks_success_reply(local));
    let mut ctx = ConnContext::new(tag, peer, target, "tcp");
    ctx.auth_user = auth_user;

    let generation = router.generation();
    let decision = match generation.scope(router.route(&mut client, &mut ctx)).await {
        Ok(decision) => decision,
        Err(err) => {
            let _ = client.fail(&err).await;
            return Err(err);
        }
    };

    match decision {
        Decision::HijackDns => {
            logging::info(format_args!(
                "mixed[{tag}] {peer} HIJACK-DNS {}",
                ctx.destination
            ));
            hijack_routed_dns(&mut client, &ctx, router, generation).await
        }
        Decision::Outbound(idx) => {
            let dest = ctx.destination.clone();
            let connected = generation
                .scope(super::connect_tracked(router, idx, &ctx))
                .await;
            drop(generation);
            match connected {
                Ok((conn, tracker)) => {
                    // The reference reports handshake success to the client
                    // connection the moment the upstream is up (route/conn.go,
                    // `N.ReportConnHandshakeSuccess`), not on the first payload.
                    // A client that waits for this reply before sending anything --
                    // curl through SOCKS, every browser -- would otherwise wait for
                    // a reply that only its own first packet can trigger.
                    client.established().await?;
                    logging::info(format_args!("mixed[{tag}] {peer} CONNECT {dest}"));
                    pump_conn_tracked_owned(
                        client,
                        conn,
                        std::mem::take(&mut ctx.sniff_prefix),
                        Some(&tracker),
                    )
                    .await
                }
                Err(err) => {
                    let _ = client.fail(&err).await;
                    Err(err)
                }
            }
        }
    }
}

/// Consume a SOCKS5 address (ATYP + addr + port) from the control stream;
/// the ASSOCIATE hint is informational only (reference socks inbound).
async fn consume_socks_addr(stream: &mut TcpStream, atyp: u8) -> io::Result<()> {
    match atyp {
        0x01 => {
            let mut raw = [0u8; 6];
            stream.read_exact(&mut raw).await?;
        }
        0x04 => {
            let mut raw = [0u8; 18];
            stream.read_exact(&mut raw).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut rest = vec![0u8; usize::from(len[0]) + 2];
            stream.read_exact(&mut rest).await?;
        }
        _ => {
            stream.write_all(&socks_failure_reply(0x08)).await?;
            return Err(io::Error::other("unsupported address type"));
        }
    }
    Ok(())
}

/// SOCKS5 UDP ASSOCIATE: answer with a relay socket, pump datagrams through
/// the shared hub, and tear the association down when the control
/// connection closes (RFC 1928 §7).
async fn socks_udp_associate(
    mut stream: TcpStream,
    peer: SocketAddr,
    tag: &str,
    hub: Arc<UdpHub>,
) -> io::Result<()> {
    let local = stream.local_addr()?;
    let relay = Arc::new(UdpSocket::bind(SocketAddr::new(local.ip(), 0)).await?);
    let relay_addr = relay.local_addr()?;
    let bnd_ip = if local.ip().is_unspecified() {
        peer.ip()
    } else {
        local.ip()
    };
    let bnd = SocketAddr::new(bnd_ip, relay_addr.port());
    stream.write_all(&socks_success_reply(bnd)).await?;
    logging::info(format_args!("mixed[{tag}] UDP ASSOCIATE relay {bnd}"));

    let association = hub.socks_association(&relay);
    let forward = async {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let (n, source) = relay.recv_from(&mut buf).await?;
            let Some((target, offset)) = parse_socks_udp_datagram(&buf[..n]) else {
                logging::debug(format_args!(
                    "mixed[{tag}] udp relay: invalid datagram ({n}B)"
                ));
                continue;
            };
            if let Err(err) = association
                .forward(source, target, &buf[offset..n], tag)
                .await
            {
                logging::debug(format_args!("mixed[{tag}] udp relay {source}: {err}"));
            }
        }
    };

    let control = async {
        let mut discard = [0u8; 64];
        while matches!(stream.read(&mut discard).await, Ok(n) if n != 0) {}
    };
    tokio::select! {
        biased;
        _ = control => Ok(()),
        result = forward => result,
    }
}

/// `[RSV][RSV][FRAG][ATYP][ADDR][PORT][payload]` → (destination, payload
/// offset). The router receives the original SOCKS address.
fn parse_socks_udp_datagram(data: &[u8]) -> Option<(Target, usize)> {
    if data.len() < 4 || data[0] != 0 || data[1] != 0 || data[2] != 0 {
        return None;
    }
    let (ip, offset) = match data[3] {
        0x01 => {
            if data.len() < 10 {
                return None;
            }
            let octets: [u8; 4] = data[4..8].try_into().ok()?;
            (IpAddr::V4(octets.into()), 8)
        }
        0x04 => {
            if data.len() < 22 {
                return None;
            }
            let octets: [u8; 16] = data[4..20].try_into().ok()?;
            (IpAddr::V6(octets.into()), 20)
        }
        0x03 => {
            let len = usize::from(*data.get(4)?);
            let offset = 5 + len;
            let host = std::str::from_utf8(data.get(5..offset)?).ok()?;
            if host.is_empty() {
                return None;
            }
            let port = u16::from_be_bytes(data.get(offset..offset + 2)?.try_into().ok()?);
            return Some((Target::Domain(host.to_owned(), port), offset + 2));
        }
        _ => return None,
    };
    let port = u16::from_be_bytes([data[offset], data[offset + 1]]);
    Some((Target::Ip(SocketAddr::new(ip, port)), offset + 2))
}

#[cfg(test)]
mod socks_udp_tests {
    use super::{Target, parse_socks_udp_datagram};

    fn domain_datagram(host: &str, port: u16, payload: &[u8]) -> Vec<u8> {
        let mut datagram = vec![0, 0, 0, 0x03, host.len() as u8];
        datagram.extend_from_slice(host.as_bytes());
        datagram.extend_from_slice(&port.to_be_bytes());
        datagram.extend_from_slice(payload);
        datagram
    }

    // CQ-02: the domain branch returned an offset past the port, so the port
    // was read from the payload, or past the end of a datagram without one.
    #[test]
    fn a_domain_datagram_preserves_the_name_and_port() {
        let datagram = domain_datagram("remote.test", 443, b"payload");
        let (target, offset) = parse_socks_udp_datagram(&datagram).unwrap();
        assert_eq!(target, Target::Domain("remote.test".into(), 443));
        assert_eq!(&datagram[offset..], b"payload");
    }

    #[test]
    fn an_empty_domain_datagram_has_the_correct_payload_offset() {
        let datagram = domain_datagram("remote.test", 53, b"");
        let (target, offset) = parse_socks_udp_datagram(&datagram).unwrap();
        assert_eq!(target, Target::Domain("remote.test".into(), 53));
        assert_eq!(offset, datagram.len());
    }
}
