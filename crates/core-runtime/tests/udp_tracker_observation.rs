use std::net::IpAddr;
use std::time::Duration;

use core_runtime::logging::{self, Level};
use serde_json::json;
use tokio::net::UdpSocket;

#[tokio::test]
async fn records_peers_from_named_ipv4_and_ipv6_udp_trackers() {
    for (loopback, peer) in [
        ("127.0.0.1", "198.51.100.5"),
        ("::1", "2001:db8:9c4a:2001:db8:9c4a:2001:db8"),
    ] {
        let tracker = UdpSocket::bind((loopback, 0)).await.unwrap();
        let tracker_port = tracker.local_addr().unwrap().port();
        let instance = core_runtime::start(&json!({
            "log": {"level":"debug"},
            "inbounds": [{
                "type":"direct", "tag":"lan", "listen":"127.0.0.1", "listen_port":0,
                "network":"udp"
            }],
            "outbounds": [
                {"type":"direct","tag":"direct"},
                {"type":"selector","tag":"selected","outbounds":["direct"]}
            ],
            "route": {
                "rules":[
                    {"action":"sniff","sniffer":["bittorrent-extended"]},
                    {"action":"route-options","override_address":"tracker.test","override_port":tracker_port}
                ],
                "final":"selected"
            },
            "dns": {
                "servers":[{"type":"hosts","tag":"local","predefined":{"tracker.test":[loopback]}}],
                "final":"local"
            }
        }))
        .await
        .unwrap();
        let (id, mut logs) = logging::subscribe();
        let inbound = instance.inbound_addrs()[0].1;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let connect = [0, 0, 4, 23, 39, 16, 25, 128, 0, 0, 0, 0, 0, 0, 0, 1];
        let mut announce = [0; 98];
        announce[11] = 1;
        announce[12..16].copy_from_slice(b"test");
        let mut response = vec![0; 20];
        response[3] = 1;
        response[4..8].copy_from_slice(b"test");
        match peer.parse().unwrap() {
            IpAddr::V4(address) => response.extend(address.octets()),
            IpAddr::V6(address) => response.extend(address.octets()),
        }
        response.extend(6881u16.to_be_bytes());

        tokio::time::timeout(Duration::from_secs(3), async {
            let mut bytes = [0; 128];
            client.send_to(&connect, inbound).await.unwrap();
            let (n, upstream) = tracker.recv_from(&mut bytes).await.unwrap();
            assert_eq!(&bytes[..n], &connect);
            client.send_to(&announce, inbound).await.unwrap();
            let (n, from) = tracker.recv_from(&mut bytes).await.unwrap();
            assert_eq!(from, upstream);
            assert_eq!(&bytes[..n], &announce);
            tracker.send_to(&response, upstream).await.unwrap();
            let (n, from) = client.recv_from(&mut bytes).await.unwrap();
            assert_eq!(from, inbound);
            assert_eq!(&bytes[..n], &response);
            while let Some((level, message)) = logs.recv().await {
                if level == Level::Debug
                    && message.contains("UDP tracker returned 1 peer endpoints")
                {
                    return;
                }
            }
            panic!("missing peer observation for {loopback}");
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for the UDP tracker flow on {loopback}"));
        logging::unsubscribe(id);
        instance.shutdown_wait().await;
    }
}
