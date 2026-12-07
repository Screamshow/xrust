use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use core_runtime::dns::{DnsService, QueryMeta, codec};
use core_runtime::inbound::Target;
use core_runtime::route::{ConnContext, Decision, Router};
use hickory_proto::op::ResponseCode;
use hickory_proto::rr::RecordType;
use serde_json::{Value, json};

static DNS_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("xrust-srs-matcher-{}-{nonce}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn local_set(&self, name: &str, data: &[u8]) -> Value {
        let path = self.0.join(name);
        std::fs::write(&path, data).unwrap();
        json!({"type": "local", "tag": "set", "format": "binary", "path": path})
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn config(rule_set: Value) -> Value {
    json!({
        "log": {"level": "error"},
        "outbounds": [
            {"type": "direct", "tag": "hit"},
            {"type": "direct", "tag": "miss"}
        ],
        "route": {
            "rule_set": [rule_set],
            "rules": [{"rule_set": ["set"], "outbound": "hit"}],
            "final": "miss"
        },
        "dns": {
            "servers": [{"type": "hosts", "tag": "offline", "path": [],
                "predefined": {"control.test": "127.0.0.1"}}],
            "final": "offline",
            "disable_cache": true,
            "rules": [{"rule_set": ["set"], "action": "reject"}]
        }
    })
}

fn connection(target: Target) -> ConnContext {
    ConnContext::new("mixed", "192.0.2.10:12345".parse().unwrap(), target, "tcp")
}

async fn route_matches(router: &Router, mut context: ConnContext) -> bool {
    let Decision::Outbound(index) = router.route_raw(&mut context).await.unwrap() else {
        panic!("expected an outbound");
    };
    Some(index) == router.index_of("hit")
}

async fn dns_response(service: &Arc<DnsService>, host: &str, record: RecordType) -> ResponseCode {
    dns_response_from(service, &QueryMeta::default(), host, record).await
}

async fn dns_response_from(
    service: &Arc<DnsService>,
    meta: &QueryMeta,
    host: &str,
    record: RecordType,
) -> ResponseCode {
    let query = codec::build_query(1234, host, record).unwrap();
    let reply = service.exchange(meta, &query, true).await.unwrap();
    codec::parse_message(&reply).unwrap().metadata.response_code
}

#[tokio::test]
async fn binary_domain_rules_agree_with_decoded_rules_in_routing_and_dns() {
    let _guard = DNS_LOCK.lock().await;
    let files = TestDirectory::new();
    let rules = json!({"rules": [{
        "domain": [
            "exact.test", "exact.test", "UpperSource.test", "xn--bcher-kva.example", "paired.test"
        ],
        "domain_suffix": ["parent.test", "parent.test", ".descendants.test", ".paired.test"]
    }]});
    for version in [1, 2, 5] {
        let binary = core_config::srs::compile(&rules, version).unwrap();
        let decoded = core_config::srs::read(&binary).unwrap();
        let reference = config(json!({"type": "inline", "tag": "set", "rules": decoded}));
        let binary_config = config(files.local_set(&format!("domains-{version}.srs"), &binary));
        let historical_router = Router::new(&reference).unwrap();
        let historical_dns = DnsService::build(&reference).unwrap().unwrap();
        let instance = core_runtime::start(&binary_config).await.unwrap();
        let router = instance.router();
        let dns = instance.dns().unwrap();
        for (host, expected) in [
            ("exact.test", true),
            ("EXACT.TEST", true),
            ("a.exact.test", false),
            ("parent.test", true),
            ("a.b.parent.test", true),
            ("notparent.test", false),
            ("parent.test.example", false),
            ("descendants.test", false),
            ("a.descendants.test", true),
            ("paired.test", true),
            ("a.paired.test", true),
            ("notpaired.test", false),
            ("upperSource.test", false),
            ("xn--bcher-kva.example", true),
            ("bücher.example", false),
        ] {
            let context = || connection(Target::Domain(host.into(), 443));
            let historical = route_matches(&historical_router, context()).await;
            assert_eq!(historical, expected, "reference v{version}: {host}");
            assert_eq!(
                route_matches(&router, context()).await,
                historical,
                "route v{version}: {host}"
            );
            for record in [RecordType::A, RecordType::AAAA] {
                let expected_response = dns_response(&historical_dns, host, record).await;
                assert_eq!(
                    dns_response(&dns, host, record).await,
                    expected_response,
                    "DNS v{version}: {host} {record:?}"
                );
                if host.is_ascii() && !host.starts_with("xn--") {
                    assert_eq!(expected_response == ResponseCode::Refused, expected);
                }
            }
        }
        let ip = || connection(Target::Ip("192.0.2.22:443".parse().unwrap()));
        assert!(!route_matches(&router, ip()).await);
        let mut sniffed = ip();
        sniffed.domain = Some("parent.test".into());
        assert!(route_matches(&router, sniffed).await);
        let mut fakeip = ip();
        fakeip.domain = Some("outer.test".into());
        fakeip.fakeip_domain = Some("parent.test".into());
        assert!(route_matches(&router, fakeip).await);
        instance.shutdown_wait().await;
    }
}

#[tokio::test]
async fn packed_domain_counts_agree_with_the_decoded_pools() {
    let _guard = DNS_LOCK.lock().await;
    let files = TestDirectory::new();
    let source = json!({"rules": [
        {
            "domain": ["exact.test", "paired.test", "large.test", "both.test", "exact.test"],
            "domain_suffix": ["root.test", ".dotted.test", ".paired.test", "root.test"]
        },
        {
            "domain": ["exact.test", "small.test"],
            "domain_suffix": ["root.test", ".dotted.test", "both.test"]
        },
        {"port": [443]}
    ]});
    for version in [1, 2] {
        let binary = core_config::srs::compile(&source, version).unwrap();
        let decoded = core_config::srs::read(&binary).unwrap();
        let historical = Router::new(&config(
            json!({"type": "inline", "tag": "set", "rules": decoded}),
        ))
        .unwrap();
        let packed = Router::new(&config(
            files.local_set(&format!("counts-{version}.srs"), &binary),
        ))
        .unwrap();

        let historical = historical.rule_sets().get("set").unwrap().index();
        let packed = packed.rule_sets().get("set").unwrap().index();
        assert!(!packed.is_empty(), "SRS v{version}");
        assert_eq!(
            packed.domain_count(),
            historical.domain_count(),
            "SRS v{version}"
        );
        assert_eq!(packed.domain_count(), 4, "SRS v{version}");
        assert_eq!(packed.len(), historical.len(), "SRS v{version}");
        // Four exacts, three regular suffixes, two occurrences of the dotted
        // suffix, and one port. "both.test" belongs to both domain pools.
        assert_eq!(packed.len(), 10, "SRS v{version}");
        assert!(packed.has_domain("both.test") && packed.has_suffix("both.test"));
        assert!(!packed.has_domain("paired.test") && packed.has_suffix("paired.test"));
    }
}

#[tokio::test]
async fn mixed_binary_rules_preserve_address_groups_and_nested_inversion() {
    let _guard = DNS_LOCK.lock().await;
    let files = TestDirectory::new();
    let source = json!({"rules": [
        {
            "domain": ["combo.test"],
            "ip_cidr": ["203.0.113.0/24"],
            "port": [8443],
            "query_type": ["A"],
            "source_ip_cidr": ["192.0.2.0/24"]
        },
        {
            "domain": ["qtype.test"],
            "ip_cidr": ["198.51.100.0/24"],
            "query_type": ["A"],
            "source_ip_cidr": ["192.0.2.0/24"]
        },
        {"type": "logical", "mode": "and", "rules": [
            {"domain_suffix": ["nested.test"]},
            {"type": "logical", "mode": "or", "invert": true, "rules": [
                {"domain": ["except.nested.test"]},
                {"port": [8443]}
            ]}
        ]}
    ]});
    let binary = core_config::srs::compile(&source, 5).unwrap();
    let build_config = |entry| {
        let mut root = config(entry);
        root["dns"]["servers"][0]["predefined"] = json!({
            "qtype.test": ["192.0.2.30", "2001:db8::30"],
            "cidr.test": "198.51.100.30",
            "good.nested.test": "192.0.2.30",
            "except.nested.test": "192.0.2.30"
        });
        root["dns"]["rules"] = json!([
            {"query_type": ["A", "AAAA"], "action": "evaluate", "server": "offline"},
            {"rule_set": ["set"], "match_response": true, "action": "reject"}
        ]);
        root
    };
    let decoded = core_config::srs::read(&binary).unwrap();
    let reference = build_config(json!({"type": "inline", "tag": "set", "rules": decoded}));
    let historical_router = Router::new(&reference).unwrap();
    let historical_dns = DnsService::build(&reference).unwrap().unwrap();
    let instance = core_runtime::start(&build_config(files.local_set("mixed.srs", &binary)))
        .await
        .unwrap();
    let router = instance.router();
    let a = Some(u16::from(RecordType::A));
    let aaaa = Some(u16::from(RecordType::AAAA));
    for (host, port, qtype, allowed_source, expected) in [
        ("combo.test", 8443, a, true, true),
        ("203.0.113.4", 8443, a, true, true),
        ("combo.test", 443, a, true, false),
        ("combo.test", 8443, aaaa, true, false),
        ("combo.test", 8443, None, true, false),
        ("combo.test", 8443, a, false, false),
        ("192.0.2.4", 8443, a, true, false),
        ("good.nested.test", 443, None, true, true),
        ("except.nested.test", 443, None, true, false),
        ("good.nested.test", 8443, None, true, false),
        ("unrelated.test", 443, None, true, false),
    ] {
        let make_context = || {
            let target = match host.parse::<std::net::IpAddr>() {
                Ok(ip) => Target::Ip((ip, port).into()),
                Err(_) => Target::Domain(host.into(), port),
            };
            let mut context = connection(target);
            if !allowed_source {
                context.source = "198.51.100.10:12345".parse().unwrap();
            }
            context.query_type = qtype;
            context
        };
        assert_eq!(
            route_matches(&historical_router, make_context()).await,
            expected,
            "reference route {host}:{port} query {qtype:?} source {allowed_source}"
        );
        assert_eq!(
            route_matches(&router, make_context()).await,
            expected,
            "binary route {host}:{port} query {qtype:?} source {allowed_source}"
        );
    }

    let dns = instance.dns().unwrap();
    for (host, record, source, expected) in [
        ("qtype.test", RecordType::A, "192.0.2.10", true),
        ("qtype.test", RecordType::AAAA, "192.0.2.10", false),
        ("qtype.test", RecordType::A, "198.51.100.10", false),
        ("cidr.test", RecordType::A, "192.0.2.10", true),
        ("cidr.test", RecordType::A, "198.51.100.10", false),
        ("good.nested.test", RecordType::A, "192.0.2.10", true),
        ("except.nested.test", RecordType::A, "192.0.2.10", false),
    ] {
        let meta = QueryMeta {
            source: Some(source.parse().unwrap()),
            ..Default::default()
        };
        let previous = dns_response_from(&historical_dns, &meta, host, record).await;
        assert_eq!(previous == ResponseCode::Refused, expected, "{host}");
        assert_eq!(dns_response_from(&dns, &meta, host, record).await, previous);
    }
    instance.shutdown_wait().await;
}

#[tokio::test]
async fn unicode_domain_keys_keep_the_binary_fallback_semantics() {
    let _guard = DNS_LOCK.lock().await;
    let files = TestDirectory::new();
    let source = json!({"rules": [{"domain_suffix": ["bücher.example"]}]});
    let binary = core_config::srs::compile(&source, 2).unwrap();
    let decoded = core_config::srs::read(&binary).unwrap();
    let reference = config(json!({"type": "inline", "tag": "set", "rules": decoded}));
    let historical_router = Router::new(&reference).unwrap();
    let historical_dns = DnsService::build(&reference).unwrap().unwrap();
    let instance = core_runtime::start(&config(files.local_set("unicode.srs", &binary)))
        .await
        .unwrap();
    for (host, expected) in [
        ("bücher.example", true),
        ("a.bücher.example", true),
        ("xn--bcher-kva.example", false),
        ("notbücher.example", false),
    ] {
        let context = || connection(Target::Domain(host.into(), 443));
        assert_eq!(route_matches(&historical_router, context()).await, expected);
        assert_eq!(route_matches(&instance.router(), context()).await, expected);
        assert_eq!(
            dns_response(&instance.dns().unwrap(), host, RecordType::A).await,
            dns_response(&historical_dns, host, RecordType::A).await
        );
    }
    instance.shutdown_wait().await;
}

#[tokio::test]
async fn reload_keeps_previous_binary_rules_on_error_and_accepts_mixed_rules() {
    let _guard = DNS_LOCK.lock().await;
    let files = TestDirectory::new();
    let source = json!({"rules": [{"domain_suffix": ["old.test"]}]});
    let binary = core_config::srs::compile(&source, 2).unwrap();
    let original = config(files.local_set("original.srs", &binary));
    let mut instance = core_runtime::start(&original).await.unwrap();
    let applied = instance.router().applied_config();

    let broken = config(files.local_set("broken.srs", b"SRS\x02invalid zlib"));
    assert!(instance.reload_in_place(&broken).await.is_err());
    assert_eq!(instance.router().applied_config(), applied);
    let old = || connection(Target::Domain("old.test".into(), 443));
    assert!(route_matches(&instance.router(), old()).await);
    assert_eq!(
        dns_response(&instance.dns().unwrap(), "old.test", RecordType::A).await,
        ResponseCode::Refused
    );

    let source = json!({"rules": [{"domain_suffix": ["new.test"]}]});
    let binary = core_config::srs::compile(&source, 2).unwrap();
    let updated = config(files.local_set("updated.srs", &binary));
    instance.reload_in_place(&updated).await.unwrap();
    let router = instance.router();
    let generation = router.applied_config();
    assert_ne!(generation, applied);
    assert!(!route_matches(&router, old()).await);
    let dns = instance.dns().unwrap();
    assert_ne!(
        dns_response(&dns, "old.test", RecordType::A).await,
        ResponseCode::Refused
    );
    assert_eq!(
        dns_response(&dns, "a.new.test", RecordType::A).await,
        ResponseCode::Refused
    );

    let source = json!({"rules": [
        {"domain_suffix": ["mixed.test"]},
        {"domain": ["only443.test"], "port": [443]},
        {"type": "logical", "mode": "and", "rules": [
            {"ip_cidr": ["203.0.113.0/24"]},
            {"port": [8443]}
        ]}
    ]});
    let binary = core_config::srs::compile(&source, 2).unwrap();
    let mixed = config(files.local_set("mixed.srs", &binary));
    instance.reload_in_place(&mixed).await.unwrap();
    let router = instance.router();
    assert_ne!(router.applied_config(), generation);
    for (host, port, expected) in [
        ("a.mixed.test", 80, true),
        ("a.new.test", 80, false),
        ("only443.test", 443, true),
        ("only443.test", 80, false),
    ] {
        assert_eq!(
            route_matches(&router, connection(Target::Domain(host.into(), port))).await,
            expected,
            "{host}:{port}"
        );
    }
    for (address, port, expected) in [
        ("203.0.113.4", 8443, true),
        ("203.0.113.4", 443, false),
        ("192.0.2.22", 8443, false),
    ] {
        let context = connection(Target::Ip(format!("{address}:{port}").parse().unwrap()));
        assert_eq!(route_matches(&router, context).await, expected);
    }
    let dns = instance.dns().unwrap();
    assert_ne!(
        dns_response(&dns, "a.new.test", RecordType::A).await,
        ResponseCode::Refused
    );
    assert_eq!(
        dns_response(&dns, "a.mixed.test", RecordType::A).await,
        ResponseCode::Refused
    );
    instance.shutdown_wait().await;
}
