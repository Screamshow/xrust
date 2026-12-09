use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use core_runtime::inbound::Target;
use core_runtime::route::{ConnContext, rule_set::RuleSet};
use serde_json::{Map, Value};

fn flag_value(args: &[String], short: &str, long: &str) -> Option<String> {
    let mut index = 0usize;
    while index < args.len() {
        let arg = &args[index];
        if arg == short || arg == long {
            return args.get(index + 1).cloned();
        }
        if let Some(value) = arg.strip_prefix(&format!("{long}=")) {
            return Some(value.to_string());
        }
        if let Some(value) = arg.strip_prefix(&format!("{short}=")) {
            return Some(value.to_string());
        }
        index += 1;
    }
    None
}

fn positional_args(args: &[String]) -> Vec<String> {
    let mut positional = Vec::new();
    let mut index = 0usize;
    while index < args.len() {
        let arg = &args[index];
        if arg == "-o"
            || arg == "--output"
            || arg == "-d"
            || arg == "--domain"
            || arg == "-i"
            || arg == "--ip"
        {
            index += 2;
            continue;
        }
        if arg.starts_with("--output=")
            || arg.starts_with("-o=")
            || arg.starts_with("--domain=")
            || arg.starts_with("-d=")
            || arg.starts_with("--ip=")
            || arg.starts_with("-i=")
        {
            index += 1;
            continue;
        }
        if arg.starts_with("-") {
            index += 1;
            continue;
        }
        positional.push(arg.clone());
        index += 1;
    }
    positional
}

fn read_input(path: &str) -> Result<Vec<u8>, String> {
    if path == "stdin" || path == "-" {
        let mut buffer = Vec::new();
        std::io::stdin()
            .read_to_end(&mut buffer)
            .map_err(|e| format!("read stdin: {e}"))?;
        return Ok(buffer);
    }
    std::fs::read(path).map_err(|e| format!("open {path}: {}", go_io_error(path, &e)))
}

/// `*fs.PathError` text: Go prints the bare syscall message, and the message is
/// localized on this host, so the Windows codes are mapped like the reference.
fn go_io_error(_path: &str, err: &std::io::Error) -> String {
    #[cfg(windows)]
    if let Some(code) = err.raw_os_error() {
        let text = match code {
            2 => "The system cannot find the file specified.",
            3 => "The system cannot find the path specified.",
            5 => "Access is denied.",
            1 => "Incorrect function.",
            267 => "The directory name is invalid.",
            _ => "",
        };
        if !text.is_empty() {
            return text.to_string();
        }
    }
    let raw = err.to_string();
    let text = match raw.rfind(" (os error ") {
        Some(index) => raw[..index].to_string(),
        None => raw,
    };
    if cfg!(windows) {
        text
    } else {
        let mut chars = text.chars();
        match chars.next() {
            Some(first) => first.to_lowercase().collect::<String>() + chars.as_str(),
            None => text,
        }
    }
}

fn default_output(source: &str, suffix: &str) -> PathBuf {
    let path = Path::new(source);
    if path.extension().is_some_and(|ext| ext == "srs") {
        return path.with_extension("json");
    }
    PathBuf::from(format!("{source}.{suffix}"))
}

fn cmd_rule_set_compile(args: &[String]) -> Result<(), String> {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("Usage: sing-box rule-set compile [flags] [source-path]");
        return Ok(());
    }
    let positional = positional_args(args);
    let source = positional
        .first()
        .ok_or("rule-set compile: missing [source-path]")?
        .clone();
    let explicit = flag_value(args, "-o", "--output");
    let data = read_input(&source)?;
    let text = String::from_utf8(data).map_err(|_| "rule-set: source is not utf-8".to_string())?;
    let value: Value =
        serde_json::from_str(&text).map_err(|e| format!("rule-set: parse source: {e}"))?;
    let version = match value.get("version") {
        Some(Value::Number(number)) => checked_version(number)?,
        Some(Value::Null) | None => 0,
        Some(other) => {
            return Err(format!(
                "rule-set: version: json: cannot unmarshal {} into Go struct field _PlainRuleSetCompat.version of type uint8",
                json_kind(other)
            ));
        }
    };
    if version == 0 {
        return Err(format!("rule-set: unknown rule-set version: {version}"));
    }
    let output = explicit.unwrap_or_else(|| {
        let path = Path::new(&source);
        if path.extension().is_some_and(|ext| ext == "json") {
            path.with_extension("srs").to_string_lossy().to_string()
        } else {
            format!("{source}.srs")
        }
    });
    let version = core_config::srs::downgrade_version(&value, version);
    let compiled = core_config::srs::compile(&value, version)?;
    std::fs::write(&output, compiled)
        .map_err(|e| format!("rule-set: write {output}: {}", go_io_error(&output, &e)))?;
    Ok(())
}

/// `badoption.Listable[T]` marshals a single element as the bare value, which
/// is what the reference `rule-set decompile` prints.
const LISTABLE_FIELDS: &[&str] = &[
    "query_type",
    "network",
    "domain",
    "domain_suffix",
    "domain_keyword",
    "domain_regex",
    "source_ip_cidr",
    "ip_cidr",
    "source_port",
    "source_port_range",
    "port",
    "port_range",
    "process_name",
    "process_path",
    "process_path_regex",
    "package_name",
    "package_name_regex",
    "network_type",
    "wifi_ssid",
    "wifi_bssid",
    "default_interface_address",
];

fn collapse_listables(rule: &mut Value) {
    // the typed map values are Listable too
    let Some(object) = rule.as_object_mut() else {
        return;
    };
    if let Some(Value::Object(nested)) = object.get_mut("network_interface_address") {
        for (_, value) in nested.iter_mut() {
            if let Value::Array(items) = value
                && items.len() == 1
                && let Some(Value::String(text)) = items.first()
            {
                *value = Value::String(text.clone());
            }
        }
    }
    for field in LISTABLE_FIELDS {
        let Some(Value::Array(items)) = object.get(*field) else {
            continue;
        };
        if items.len() != 1 {
            continue;
        }
        match items.first() {
            Some(Value::String(text)) => {
                object.insert((*field).to_string(), Value::String(text.clone()));
            }
            Some(value @ Value::Number(_)) => {
                object.insert((*field).to_string(), value.clone());
            }
            _ => {}
        }
    }
    if object.get("type").and_then(Value::as_str) == Some("logical")
        && let Some(Value::Array(rules)) = object.get_mut("rules")
    {
        for rule in rules.iter_mut() {
            collapse_listables(rule);
        }
    }
}

fn document(version: u8, rules: Vec<Value>) -> Value {
    let rules: Vec<Value> = rules
        .into_iter()
        .map(|mut rule| {
            collapse_listables(&mut rule);
            rule
        })
        .collect();
    let mut document = Map::new();
    document.insert("version".into(), Value::from(version));
    document.insert("rules".into(), Value::Array(rules));
    Value::Object(document)
}

fn cmd_rule_set_decompile(args: &[String]) -> Result<(), String> {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("Usage: sing-box rule-set decompile [flags] [binary-path]");
        return Ok(());
    }
    let positional = positional_args(args);
    let source = positional
        .first()
        .ok_or("rule-set decompile: missing [binary-path]")?
        .clone();
    let explicit = flag_value(args, "-o", "--output");
    let data = read_input(&source)?;
    let (version, rules) = core_config::srs::read_with_version(&data)?;
    let output = explicit.unwrap_or_else(|| {
        default_output(&source, "json")
            .to_string_lossy()
            .to_string()
    });
    let text = serde_json::to_string_pretty(&document(version, rules))
        .map_err(|e| format!("rule-set: encode json: {e}"))?;
    std::fs::write(&output, format!("{text}\n"))
        .map_err(|e| format!("rule-set: write {output}: {}", go_io_error(&output, &e)))?;
    Ok(())
}

#[derive(Debug)]
struct MatchArgs {
    source: String,
    format: Option<String>,
    domain: Option<String>,
    ip: Option<IpAddr>,
}

fn parse_match_args(args: &[String]) -> Result<MatchArgs, String> {
    let mut positional = Vec::new();
    let mut format = None;
    let mut domain = None;
    let mut ip = None;
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--" {
            positional.extend_from_slice(&args[index + 1..]);
            break;
        }
        let (name, inline) = arg
            .split_once('=')
            .map_or((arg.as_str(), None), |(n, v)| (n, Some(v)));
        let slot = match name {
            "-f" | "--format" => Some(&mut format),
            "-d" | "--domain" => Some(&mut domain),
            "-i" | "--ip" => Some(&mut ip),
            _ => None,
        };
        if let Some(slot) = slot {
            let value = if let Some(value) = inline {
                value.to_string()
            } else {
                index += 1;
                args.get(index)
                    .filter(|v| !v.starts_with('-'))
                    .cloned()
                    .ok_or_else(|| format!("rule-set match: missing value for {name}"))?
            };
            if value.is_empty() {
                return Err(format!("rule-set match: missing value for {name}"));
            }
            *slot = Some(value);
        } else if arg.starts_with('-') && arg != "-" {
            return Err(format!("rule-set match: unknown flag {arg}"));
        } else {
            positional.push(arg.clone());
        }
        index += 1;
    }
    if let Some(value) = &format
        && value != "binary"
        && value != "source"
    {
        return Err(format!("rule-set match: unknown rule-set format: {value}"));
    }
    let source = positional
        .first()
        .cloned()
        .ok_or("rule-set match: missing [rule-set-path]")?;
    if domain.is_some() || ip.is_some() {
        if positional.len() != 1 {
            return Err(
                "rule-set match: cannot combine positional query with --domain or --ip".into(),
            );
        }
    } else {
        if positional.len() != 2 {
            return Err("rule-set match: expected [rule-set-path] [IP address/domain]".into());
        }
        let query = positional[1].clone();
        if query.parse::<IpAddr>().is_ok() {
            ip = Some(query);
        } else {
            domain = Some(query);
        }
    }
    Ok(MatchArgs {
        source,
        format,
        domain,
        ip: ip
            .map(|address| {
                address
                    .parse()
                    .map_err(|_| format!("rule-set match: invalid IP address: {address}"))
            })
            .transpose()?,
    })
}

fn cmd_rule_set_match(args: &[String]) -> Result<(), String> {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "Usage: sing-box rule-set match [-f source|binary] [rule-set-path] [IP address/domain]"
        );
        return Ok(());
    }
    let parsed = parse_match_args(args)?;
    let data = read_input(&parsed.source)?;
    let binary = parsed
        .format
        .as_deref()
        .map_or(data.starts_with(b"SRS"), |f| f == "binary");
    let ctx = match_context(parsed.domain, parsed.ip);
    let matches =
        if binary {
            let rules = core_config::srs::read_for_matching(&data)?;
            matching_indices(rules.into_iter().map(|rule| {
                RuleSet::from_srs_rules(Vec::new(), vec![rule]).map(|set| set.matches_query(&ctx))
            }))
        } else {
            let text =
                String::from_utf8(data).map_err(|_| "rule-set: source is not utf-8".to_string())?;
            let mut value: Value =
                serde_json::from_str(&text).map_err(|e| format!("rule-set: parse source: {e}"))?;
            let rules = match value.get_mut("rules").map(Value::take) {
                Some(Value::Array(rules)) => rules,
                Some(other) => {
                    return Err(format!(
                        "rule-set: rules must be an array, got {}",
                        json_kind(&other)
                    ));
                }
                None => Vec::new(),
            };
            matching_indices(rules.into_iter().map(|rule| {
                RuleSet::new(Vec::new(), vec![rule]).map(|set| set.matches_query(&ctx))
            }))
        }?;
    if matches.is_empty() {
        println!("no match");
    }
    for index in matches {
        println!("[{index}] match");
    }
    Ok(())
}

fn match_context(domain: Option<String>, ip: Option<IpAddr>) -> ConnContext {
    let mut ctx = ConnContext::default();
    if let Some(ip) = ip {
        let address = SocketAddr::new(ip, 0);
        ctx.source = address;
        ctx.destination = Target::Ip(address);
        ctx.domain = domain;
    } else if let Some(domain) = domain {
        ctx.destination = Target::Domain(domain, 0);
    }
    ctx
}

fn matching_indices(
    matches: impl Iterator<Item = anyhow::Result<bool>>,
) -> Result<Vec<usize>, String> {
    let mut indices = Vec::new();
    for (index, matched) in matches.enumerate() {
        if matched.map_err(|e| format!("rule-set: rules[{index}]: {e:#}"))? {
            indices.push(index);
        }
    }
    Ok(indices)
}

fn checked_version(number: &serde_json::Number) -> Result<u8, String> {
    number
        .as_u64()
        .filter(|&value| value <= u64::from(core_config::srs::VERSION_CURRENT))
        .map(|value| value as u8)
        .ok_or_else(|| format!("rule-set: unknown rule-set version: {number}"))
}

fn json_kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn cmd_rule_set_format(args: &[String]) -> Result<(), String> {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("Usage: sing-box rule-set format [flags] [rule-set-path]");
        return Ok(());
    }
    let positional = positional_args(args);
    let path = positional
        .first()
        .ok_or("rule-set format: missing [rule-set-path]")?
        .clone();
    let data = read_input(&path)?;
    let (version, rules) = if data.starts_with(b"SRS") {
        core_config::srs::read_with_version(&data)?
    } else {
        let text =
            String::from_utf8(data).map_err(|_| "rule-set: source is not utf-8".to_string())?;
        let value: Value =
            serde_json::from_str(&text).map_err(|e| format!("rule-set: parse source: {e}"))?;
        let version = match value.get("version") {
            Some(Value::Number(number)) => checked_version(number)?,
            _ => core_config::srs::VERSION_CURRENT,
        };
        let rules = value
            .get("rules")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        (version, rules)
    };
    let mut document = Map::new();
    document.insert("version".into(), Value::from(version));
    document.insert("rules".into(), Value::Array(rules));
    let text = serde_json::to_string_pretty(&Value::Object(document))
        .map_err(|e| format!("rule-set: encode json: {e}"))?;
    println!("{text}");
    Ok(())
}

fn cmd_rule_set_upgrade(args: &[String]) -> Result<(), String> {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("Usage: sing-box rule-set upgrade [flags] [rule-set-path]");
        return Ok(());
    }
    let positional = positional_args(args);
    let path = positional
        .first()
        .ok_or("rule-set upgrade: missing [rule-set-path]")?
        .clone();
    let data = read_input(&path)?;
    let rules = if data.starts_with(b"SRS") {
        core_config::srs::read(&data)?
    } else {
        let text =
            String::from_utf8(data).map_err(|_| "rule-set: source is not utf-8".to_string())?;
        let value: Value =
            serde_json::from_str(&text).map_err(|e| format!("rule-set: parse source: {e}"))?;
        let version = match value.get("version") {
            Some(Value::Number(number)) => checked_version(number)?,
            _ => 0,
        };
        if version == 0 {
            return Err("rule-set: missing rule-set version".to_string());
        }
        value
            .get("rules")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    let text = serde_json::to_string_pretty(&document(core_config::srs::VERSION_CURRENT, rules))
        .map_err(|e| format!("rule-set: encode json: {e}"))?;
    println!("{text}");
    Ok(())
}

pub fn cmd_rule_set(args: &[String]) -> Result<(), String> {
    let sub = args
        .first()
        .ok_or("rule-set: missing subcommand (compile, decompile, match, format, upgrade)")?
        .clone();
    if sub == "-h" || sub == "--help" {
        println!(
            "Usage: sing-box rule-set [subcommand] (compile, decompile, match, format, upgrade)"
        );
        return Ok(());
    }
    let rest: Vec<String> = args[1..].to_vec();
    match sub.as_str() {
        "compile" => cmd_rule_set_compile(&rest),
        "decompile" => cmd_rule_set_decompile(&rest),
        "match" => cmd_rule_set_match(&rest),
        "format" => cmd_rule_set_format(&rest),
        "upgrade" => cmd_rule_set_upgrade(&rest),
        other => Err(format!(
            "rule-set: unknown subcommand '{other}' (compile, decompile, match, format, upgrade)"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| v.to_string()).collect()
    }

    #[test]
    fn match_accepts_forkop_format_and_positional_query() {
        for values in [
            vec![
                "--format",
                "binary",
                "list.srs",
                "forkop-validation.invalid",
            ],
            vec!["list.srs", "forkop-validation.invalid", "-f", "binary"],
            vec!["--format=binary", "list.srs", "forkop-validation.invalid"],
            vec!["-f=binary", "list.srs", "forkop-validation.invalid"],
        ] {
            let parsed = parse_match_args(&args(&values)).unwrap();
            assert_eq!(parsed.source, "list.srs");
            assert_eq!(parsed.format.as_deref(), Some("binary"));
            assert_eq!(parsed.domain.as_deref(), Some("forkop-validation.invalid"));
            assert!(parsed.ip.is_none());
        }
        for address in ["192.0.2.1", "2001:db8::1"] {
            let parsed = parse_match_args(&args(&["list.srs", address])).unwrap();
            assert_eq!(parsed.ip, Some(address.parse().unwrap()));
            assert!(parsed.domain.is_none());
        }
        let legacy = parse_match_args(&args(&["list.srs", "--domain", "example.com"])).unwrap();
        assert_eq!(legacy.domain.as_deref(), Some("example.com"));
    }

    #[test]
    fn match_rejects_invalid_arguments() {
        for values in [
            vec!["--format"],
            vec!["--format", "--domain", "example.com", "list.srs"],
            vec!["--format=", "list.srs", "example.com"],
            vec!["--format", "invalid", "list.srs", "example.com"],
            vec!["list.srs"],
            vec!["list.srs", "example.com", "extra"],
            vec!["list.srs", "example.com", "--domain", "example.com"],
            vec!["--unknown", "list.srs", "example.com"],
            vec!["list.srs", "--ip", "example.com"],
        ] {
            assert!(parse_match_args(&args(&values)).is_err(), "{values:?}");
        }
    }

    #[test]
    fn forkop_preflight_accepts_valid_srs_without_match_and_rejects_corruption() {
        let directory = std::env::temp_dir().join(format!("rust-x-match-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        // No extension: Forkop stages downloads as source-N, so explicit format matters.
        let path = directory.join("source-1");
        let value = serde_json::json!({"version": 3, "rules": [
            {"domain": ["example.com"]}, {"ip_cidr": ["192.0.2.0/24", "2001:db8::/32"]}
        ]});
        std::fs::write(&path, core_config::srs::compile(&value, 3).unwrap()).unwrap();
        let path = path.to_str().unwrap();
        for query in [
            "forkop-validation.invalid",
            "example.com",
            "192.0.2.1",
            "2001:db8::1",
        ] {
            cmd_rule_set_match(&args(&["--format", "binary", path, query])).unwrap();
        }
        std::fs::write(path, b"SRS\x03broken").unwrap();
        assert!(
            cmd_rule_set_match(&args(&[
                "--format",
                "binary",
                path,
                "forkop-validation.invalid"
            ]))
            .is_err()
        );
        std::fs::write(path, serde_json::to_vec(&value).unwrap()).unwrap();
        assert!(cmd_rule_set_match(&args(&["--format", "binary", path, "example.com"])).is_err());
        cmd_rule_set_match(&args(&["--format", "source", path, "example.com"])).unwrap();
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn source_and_binary_match_regex_inversion_and_default_routes() {
        let value = serde_json::json!({"version": 3, "rules": [
            {"domain_regex": ["^cdn[0-9]+[.]example[.]com$"]},
            {"type": "logical", "mode": "and", "invert": true, "rules": [
                {"domain": ["www.example.com"]}, {"domain_suffix": ["example.com"]}
            ]},
            {"ip_cidr": ["0.0.0.0/0"]},
            {"ip_cidr": ["::/0"]},
            {"source_ip_cidr": ["0.0.0.0/0"]},
            {"network": ["tcp"]},
            {"type": "logical", "mode": "and", "rules": [
                {"domain_suffix": ["example.com"]}, {"source_ip_cidr": ["0.0.0.0/0"]}
            ]},
            {"domain_suffix": [".dotted.test"]}
        ]});
        let binary = core_config::srs::compile(&value, 3).unwrap();
        for (domain, ip, expected) in [
            (Some("CDN7.example.com"), None, &[0, 1][..]),
            (Some("www.example.com"), None, &[][..]),
            (Some("dotted.test"), None, &[1][..]),
            (Some("sub.dotted.test"), None, &[1, 7][..]),
            (None, Some("192.0.2.1"), &[1, 2, 4][..]),
            (None, Some("2001:db8::1"), &[1, 3][..]),
            (Some("www.example.com"), Some("192.0.2.1"), &[2, 4, 6][..]),
        ] {
            let ctx = match_context(domain.map(str::to_owned), ip.map(|ip| ip.parse().unwrap()));
            let source = matching_indices(value["rules"].as_array().unwrap().iter().map(|rule| {
                RuleSet::new(Vec::new(), vec![rule.clone()]).map(|set| set.matches_query(&ctx))
            }));
            let binary = matching_indices(
                core_config::srs::read_for_matching(&binary)
                    .unwrap()
                    .into_iter()
                    .map(|rule| {
                        RuleSet::from_srs_rules(Vec::new(), vec![rule])
                            .map(|set| set.matches_query(&ctx))
                    }),
            );
            assert_eq!(source.unwrap(), expected);
            assert_eq!(binary.unwrap(), expected);
        }
    }

    #[test]
    fn source_versions_are_validated_before_narrowing() {
        for version in [257, 259, -1, i64::MAX] {
            let number = serde_json::Number::from(version);
            assert_eq!(
                checked_version(&number).unwrap_err(),
                format!("rule-set: unknown rule-set version: {version}")
            );
        }
        assert_eq!(checked_version(&serde_json::Number::from(1)).unwrap(), 1);
    }

    #[test]
    fn test_positional_args_flag_ordering() {
        let args1 = vec![
            "--output".to_string(),
            "out.json".to_string(),
            "in.srs".to_string(),
        ];
        assert_eq!(positional_args(&args1), vec!["in.srs".to_string()]);
        assert_eq!(
            flag_value(&args1, "-o", "--output"),
            Some("out.json".to_string())
        );

        let args2 = vec![
            "in.srs".to_string(),
            "-o".to_string(),
            "out.json".to_string(),
        ];
        assert_eq!(positional_args(&args2), vec!["in.srs".to_string()]);
        assert_eq!(
            flag_value(&args2, "-o", "--output"),
            Some("out.json".to_string())
        );

        let args3 = vec!["--output=out.json".to_string(), "in.srs".to_string()];
        assert_eq!(positional_args(&args3), vec!["in.srs".to_string()]);
        assert_eq!(
            flag_value(&args3, "-o", "--output"),
            Some("out.json".to_string())
        );
    }
}
