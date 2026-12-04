use std::collections::HashSet;
use std::time::Duration;

use serde_json::{Map, Value};

use crate::probe_url::ProbeUrl;
use crate::xray_balancer::parse_duration;

pub struct ObservatoryConfig {
    pub outbounds: Vec<String>,
    pub url: String,
    pub mode: Mode,
}

#[derive(PartialEq, Eq)]
pub enum Mode {
    Simple {
        interval: Duration,
        concurrent: bool,
    },
    Burst {
        connectivity: Option<String>,
        period: Duration,
        validity: Duration,
        sampling: u32,
        timeout: Duration,
        method: String,
    },
}

impl ObservatoryConfig {
    pub fn parse(input: &Value, at: &str) -> Result<Self, String> {
        let obj = input
            .as_object()
            .ok_or_else(|| format!("{at}: expected an object"))?;
        let outbounds = match obj.get("outbounds") {
            None => Vec::new(),
            Some(value) => {
                let mut unique = HashSet::new();
                value
                    .as_array()
                    .ok_or_else(|| format!("{at}.outbounds: expected an array"))?
                    .iter()
                    .map(|value| {
                        value.as_str().filter(|tag| !tag.is_empty()).ok_or_else(|| {
                            format!("{at}.outbounds: expected a nonempty outbound tag")
                        })
                    })
                    .filter(|result| result.as_ref().map_or(true, |tag| unique.insert(*tag)))
                    .map(|result| result.map(str::to_owned))
                    .collect::<Result<Vec<_>, _>>()?
            }
        };
        let (url, mode) = match string(obj, "type", at)? {
            "simple" => {
                reject_unknown(
                    obj,
                    &[
                        "type",
                        "outbounds",
                        "probeURL",
                        "probeInterval",
                        "enableConcurrency",
                    ],
                    at,
                )?;
                let url = url(
                    obj,
                    "probeURL",
                    "https://www.google.com/generate_204",
                    at,
                    false,
                )?;
                let interval = match duration(obj, "probeInterval", at)? {
                    0 => Duration::from_secs(10),
                    ns => Duration::from_nanos(ns.max(0) as u64),
                };
                let concurrent = match obj.get("enableConcurrency") {
                    None => false,
                    Some(value) => value
                        .as_bool()
                        .ok_or_else(|| format!("{at}.enableConcurrency: expected a boolean"))?,
                };
                (
                    url,
                    Mode::Simple {
                        interval,
                        concurrent,
                    },
                )
            }
            "burst" => {
                reject_unknown(obj, &["type", "outbounds", "pingConfig"], at)?;
                let at = &format!("{at}.pingConfig");
                let ping = obj
                    .get("pingConfig")
                    .and_then(Value::as_object)
                    .ok_or_else(|| format!("{at}: expected an object"))?;
                reject_unknown(
                    ping,
                    &[
                        "destination",
                        "connectivity",
                        "interval",
                        "sampling",
                        "timeout",
                        "httpMethod",
                    ],
                    at,
                )?;
                let url = url(
                    ping,
                    "destination",
                    "https://connectivitycheck.gstatic.com/generate_204",
                    at,
                    true,
                )?;
                let connectivity = url_if_present(ping, "connectivity", at)?;
                let interval = match duration(ping, "interval", at)? {
                    0 => 60_000_000_000,
                    ns => ns.max(10_000_000_000),
                };
                let sampling = match ping.get("sampling") {
                    None => 10,
                    Some(value) => match value.as_i64().and_then(|n| i32::try_from(n).ok()) {
                        Some(n) if n > 0 => n as u32,
                        Some(_) => 10,
                        None => {
                            return Err(format!("{at}.sampling: expected a signed 32-bit integer"));
                        }
                    },
                };
                let period = interval
                    .checked_mul(i64::from(sampling))
                    .ok_or_else(|| format!("{at}: probe period overflows an Xray duration"))?;
                let timeout = match duration(ping, "timeout", at)? {
                    ns if ns > 0 => Duration::from_nanos(ns as u64),
                    _ => Duration::from_secs(5),
                };
                let method = string(ping, "httpMethod", at)?.trim();
                let method = if method.is_empty() { "HEAD" } else { method };
                if !method.bytes().all(is_http_token) {
                    return Err(format!("{at}.httpMethod: invalid HTTP method"));
                }
                (
                    url,
                    Mode::Burst {
                        connectivity,
                        period: Duration::from_nanos(period as u64),
                        validity: Duration::from_nanos(period as u64 * 2),
                        sampling,
                        timeout,
                        method: method.to_owned(),
                    },
                )
            }
            kind => return Err(format!("{at}.type: unknown observatory {kind:?}")),
        };
        Ok(Self {
            outbounds,
            url,
            mode,
        })
    }
}

pub fn parse_registry(
    input: Option<&Value>,
    has_outbound: impl Fn(&str) -> bool,
) -> Result<Vec<(String, ObservatoryConfig)>, String> {
    let Some(input) = input else {
        return Ok(Vec::new());
    };
    input
        .as_object()
        .ok_or("xray_observatories: expected an object")?
        .iter()
        .map(|(tag, value)| {
            if tag.is_empty() {
                return Err("xray_observatories: expected a nonempty observatory tag".to_owned());
            }
            let at = &format!("xray_observatories.{tag}");
            let config = ObservatoryConfig::parse(value, at)?;
            for outbound in &config.outbounds {
                if !has_outbound(outbound) {
                    return Err(format!("{at}.outbounds: unknown outbound {outbound:?}"));
                }
            }
            Ok((tag.clone(), config))
        })
        .collect()
}

fn reject_unknown(obj: &Map<String, Value>, known: &[&str], at: &str) -> Result<(), String> {
    for key in obj.keys() {
        if !known.contains(&key.as_str()) {
            return Err(format!("{at}.{key}: unknown field"));
        }
    }
    Ok(())
}

fn string<'a>(obj: &'a Map<String, Value>, key: &str, at: &str) -> Result<&'a str, String> {
    match obj.get(key) {
        None => Ok(""),
        Some(value) => value
            .as_str()
            .ok_or_else(|| format!("{at}.{key}: expected a string")),
    }
}

fn duration(obj: &Map<String, Value>, key: &str, at: &str) -> Result<i64, String> {
    match obj.get(key) {
        None => Ok(0),
        Some(value) => value
            .as_str()
            .and_then(parse_duration)
            .ok_or_else(|| format!("{at}.{key}: expected a Go duration string")),
    }
}

fn url(
    obj: &Map<String, Value>,
    key: &str,
    default: &str,
    at: &str,
    trim: bool,
) -> Result<String, String> {
    let value = string(obj, key, at)?;
    let value = if trim { value.trim() } else { value };
    let value = if value.is_empty() { default } else { value };
    check_url(value, key, at).map(str::to_owned)
}

fn url_if_present(obj: &Map<String, Value>, key: &str, at: &str) -> Result<Option<String>, String> {
    let value = string(obj, key, at)?.trim();
    if value.is_empty() {
        return Ok(None);
    }
    check_url(value, key, at).map(|value| Some(value.to_owned()))
}

fn check_url<'a>(value: &'a str, key: &str, at: &str) -> Result<&'a str, String> {
    ProbeUrl::parse_with_userinfo(value)
        .map(|_| value)
        .ok_or_else(|| format!("{at}.{key}: invalid HTTP probe URL"))
}

fn is_http_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^`_|~".contains(&byte)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn authenticated_xray_observatory_urls_are_accepted() {
        let url = "https://probe+user:p%2540ss@probe.example/health";
        for config in [
            json!({"type": "simple", "probeURL": url}),
            json!({
                "type": "burst",
                "pingConfig": {"destination": url, "connectivity": url},
            }),
        ] {
            let parsed = ObservatoryConfig::parse(&config, "observer").unwrap();
            assert_eq!(parsed.url, url);
        }
        let invalid =
            json!({"type": "simple", "probeURL": "https://synthetic:bad%zz@probe.example"});
        let error = ObservatoryConfig::parse(&invalid, "observer")
            .err()
            .unwrap();
        assert_eq!(error, "observer.probeURL: invalid HTTP probe URL");
    }
}
