//! Provider balancing options shared by check and the routing runtime.

use std::collections::{HashMap, HashSet};

use serde::Deserialize;
use serde_json::{Map, Value};

#[derive(Debug)]
pub enum Strategy {
    Random,
    RoundRobin,
    LeastPing,
    LeastLoad(LeastLoad),
}

#[derive(Debug)]
pub struct LeastLoad {
    pub expected: usize,
    pub baselines_ns: Vec<i64>,
    pub max_rtt_ns: i64,
    pub tolerance: f32,
    pub costs: Vec<Cost>,
}

#[derive(Debug, Deserialize)]
pub struct Cost {
    #[serde(default, rename = "match")]
    pub pattern: Option<String>,
    pub regexp: Option<bool>,
    pub value: Option<f32>,
}

#[derive(Debug)]
pub struct Options {
    pub outbounds: Vec<String>,
    pub outbound_names: Option<Vec<String>>,
    pub fallback: Option<String>,
    pub default: Option<String>,
    pub observatory: Option<String>,
    pub strategy: Strategy,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOptions {
    #[serde(rename = "type")]
    _kind: String,
    #[serde(rename = "tag")]
    _tag: Option<String>,
    outbounds: Option<Vec<String>>,
    outbound_names: Option<Vec<String>>,
    fallback: Option<String>,
    default: Option<String>,
    observatory: Option<String>,
    strategy: Option<RawStrategy>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStrategy {
    #[serde(rename = "type")]
    kind: Option<String>,
    settings: Option<Value>,
}

#[derive(Default, Deserialize)]
struct RawLeastLoad {
    expected: Option<i32>,
    baselines: Option<Vec<String>>,
    #[serde(rename = "maxrtt")]
    max_rtt: Option<String>,
    tolerance: Option<f64>,
    costs: Option<Vec<Cost>>,
}

impl Options {
    pub fn parse(value: &Value, at: &str) -> Result<Self, String> {
        let raw = RawOptions::deserialize(value).map_err(|error| format!("{at}: {error}"))?;
        let outbounds = raw.outbounds.unwrap_or_default();
        let mut unique = HashSet::new();
        for tag in &outbounds {
            if tag.is_empty() || !unique.insert(tag) {
                return Err(format!("{at}.outbounds: empty or duplicate tag {tag:?}"));
            }
        }
        if raw
            .outbound_names
            .as_ref()
            .is_some_and(|names| names.len() != outbounds.len())
        {
            return Err(format!("{at}.outbound_names: must match outbounds length"));
        }
        let strategy = raw.strategy.unwrap_or_default();
        let kind = strategy.kind.as_deref().unwrap_or_default();
        let strategy = match kind.to_ascii_lowercase().as_str() {
            "" | "random" => Strategy::Random,
            "roundrobin" => Strategy::RoundRobin,
            "leastping" => Strategy::LeastPing,
            "leastload" => Strategy::LeastLoad(LeastLoad::parse(strategy.settings, at)?),
            _ => {
                return Err(format!(
                    "{at}.strategy.type: unknown balancing strategy {kind:?}"
                ));
            }
        };
        Ok(Self {
            outbounds,
            outbound_names: raw.outbound_names,
            fallback: raw.fallback.filter(|tag| !tag.is_empty()),
            default: raw.default.filter(|tag| !tag.is_empty()),
            observatory: raw.observatory.filter(|tag| !tag.is_empty()),
            strategy,
        })
    }
}

impl LeastLoad {
    fn parse(settings: Option<Value>, at: &str) -> Result<Self, String> {
        let raw: RawLeastLoad = settings
            .map(|mut settings| {
                lowercase_keys(&mut settings);
                if let Some(costs) = settings.get_mut("costs").and_then(Value::as_array_mut) {
                    for cost in costs {
                        lowercase_keys(cost);
                    }
                }
                serde_json::from_value(settings)
            })
            .transpose()
            .map_err(|err| format!("{at}.strategy.settings: {err}"))?
            .unwrap_or_default();
        let parse = |raw: &str, field: &str| {
            parse_duration(raw)
                .ok_or_else(|| format!("{at}.strategy.settings.{field}: invalid duration {raw:?}"))
        };
        let max_rtt_ns = raw
            .max_rtt
            .as_deref()
            .map(|raw| parse(raw, "maxRTT"))
            .transpose()?
            .unwrap_or_default()
            .max(0);
        let mut baselines_ns = Vec::new();
        for (index, baseline) in raw.baselines.unwrap_or_default().into_iter().enumerate() {
            let duration = parse(&baseline, &format!("baselines[{index}]"))?;
            if duration > 0 {
                baselines_ns.push(duration);
            }
        }
        let costs = raw.costs.unwrap_or_default();
        if costs
            .iter()
            .any(|cost| cost.value.is_some_and(|value| !value.is_finite()))
        {
            return Err(format!(
                "{at}.strategy.settings.costs: value exceeds the f32 range"
            ));
        }
        Ok(Self {
            expected: raw.expected.unwrap_or_default().max(0) as usize,
            baselines_ns,
            max_rtt_ns,
            tolerance: (raw.tolerance.unwrap_or_default() as f32).clamp(0.0, 1.0),
            costs,
        })
    }
}

fn lowercase_keys(value: &mut Value) {
    if let Some(object) = value.as_object_mut() {
        *object = std::mem::take(object)
            .into_iter()
            .map(|(key, value)| (key.to_ascii_lowercase(), value))
            .collect();
    }
}

/// Signed Go `time.ParseDuration` used by Xray, in nanoseconds.
pub fn parse_duration(raw: &str) -> Option<i64> {
    let (negative, mut rest) = match raw.as_bytes().first() {
        Some(b'-') => (true, &raw[1..]),
        Some(b'+') => (false, &raw[1..]),
        _ => (false, raw),
    };
    if rest == "0" {
        return Some(0);
    }
    if rest.is_empty() {
        return None;
    }
    let mut total = 0u64;
    while !rest.is_empty() {
        let number_end = rest
            .find(|character: char| !character.is_ascii_digit() && character != '.')
            .unwrap_or(rest.len());
        let number = &rest[..number_end];
        let (whole, fraction) = number.split_once('.').unwrap_or((number, ""));
        if (whole.is_empty() && fraction.is_empty()) || fraction.contains('.') {
            return None;
        }
        let whole: u64 = if whole.is_empty() {
            0
        } else {
            whole.parse().ok()?
        };
        rest = &rest[number_end..];
        let unit_end = rest
            .find(|character: char| character.is_ascii_digit() || character == '.')
            .unwrap_or(rest.len());
        let unit = match &rest[..unit_end] {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            _ => return None,
        };
        let mut numerator = 0u64;
        let mut scale = 1.0;
        for digit in fraction.bytes() {
            let next = numerator * 10 + u64::from(digit - b'0');
            if next > (1 << 63) {
                break;
            }
            numerator = next;
            scale *= 10.0;
            if numerator > (1 << 63) / 10 {
                break;
            }
        }
        let nanos = whole.checked_mul(unit)?;
        let fraction = (numerator as f64 * (unit as f64 / scale)) as u64;
        total = total.checked_add(nanos)?.checked_add(fraction)?;
        rest = &rest[unit_end..];
    }
    if negative && total == (1 << 63) {
        Some(i64::MIN)
    } else {
        let nanos = i64::try_from(total).ok()?;
        Some(if negative { -nanos } else { nanos })
    }
}

/// Validate links and cycles in the portion of the outbound graph reachable
/// from Xray balancers. Leave unrelated legacy outbound graphs alone.
pub fn validate_references(root: &Map<String, Value>) -> Result<(), String> {
    let is_balancer =
        |value: &Value| value.get("type").and_then(Value::as_str) == Some("xray_balancer");
    let outbounds = ["outbounds", "endpoints"]
        .into_iter()
        .filter_map(|field| root.get(field).and_then(Value::as_array))
        .flatten();
    if !outbounds.clone().any(is_balancer) {
        return Ok(());
    }
    let outbounds: Vec<_> = outbounds.collect();
    let tags: HashMap<_, _> = outbounds
        .iter()
        .enumerate()
        .filter_map(|(index, outbound)| Some((outbound.get("tag")?.as_str()?, index)))
        .collect();
    let default = outbounds.iter().position(|outbound| !is_balancer(outbound));
    let observatories = root.get("xray_observatories").and_then(Value::as_object);
    let mut edges = vec![Vec::new(); outbounds.len()];
    let mut groups = Vec::new();
    for (index, outbound) in outbounds.iter().enumerate() {
        let at = format!("outbounds[{index}]");
        if is_balancer(outbound) {
            let group = Options::parse(outbound, &at)?;
            if let Some(observer) = &group.observatory
                && !observatories.is_some_and(|items| items.contains_key(observer))
            {
                return Err(format!(
                    "{at}.observatory: unknown observatory {observer:?}"
                ));
            }
            let deps = group
                .outbounds
                .iter()
                .chain(&group.fallback)
                .chain(&group.default);
            for tag in deps {
                let child = tags.get(tag.as_str()).copied().ok_or_else(|| {
                    format!("{at}: xray_balancer references unknown outbound {tag:?}")
                })?;
                edges[index].push(child);
            }
            if group.fallback.is_none() && group.default.is_none() {
                edges[index].extend(default);
            }
            groups.push(index);
        } else {
            let children = outbound.get("outbounds").and_then(Value::as_array);
            let detour = outbound.get("detour");
            for tag in children
                .into_iter()
                .flatten()
                .chain(detour)
                .filter_map(Value::as_str)
            {
                edges[index].extend(tags.get(tag).copied());
            }
        }
    }
    let mut state = vec![0; edges.len()];
    for root in groups {
        let mut stack = vec![(root, 0)];
        while let Some((index, next_child)) = stack.last_mut() {
            if state[*index] == 2 {
                stack.pop();
                continue;
            }
            state[*index] = 1;
            if let Some(&next) = edges[*index].get(*next_child) {
                *next_child += 1;
                if state[next] == 1 {
                    return Err(format!(
                        "outbounds[{root}]: cycle in xray_balancer outbound graph"
                    ));
                }
                stack.push((next, 0));
            } else {
                state[*index] = 2;
                stack.pop();
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn xray_duration_is_signed_and_has_go_units() {
        assert_eq!(parse_duration("1m2.003s4µs5ns"), Some(62_003_004_005));
        assert_eq!(parse_duration("-0.1µs"), Some(-100));
        assert_eq!(parse_duration("+.125ms"), Some(125_000));
        assert_eq!(parse_duration("-0"), Some(0));
        assert_eq!(parse_duration("9223372036854775807ns"), Some(i64::MAX));
        assert_eq!(parse_duration("-9223372036854775808ns"), Some(i64::MIN));
        for invalid in [
            "1d",
            "1",
            "1.1.1ms",
            " 1ms",
            "1e3ms",
            "9223372036854775808ns",
        ] {
            assert_eq!(parse_duration(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn least_load_normalizes_like_xray_and_keeps_baseline_order() {
        let value = json!({"type":"xray_balancer", "strategy":{"type":"LEASTLOAD", "settings":{
            "maxRTT":"-1s", "baselines":["1s", "0", "-1ns", "50ms"], "expected":-2,
            "tolerance":2.0
        }}});
        let group = Options::parse(&value, "group").unwrap();
        let Strategy::LeastLoad(settings) = group.strategy else {
            panic!()
        };
        assert_eq!(settings.max_rtt_ns, 0);
        assert_eq!(settings.baselines_ns, [1_000_000_000, 50_000_000]);
        assert_eq!(settings.expected, 0);
        assert_eq!(settings.tolerance, 1.0);
    }

    #[test]
    fn config_check_validates_balancer_references_and_cycles() {
        let mut root = json!({"outbounds":[
            {"type":"direct", "tag":"direct"},
            {"type":"xray_balancer", "tag":"provider", "outbounds":[], "default":"direct"}
        ]});
        let check = |value: &Value| crate::check_str(&value.to_string());
        assert!(check(&root).is_ok());
        root["outbounds"][1]["outbounds"] = json!(["not-defined"]);
        assert!(check(&root).unwrap_err().contains("unknown outbound"));
        root["outbounds"][1]["outbounds"] = json!(["direct"]);
        root["outbounds"][1]["observatory"] = json!("not-defined");
        assert!(check(&root).unwrap_err().contains("unknown observatory"));
        root["outbounds"][1]["observatory"] = Value::Null;
        root["outbounds"][1]["outbounds"] = json!(["outer"]);
        root["outbounds"].as_array_mut().unwrap().push(json!({
            "type":"selector", "tag":"outer", "outbounds":["provider"]
        }));
        assert!(check(&root).unwrap_err().contains("cycle"));
    }
}
