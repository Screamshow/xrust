use serde_json::{Map, Value};

#[derive(Clone, Copy, Debug, Default)]
pub struct Range {
    pub min: u32,
    pub max: u32,
}

impl Range {
    fn parse(value: &Value, at: &str) -> Result<Self, String> {
        let invalid = || format!("{at}: expected a nonnegative int32 or range");
        let (left, right) = if let Some(value) = value.as_str() {
            if value.is_empty() {
                (0, 0)
            } else {
                crate::xhttp_int_range(value).ok_or_else(invalid)?
            }
        } else {
            let n = value
                .as_i64()
                .and_then(|n| i32::try_from(n).ok())
                .ok_or_else(invalid)?;
            (n, n)
        };
        Ok(Self {
            min: u32::try_from(left).map_err(|_| invalid())?,
            max: u32::try_from(right).map_err(|_| invalid())?,
        })
    }
}

#[derive(Clone, Debug)]
pub struct TlsHelloFragment {
    pub hello: Fragment,
    pub first_write: Option<Fragment>,
}

#[derive(Clone, Debug)]
pub struct Fragment {
    pub lengths: Vec<Range>,
    pub delays: Vec<Range>,
    pub max_split: Range,
}

impl TlsHelloFragment {
    /// Native endpoint options used by both the config checker and the dialer.
    pub fn from_endpoint(endpoint: &Map<String, Value>, at: &str) -> Result<Option<Self>, String> {
        let Some(mask) = endpoint.get("finalmask").filter(|v| !v.is_null()) else {
            return Ok(None);
        };
        let at = format!("{at}.finalmask");
        let mask = object(mask, &at)?;
        reject_extra(mask, &["tcp"], &at)?;
        let Some(tcp) = mask.get("tcp").filter(|v| !v.is_null()) else {
            return Ok(None);
        };
        let tcp = tcp
            .as_array()
            .ok_or_else(|| format!("{at}.tcp: expected an array"))?;
        if tcp.is_empty() {
            return Ok(None);
        }
        if tcp.len() > 2 {
            return Err(format!(
                "{at}.tcp: only tlshello followed by 1-1 is supported"
            ));
        }
        let hello = Fragment::parse(&tcp[0], "tlshello", &format!("{at}.tcp[0]"))?;
        let first_write = tcp
            .get(1)
            .map(|mask| Fragment::parse(mask, "1-1", &format!("{at}.tcp[1]")))
            .transpose()?;

        let tls = endpoint.get("tls").unwrap_or(&Value::Null);
        if tls.get("enabled").and_then(Value::as_bool) != Some(true) {
            return Err(format!("{at}: fragment tlshello requires TLS or REALITY"));
        }
        if ["fragment", "record_fragment"]
            .iter()
            .any(|key| tls.get(key).and_then(Value::as_bool) == Some(true))
        {
            return Err(format!(
                "{at}: fragment tlshello conflicts with native TLS fragmentation"
            ));
        }
        let transport = endpoint
            .get("transport")
            .and_then(|t| t.get("type"))
            .and_then(Value::as_str);
        let alpn = tls.get("alpn");
        let h3 = alpn.and_then(Value::as_str) == Some("h3")
            || matches!(alpn.and_then(Value::as_array).map(Vec::as_slice), Some([v]) if v.as_str() == Some("h3"));
        let reality = tls.pointer("/reality/enabled").and_then(Value::as_bool) == Some(true);
        if transport == Some("quic") || transport == Some("xhttp") && h3 && !reality {
            return Err(format!("{at}: fragment tlshello requires TCP"));
        }
        Ok(Some(Self { hello, first_write }))
    }
}

impl Fragment {
    fn parse(item: &Value, packets: &str, at: &str) -> Result<Self, String> {
        let item = object(item, at)?;
        reject_extra(item, &["type", "settings"], at)?;
        if item.get("type").and_then(Value::as_str) != Some("fragment") {
            return Err(format!("{at}.type: only fragment is supported"));
        }
        let settings = item
            .get("settings")
            .ok_or_else(|| format!("{at}.settings: expected an object"))?;
        let at = format!("{at}.settings");
        let settings = object(settings, &at)?;
        reject_extra(
            settings,
            &[
                "packets", "length", "lengths", "delay", "delays", "maxSplit",
            ],
            &at,
        )?;
        if !settings
            .get("packets")
            .and_then(Value::as_str)
            .is_some_and(|mode| mode.eq_ignore_ascii_case(packets))
        {
            return Err(format!("{at}.packets: expected {packets}"));
        }

        let ranges = |single, plural| {
            if let Some(value) = settings.get(plural).filter(|v| !v.is_null()) {
                let items = value
                    .as_array()
                    .ok_or_else(|| format!("{at}.{plural}: expected an array"))?;
                if !items.is_empty() {
                    return items
                        .iter()
                        .enumerate()
                        .map(|(i, value)| Range::parse(value, &format!("{at}.{plural}[{i}]")))
                        .collect::<Result<Vec<_>, _>>();
                }
            }
            Ok(vec![optional_range(settings, single, &at)?])
        };
        let lengths = ranges("length", "lengths")?;
        if lengths.last().is_some_and(|range| range.min == 0) {
            return Err(format!("{at}: final fragment length must be positive"));
        }
        let delays = ranges("delay", "delays")?;
        let max_split = optional_range(settings, "maxSplit", &at)?;

        Ok(Self {
            lengths,
            delays,
            max_split,
        })
    }
}

fn object<'a>(value: &'a Value, at: &str) -> Result<&'a Map<String, Value>, String> {
    value
        .as_object()
        .ok_or_else(|| format!("{at}: expected an object"))
}

fn reject_extra(obj: &Map<String, Value>, allowed: &[&str], at: &str) -> Result<(), String> {
    if let Some(key) = obj.keys().find(|k| !allowed.contains(&k.as_str())) {
        return Err(format!("{at}.{key}: unsupported field"));
    }
    Ok(())
}

fn optional_range(obj: &Map<String, Value>, key: &str, at: &str) -> Result<Range, String> {
    obj.get(key)
        .filter(|v| !v.is_null())
        .map_or(Ok(Range::default()), |value| {
            Range::parse(value, &format!("{at}.{key}"))
        })
}
