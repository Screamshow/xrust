pub mod asn1_x509;
pub mod finalmask;
pub mod go_regex;
pub mod netip_parse;
pub mod probe_url;
pub mod srs;
pub mod validate;
pub mod vless_enc;
pub mod wireguard;
#[cfg(not(feature = "forkop-client-lite"))]
pub mod xhttp_quic;
pub mod xray_balancer;
pub mod xray_observatory;

use serde_json::Value;

/// Parse an Xray XHTTP signed integer or range and normalize its bounds.
pub fn xhttp_int_range(raw: &str) -> Option<(i32, i32)> {
    let raw = raw.trim();
    let separator = raw.char_indices().skip(1).find(|(_, ch)| *ch == '-');
    let (from, to) = match separator {
        Some((i, _)) => (
            raw[..i].trim().parse::<i32>().ok()?,
            raw[i + 1..].trim().parse::<i32>().ok()?,
        ),
        None => {
            let value = raw.parse::<i32>().ok()?;
            (value, value)
        }
    };
    Some((from.min(to), from.max(to)))
}

/// Named session alphabets used by Xray/sing-box X XHTTP configurations.
pub fn xhttp_session_table(table: &str) -> &str {
    match table {
        "ALPHABET" => "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "Alphabet" => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "BASE36" => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "Base62" => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "HEX" => "0123456789ABCDEF",
        "alphabet" => "abcdefghijklmnopqrstuvwxyz",
        "base36" => "0123456789abcdefghijklmnopqrstuvwxyz",
        "hex" => "0123456789abcdef",
        "number" => "0123456789",
        _ => table,
    }
}

/// Full `sing-box check` equivalent plus the reference's warning lines
/// (deprecated `route.lx_idle_*` aliases and friends), which do not fail the
/// check.
///
/// The config is read as a `Value` and every section is taken apart by the
/// module that needs it: a struct with one `Option<Value>` per section was only
/// ever a second copy of the schema.
pub fn check_str_warnings(raw: &str) -> Result<Vec<String>, String> {
    let value: Value = serde_json::from_str(raw).map_err(|e| e.to_string())?;
    validate::validate_with_warnings(&value)
}

/// Full `sing-box check` equivalent: schema parse + semantic validation.
pub fn check_str(raw: &str) -> Result<(), String> {
    check_str_warnings(raw).map(|_| ())
}

/// `check` of a parsed document without decoding local rule-set files: each
/// one must still open, but its body is left to the core that loads it. For a
/// planner beside a running core, which checks every changed file itself.
pub fn check_value_without_rule_set_payloads(value: &Value) -> Result<(), String> {
    validate::with_rule_set_payload_check(validate::RuleSetPayloadCheck::OpenOnly, || {
        validate::validate_with_warnings(value)
    })
    .map(|_| ())
}

/// `check` of a parsed document whose local rule-set files named in `loaded`
/// were already decoded and verified by the caller (a running instance that
/// loaded the very same files). Their payload is not decoded again; every
/// other part of the document is checked as `check_str` does.
pub fn check_value_with_loaded_rule_sets(
    value: &Value,
    loaded: &std::collections::HashSet<String>,
) -> Result<(), String> {
    validate::with_loaded_rule_set_files(loaded, || validate::validate_with_warnings(value))
        .map(|_| ())
}

/// Check a live reload. The router validates eligible local SRS payloads from
/// the same bytes it uses to build the candidate routing tables.
pub fn check_value_for_hot_reload(
    value: &Value,
    loaded: &std::collections::HashSet<String>,
) -> Result<(), String> {
    validate::with_rule_set_payload_check(validate::RuleSetPayloadCheck::DeferCompactSrs, || {
        check_value_with_loaded_rule_sets(value, loaded)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_json() {
        assert!(check_str("{not json").is_err());
    }

    #[test]
    fn loaded_rule_set_files_are_not_decoded_again() {
        let path =
            std::env::temp_dir().join(format!("xrust-loaded-set-{}.json", std::process::id()));
        std::fs::write(&path, "{broken").unwrap();
        let path_text = path.to_string_lossy().to_string();
        let root = serde_json::json!({"route": {"rule_set": [
            {"type": "local", "tag": "set", "format": "source", "path": path_text}
        ]}});
        let mut loaded = std::collections::HashSet::new();
        assert!(check_value_with_loaded_rule_sets(&root, &loaded).is_err());
        loaded.insert(path_text.clone());
        assert!(check_value_with_loaded_rule_sets(&root, &loaded).is_ok());
        // the exemption ends with the call
        assert!(check_str(&root.to_string()).is_err());
        // the rest of the document is still checked
        let mut bad = root.clone();
        bad["inbounds"] = serde_json::json!([{"type": "unknown"}]);
        assert!(check_value_with_loaded_rule_sets(&bad, &loaded).is_err());
        // without payloads: a broken body passes, a missing file does not
        assert!(check_value_without_rule_set_payloads(&root).is_ok());
        assert!(check_str(&root.to_string()).is_err());
        let mut missing = root.clone();
        missing["route"]["rule_set"][0]["path"] = serde_json::json!(format!("{path_text}.missing"));
        assert!(check_value_without_rule_set_payloads(&missing).is_err());
        assert!(check_value_without_rule_set_payloads(&bad).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn accepts_a_minimal_config() {
        check_str(r#"{"log":{"level":"warn"},"outbounds":[{"type":"direct"}]}"#).unwrap();
    }

    #[test]
    fn a_section_it_knows_nothing_about_fails_the_check() {
        // the permissive struct this used to parse into is gone; the reference
        // rejects a section it does not know, and so do we
        let err = check_str(r#"{"futureSection":{"a":1}}"#).unwrap_err();
        assert!(err.contains("futureSection"), "{err}");
    }
}
