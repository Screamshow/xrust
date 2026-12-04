//! HTTP destination for both automatic and manual latency probes.
pub struct ProbeUrl {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub authority: String,
    pub path: String,
}

impl ProbeUrl {
    pub fn parse(url: &str) -> Option<Self> {
        Self::parse_inner(url, false).map(|(destination, _)| destination)
    }

    /// Xray observatory URLs can carry HTTP Basic credentials and an unescaped
    /// path. The returned credentials are the decoded `username:password`
    /// payload, separate from the destination and request target.
    pub fn parse_with_userinfo(url: &str) -> Option<(Self, Option<Vec<u8>>)> {
        Self::parse_inner(url, true)
    }

    fn parse_inner(url: &str, xray: bool) -> Option<(Self, Option<Vec<u8>>)> {
        let (scheme, rest) = url.split_once("://")?;
        let tls = if scheme.eq_ignore_ascii_case("https") {
            true
        } else if scheme.eq_ignore_ascii_case("http") {
            false
        } else {
            return None;
        };
        let target = rest.split('#').next()?;
        if xray && rest.bytes().any(|b| b.is_ascii_control())
            || !xray && target.bytes().any(|b| b.is_ascii_control() || b == b' ')
        {
            return None;
        }
        let (authority, path) = target.split_at(target.find(['/', '?']).unwrap_or(target.len()));
        if authority.contains(' ') {
            return None;
        }
        let (authority, credentials) = match authority.rsplit_once('@') {
            Some((userinfo, host)) if xray => (host, Some(decode_userinfo(userinfo)?)),
            Some(_) => return None,
            None => (authority, None),
        };
        let (host, port) = if let Some(literal) = authority.strip_prefix('[') {
            let (host, suffix) = literal.split_once(']')?;
            host.parse::<std::net::Ipv6Addr>().ok()?;
            (
                host,
                if suffix.is_empty() {
                    None
                } else {
                    Some(suffix.strip_prefix(':')?)
                },
            )
        } else {
            let (host, port) = authority
                .split_once(':')
                .map_or((authority, None), |(host, port)| (host, Some(port)));
            if host.is_empty() || host.contains(['[', ']', '@', '\\']) {
                return None;
            }
            (host, port)
        };
        let port = match port {
            Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => p.parse().ok()?,
            Some(_) => return None,
            None if tls => 443,
            None => 80,
        };
        let path = if xray {
            xray_request_target(path)?
        } else if path.starts_with('/') {
            path.to_owned()
        } else {
            format!("/{path}")
        };
        Some((
            Self {
                tls,
                host: host.to_owned(),
                port,
                authority: authority.to_owned(),
                path,
            },
            credentials,
        ))
    }
}

fn xray_request_target(target: &str) -> Option<String> {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut escaped = String::with_capacity(target.len() + 1);
    if path.is_empty() {
        escaped.push('/');
    }
    let mut bytes = path.bytes();
    const HEX: &[u8] = b"0123456789ABCDEF";
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let high = bytes.next().filter(u8::is_ascii_hexdigit)?;
            let low = bytes.next().filter(u8::is_ascii_hexdigit)?;
            escaped.push('%');
            escaped.push(char::from(high));
            escaped.push(char::from(low));
        } else if byte.is_ascii_alphanumeric() || b"/-._~!$&'()*+,;=:@[]".contains(&byte) {
            escaped.push(char::from(byte));
        } else {
            escaped.push('%');
            escaped.push(char::from(HEX[usize::from(byte >> 4)]));
            escaped.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    if target.contains('?') {
        // Go leaves RawQuery alone. Preserve delimiters, '+' and existing
        // escapes, while rejecting a raw space in the HTTP request line.
        if query.contains(' ') {
            return None;
        }
        escaped.push('?');
        escaped.push_str(query);
    }
    Some(escaped)
}

fn decode_userinfo(raw: &str) -> Option<Vec<u8>> {
    let mut decoded = Vec::with_capacity(raw.len() + 1);
    let mut bytes = raw.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let high = char::from(bytes.next()?).to_digit(16)? as u8;
            let low = char::from(bytes.next()?).to_digit(16)? as u8;
            decoded.push(high << 4 | low);
        } else if byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&byte) {
            decoded.push(byte);
        } else {
            return None;
        }
    }
    if !raw.contains(':') {
        decoded.push(b':');
    }
    Some(decoded)
}

#[cfg(test)]
mod tests {
    use super::ProbeUrl;

    #[test]
    fn probe_authority_and_target() {
        for (url, host, port, authority, path) in [
            ("https://[::1]?a=1#frag", "::1", 443, "[::1]", "/?a=1"),
            ("http://[::1]:81/ok", "::1", 81, "[::1]:81", "/ok"),
            ("http://site:8000", "site", 8000, "site:8000", "/"),
            ("https://site?q=1", "site", 443, "site", "/?q=1"),
        ] {
            let p = ProbeUrl::parse(url).unwrap();
            assert_eq!(
                (
                    p.host.as_str(),
                    p.port,
                    p.authority.as_str(),
                    p.path.as_str()
                ),
                (host, port, authority, path)
            );
        }
        for url in [
            "ftp://site/",
            "http:///x",
            "http://[::1]junk/",
            "http://::1/",
            "http://site:bad/",
            "http://site:65536/",
        ] {
            assert!(ProbeUrl::parse(url).is_none(), "{url}");
        }
    }

    #[test]
    fn xray_userinfo_decodes_once_without_changing_the_destination() {
        let url = "https://u+%3A:p%2540%2B%ff@[::1]:81/path?q=x";
        assert!(ProbeUrl::parse(url).is_none());
        let (probe, credentials) = ProbeUrl::parse_with_userinfo(url).unwrap();
        assert!(probe.tls);
        assert_eq!(probe.host, "::1");
        assert_eq!(probe.authority, "[::1]:81");
        assert_eq!(probe.path, "/path?q=x");
        assert_eq!(credentials.as_deref(), Some(&b"u+::p%40+\xff"[..]));
        assert_eq!(
            ProbeUrl::parse_with_userinfo("https://user@site/")
                .unwrap()
                .1
                .as_deref(),
            Some(&b"user:"[..])
        );
        for invalid in [
            "https://user:%z0@site/",
            "https://user:%@site/",
            "https://user@/",
        ] {
            assert!(ProbeUrl::parse_with_userinfo(invalid).is_none());
        }
    }

    #[test]
    fn xray_escapes_only_the_unescaped_path_bytes() {
        let url = "https://probe.test/путь test%2f+node?q=x+y&k=%2F";
        assert!(ProbeUrl::parse(url).is_none());
        let (probe, _) = ProbeUrl::parse_with_userinfo(url).unwrap();
        assert_eq!(
            probe.path,
            "/%D0%BF%D1%83%D1%82%D1%8C%20test%2f+node?q=x+y&k=%2F"
        );
        assert_eq!(
            ProbeUrl::parse_with_userinfo("https://probe.test?")
                .unwrap()
                .0
                .path,
            "/?"
        );
        for invalid in [
            "https://probe.test/bad%0",
            "https://probe.test/bad%zz",
            "https://probe.test/line\r\nnext",
            "https://bad host/path",
        ] {
            assert!(
                ProbeUrl::parse_with_userinfo(invalid).is_none(),
                "{invalid:?}"
            );
        }
    }
}
