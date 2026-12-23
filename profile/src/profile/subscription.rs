use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use serde_json::Value;
use std::fmt::Write;

mod quic;
mod v_share;

fn decode_base64(bytes: &[u8]) -> Option<Vec<u8>> {
    let engine = if bytes.ends_with(b"=") {
        STANDARD
    } else {
        STANDARD_NO_PAD
    };
    engine.decode(bytes).ok()
}

pub fn convert_subscription(mut bytes: Vec<u8>) -> Option<Vec<u8>> {
    if !bytes.contains(&b':') {
        bytes.retain(|b| !matches!(b, b'\r' | b'\n'));
        bytes = decode_base64(&bytes)?;
    }
    let mut allocate = super::name_allocator(Vec::new());
    let lines = std::str::from_utf8(&bytes)
        .ok()?
        .split('\n')
        .map(|line| line.trim_end_matches([' ', '\r']))
        .filter(|line| !line.is_empty());
    let (_, yaml) = render(lines, |name, _| allocate(name))?;
    Some(yaml)
}

pub fn convert_share_links(links: &[String], reserved: Vec<String>) -> Option<(String, Vec<u8>)> {
    let mut allocate = super::name_allocator(reserved);
    let lines = links.iter().map(|line| line.trim_end_matches([' ', '\r']));
    render(lines, |name, server| {
        allocate(super::links::base(&name, server).to_owned())
    })
}

fn render<'a>(
    lines: impl Iterator<Item = &'a str>,
    mut name_for: impl FnMut(String, &str) -> String,
) -> Option<(String, Vec<u8>)> {
    let mut yaml = String::from("proxies:\n");
    let mut first = None;
    for line in lines {
        let (scheme, body) = line.split_once("://")?;
        if !scheme.eq_ignore_ascii_case("ss") && !scheme.eq_ignore_ascii_case("trojan") {
            let scheme = scheme.to_ascii_lowercase();
            let (mut proxy, fragment) = match scheme.as_str() {
                "vless" | "vmess" => v_share::parse(&scheme, body)?,
                "hy2" | "hysteria2" | "hy2+realm" | "hysteria2+realm" | "tuic" => {
                    quic::parse(&scheme, body)?
                }
                _ => return None,
            };
            let name = name_for(fragment, proxy["server"].as_str()?);
            first.get_or_insert_with(|| name.clone());
            proxy["name"] = name.into();
            yaml.push_str("  - ");
            write_fields(&mut yaml, &proxy, 4)?;
            yaml.push('\n');
            continue;
        }
        let (address, fragment) = body.split_once('#').unwrap_or((body, ""));
        let (auth, server, port) = parse_address(address)?;
        let (kind, password) = if scheme.eq_ignore_ascii_case("trojan") && !auth.contains(':') {
            yaml.push_str("  - client-fingerprint: \"chrome\"\n");
            ("trojan", decode(auth)?)
        } else if scheme.eq_ignore_ascii_case("ss") {
            let (cipher, password) = ss_credentials(auth)?;
            writeln!(yaml, "  - cipher: {}", quoted(&cipher)?).ok()?;
            ("ss", password)
        } else {
            return None;
        };
        let name = name_for(decode(fragment)?, server);
        writeln!(yaml, "    name: {}", quoted(&name)?).ok()?;
        first.get_or_insert(name);
        writeln!(yaml, "    password: {}", quoted(&password)?).ok()?;
        writeln!(yaml, "    port: \"{port}\"\n    server: \"{server}\"").ok()?;
        if kind == "trojan" {
            yaml.push_str("    skip-cert-verify: false\n");
        }
        writeln!(yaml, "    type: \"{kind}\"\n    udp: true").ok()?;
    }
    Some((first?, yaml.into_bytes()))
}

fn parse_address(address: &str) -> Option<(&str, &str, &str)> {
    let (auth, endpoint) = address.rsplit_once('@')?;
    let (server, port) = parse_endpoint(endpoint)?;
    valid_auth(auth).then_some((auth, server, port))
}

fn valid_auth(auth: &str) -> bool {
    !auth.is_empty()
        && auth
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._:~!$&'()*+,;=%@".contains(&b))
}

fn query_pairs(raw: &str) -> impl Iterator<Item = Option<(&str, String)>> {
    raw.split('&').filter(|pair| !pair.is_empty()).map(|pair| {
        let (key, value) = pair.split_once('=')?;
        if pair.contains(';') || pair.chars().any(char::is_control) {
            return None;
        }
        Some((key, decode(&value.replace('+', " "))?))
    })
}

// Keys come exclusively from the protocol mappings, never from the link.
fn write_fields(out: &mut String, fields: &Value, indent: usize) -> Option<()> {
    for (index, (key, value)) in fields.as_object()?.iter().enumerate() {
        if index > 0 {
            write!(out, "\n{:indent$}", "").ok()?;
        }
        write!(out, "{key}:").ok()?;
        let nested = indent + 2;
        match value {
            Value::Object(map) if map.is_empty() => out.push_str(" {}"),
            Value::Object(_) => {
                write!(out, "\n{:nested$}", "").ok()?;
                write_fields(out, value, nested)?;
            }
            Value::Array(items) => {
                for item in items {
                    write!(out, "\n{:nested$}- {}", "", quoted(item.as_str()?)?).ok()?;
                }
            }
            Value::String(s) => write!(out, " {}", quoted(s)?).ok()?,
            Value::Number(_) | Value::Bool(_) => write!(out, " {value}").ok()?,
            Value::Null => return None,
        }
    }
    Some(())
}

fn parse_endpoint(endpoint: &str) -> Option<(&str, &str)> {
    let (host, port) = endpoint
        .strip_suffix('/')
        .unwrap_or(endpoint)
        .rsplit_once(':')?;
    port_number(port)?;
    Some((parse_host(host)?, port))
}

fn port_number(port: &str) -> Option<u16> {
    let number = port.parse::<u16>().ok()?;
    (number > 0 && port.bytes().all(|b| b.is_ascii_digit())).then_some(number)
}

fn parse_host(host: &str) -> Option<&str> {
    if let Some(ip) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        ip.parse::<std::net::Ipv6Addr>().ok()?;
        Some(ip)
    } else if !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
    {
        Some(host)
    } else {
        None
    }
}

fn ss_credentials(auth: &str) -> Option<(String, String)> {
    if let Some((cipher, password)) = auth.split_once(':') {
        return Some((decode(cipher)?, decode(password)?));
    }
    // Accept only the alphabet shared by both base64 variants.
    if !auth.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let credentials = String::from_utf8(STANDARD_NO_PAD.decode(auth).ok()?).ok()?;
    let (cipher, password) = credentials.split_once(':')?;
    Some((cipher.to_owned(), password.to_owned()))
}

pub(super) fn decode(value: &str) -> Option<String> {
    let mut parts = value.split('%');
    let mut result = parts.next()?.as_bytes().to_vec();
    for part in parts {
        let (hex, rest) = part.split_at_checked(2)?;
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        result.push(u8::from_str_radix(hex, 16).ok()?);
        result.extend_from_slice(rest.as_bytes());
    }
    String::from_utf8(result).ok()
}

pub(super) fn quoted(value: &str) -> Option<String> {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' | '\\' => out.push('\\'),
            '\u{2028}' | '\u{2029}' | '\u{feff}' | '\u{fffe}' | '\u{ffff}' => return None,
            _ if ch.is_control() => return None,
            _ => {}
        }
        out.push(ch);
    }
    out.push('"');
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_and_wrapped_base64_preserve_fragment_numbering() {
        let lines = "SS://aes-256-gcm:p%40ss%3Aword@a.example:8388  \r\n\n\
                     trojan://p@b.example:443#\n\
                     trojan://p@c.example:443#-01\n";
        let yaml = convert_subscription(lines.as_bytes().to_vec()).unwrap();
        for engine in [STANDARD, STANDARD_NO_PAD] {
            let mut wrapped = engine.encode(lines);
            wrapped.insert_str(17, "\r\n");
            assert_eq!(convert_subscription(wrapped.into_bytes()).unwrap(), yaml);
        }
        let text = String::from_utf8(yaml).unwrap();
        assert!(text.contains("password: \"p@ss:word\""));
        assert!(text.contains("name: \"\""));
        assert_eq!(text.matches("name: \"-01\"").count(), 1);
        assert!(text.contains("name: \"-01-01\""));
    }

    #[test]
    fn unsupported_or_malformed_lines_decline_the_entire_batch() {
        for line in [
            "proxies: []",
            "vmess://other",
            "vmess://id@host:443?type=ws&host=test",
            "vless://id@host:443?type=httpupgrade",
            "vless://id@host:443?type=xhttp&extra=%7B%7D",
            "vless://id@host:443?type=tcp&type=grpc",
            "vmess://id@host:443?security=tls&sni=%ZZ",
            "vless://id@host:443?security=tls&unrecognized=true",
            "vless://id@host:443?type=grpc&serviceName=svc%0Arules%3A",
            "ss://invalid@a:123",
            "ss://aes-128-gcm:p@a:80/?plugin=obfs",
            "hy2://pw@a:443,70000",
            "hysteria2://pw@a:443,6000-5000",
            "hy2://pw@[::1]:443,8443",
            "hy2://pw@a:443?insecure=1&insecure=0",
            "hy2://bad%2@a:443",
            "hy2+realm://token@a/room?auth=a&auth=b",
            "tuic://id:pw@a:443?allow_insecure=1",
            "tuic://id:pw@a:443?alpn=h3%0Arules%3A",
            "trojan://pw@a:443?allowInsecure=true",
            "trojan://user:pw@a:443",
            "trojan://pw@a:443#%ZZ",
            "trojan://pw@a:443#name%0Arules%3A",
            "trojan://pw@a:65536",
            "trojan://pw@a:443/%23",
        ] {
            let links = ["trojan://pass@host:443#ok".to_owned(), line.to_owned()];
            assert!(convert_subscription(links.join("\n").into_bytes()).is_none());
            assert!(convert_share_links(&links, vec![]).is_none());
        }
        assert!(convert_subscription(vec![0xff]).is_none());
        assert!(convert_subscription(Vec::new()).is_none());
    }
}

pub fn quota(header: &str) -> serde_json::Value {
    use serde_json::{json, Map, Value};
    let mut values = Map::new();
    for field in header.split(';') {
        let Some((key, raw)) = field.split_once('=') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let limit = match key.as_str() {
            "upload" | "download" | "total" => 9_007_199_254_740_991.0,
            "expire" => 8_640_000_000_000.0,
            _ => continue,
        };
        if let Ok(value) = raw.trim().parse::<f64>() {
            if (0.0..=limit).contains(&value) {
                values.insert(key, json!(value as u64));
            }
        }
    }
    Value::Object(values)
}
