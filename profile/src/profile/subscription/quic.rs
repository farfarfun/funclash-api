use super::{decode, parse_address, parse_host, port_number, query_pairs, valid_auth};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fmt::Write;

pub(super) fn parse(scheme: &str, body: &str) -> Option<(Value, String)> {
    let (address, fragment) = body.split_once('#').unwrap_or((body, ""));
    let (address, raw) = address.split_once('?').unwrap_or((address, ""));
    let realm = scheme.ends_with("+realm");
    let mut query = HashMap::new();
    let mut stun = Vec::new();
    for pair in query_pairs(raw) {
        let (key, value) = pair?;
        if realm && key == "stun" {
            stun.push(value);
        } else if query.insert(key, value).is_some() {
            return None;
        }
    }
    let mut proxy = if scheme == "tuic" {
        tuic(address, &mut query)?
    } else {
        hysteria2(address, &mut query, realm, stun)?
    };
    if let Some(alpn) = query.remove("alpn").filter(|s| !s.is_empty()) {
        proxy["alpn"] = alpn.split(',').collect();
    }
    if !query.is_empty() {
        return None;
    }
    Some((proxy, decode(fragment)?))
}

fn tuic(address: &str, query: &mut HashMap<&str, String>) -> Option<Value> {
    let (auth, server, port) = parse_address(address)?;
    let mut proxy = json!({"type": "tuic", "server": server, "port": port, "udp": true});
    if let Some((uuid, password)) = auth.split_once(':') {
        proxy["uuid"] = decode(uuid)?.into();
        proxy["password"] = decode(password)?.into();
    } else {
        proxy["token"] = decode(auth)?.into();
    }
    for (key, field) in [
        ("congestion_control", "congestion-controller"),
        ("udp_relay_mode", "udp-relay-mode"),
        ("sni", "sni"),
    ] {
        if let Some(value) = query.remove(key).filter(|s| !s.is_empty()) {
            proxy[field] = value.into();
        }
    }
    match query.remove("disable_sni").as_deref() {
        Some("1") => proxy["disable-sni"] = true.into(),
        None | Some("0" | "") => {}
        _ => return None,
    }
    Some(proxy)
}

fn hysteria2(
    address: &str,
    query: &mut HashMap<&str, String>,
    realm: bool,
    stun: Vec<String>,
) -> Option<Value> {
    let (authority, path) = address.split_once('/').unwrap_or((address, ""));
    let (auth, endpoint) = authority.rsplit_once('@').unwrap_or(("", authority));
    if !auth.is_empty() && !valid_auth(auth) {
        return None;
    }
    let (host, ports) = if endpoint.ends_with(']') || !endpoint.contains(':') {
        (endpoint, "443")
    } else {
        endpoint.rsplit_once(':')?
    };
    let server = parse_host(host)?;
    let port = ports.split([',', '-']).next()?;
    port_number(port)?;
    let insecure = match query.remove("insecure").as_deref() {
        Some("1" | "t" | "T" | "true" | "True" | "TRUE") => true,
        None | Some("" | "0" | "f" | "F" | "false" | "False" | "FALSE") => false,
        _ => return None,
    };
    let mut proxy = json!({
        "type": "hysteria2", "server": server, "port": port,
        "skip-cert-verify": insecure, "fingerprint": query.remove("pinSHA256").unwrap_or_default(),
    });
    for field in ["obfs", "obfs-password", "sni", "up", "down"] {
        proxy[field] = query.remove(field).unwrap_or_default().into();
    }
    if port != ports {
        if realm || host.starts_with('[') {
            return None;
        }
        for range in ports.split(',') {
            let (start, end) = range.split_once('-').unwrap_or((range, range));
            if port_number(start)? > port_number(end)? {
                return None;
            }
        }
        proxy["ports"] = ports.into();
    }
    if realm {
        let mut opts = json!({
            "enable": true, "server-url": format!("https://{endpoint}"),
            "token": decode(auth)?, "realm-id": decode(path)?,
        });
        if !stun.is_empty() {
            opts["stun-servers"] = stun.into();
        }
        proxy["realm-opts"] = opts;
        if let Some(password) = query.remove("auth").filter(|s| !s.is_empty()) {
            proxy["password"] = password.into();
        }
    } else if !path.is_empty() {
        return None;
    } else if !auth.is_empty() {
        proxy["password"] = escaped_auth(auth)?.into();
    }
    Some(proxy)
}

// Preserve only the first literal colon in the user info.
fn escaped_auth(auth: &str) -> Option<String> {
    let mut out = String::with_capacity(auth.len());
    for (i, component) in auth.splitn(2, ':').enumerate() {
        if i == 1 {
            out.push(':');
        }
        for byte in decode(component)?.bytes() {
            if byte.is_ascii_alphanumeric() || b"-._~$&+,;=".contains(&byte) {
                out.push(char::from(byte));
            } else {
                write!(out, "%{byte:02X}").ok()?;
            }
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn realm_keeps_the_original_authority_and_ordered_stun_servers() {
        let (proxy, _) = parse(
            "hy2+realm",
            "t%40k+en@[::1]/room%2F1?auth=a+b%2Bc&stun=first:3478&stun=second:3478",
        )
        .unwrap();
        assert_eq!(proxy["port"], "443");
        assert_eq!(proxy["password"], "a b+c");
        assert_eq!(
            proxy["realm-opts"],
            json!({
                "enable": true, "server-url": "https://[::1]", "token": "t@k+en",
                "realm-id": "room/1", "stun-servers": ["first:3478", "second:3478"],
            })
        );
    }

    #[test]
    fn tuic_token_uses_only_a_literal_colon_to_select_v5() {
        let (proxy, _) = parse("tuic", "tok%3Aen@host:443?disable_sni=1").unwrap();
        assert_eq!(proxy["token"], "tok:en");
        assert_eq!(proxy["disable-sni"], true);
        assert!(proxy.get("uuid").is_none());
        assert!(proxy.get("password").is_none());
    }
}
