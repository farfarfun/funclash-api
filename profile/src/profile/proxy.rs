use serde_json::{json, Map, Value};
type Fields = Map<String, Value>;
pub(super) const TYPES: &[&str] = &[
    "ss",
    "ssr",
    "socks5",
    "http",
    "vmess",
    "vless",
    "snell",
    "trojan",
    "hysteria",
    "hysteria2",
    "wireguard",
    "tuic",
    "shadowquic",
    "gost-relay",
    "direct",
    "dns",
    "reject",
    "rematch",
    "ssh",
    "mieru",
    "anytls",
    "sudoku",
    "masque",
    "trusttunnel",
    "openvpn",
    "tailscale",
    "zerotier",
    "easytier",
];
pub(super) fn required(kind: &str) -> &'static [&'static str] {
    match kind {
        "ss" => &["server", "port", "password", "cipher"],
        "ssr" => &["server", "port", "password", "cipher", "obfs", "protocol"],
        "vmess" => &["server", "port", "uuid", "alterId", "cipher"],
        "vless" => &["server", "port", "uuid"],
        "snell" => &["server", "port", "psk"],
        "trojan" | "anytls" => &["server", "port", "password"],
        "hysteria" => &["server", "up", "down"],
        "hysteria2" => &["server"],
        "wireguard" => &["private-key"],
        "ssh" => &["server", "port", "username"],
        "mieru" => &["server", "transport", "username", "password"],
        "sudoku" => &["server", "port", "key"],
        "masque" => &["server", "port", "private-key", "public-key"],
        "openvpn" => &["server", "port", "ca"],
        "zerotier" => &["network"],
        "socks5" | "http" | "tuic" | "shadowquic" | "gost-relay" | "trusttunnel" => {
            &["server", "port"]
        }
        _ => &[],
    }
}
pub(super) fn fields(kind: &str) -> &'static [&'static str] {
    match kind {
        "ss" => &["cipher", "password"],
        "ssr" => &["cipher", "protocol", "obfs", "password"],
        "vmess" => &["cipher", "alterId", "uuid"],
        "vless" => &["uuid"],
        "tuic" => &["uuid", "password"],
        "trojan" | "anytls" | "hysteria2" => &["password"],
        "hysteria" => &["up", "down", "authStr"],
        "snell" => &["psk"],
        "sudoku" => &["key"],
        "wireguard" | "masque" => &["privateKey", "publicKey"],
        "mieru" => &["transport", "username", "password"],
        "socks5" | "http" | "ssh" | "shadowquic" | "trusttunnel" | "gost-relay" | "openvpn" => {
            &["username", "password"]
        }
        _ => &[],
    }
}
fn choices(kind: &str, field: &str) -> &'static [&'static str] {
    match (field, kind) {
        ("cipher", "ss") => &[
            "aes-128-gcm",
            "aes-192-gcm",
            "aes-256-gcm",
            "chacha20-ietf-poly1305",
            "xchacha20-ietf-poly1305",
            "2022-blake3-aes-128-gcm",
            "2022-blake3-aes-256-gcm",
            "2022-blake3-chacha20-poly1305",
            "aes-128-ctr",
            "aes-192-ctr",
            "aes-256-ctr",
            "aes-128-cfb",
            "aes-192-cfb",
            "aes-256-cfb",
            "rc4-md5",
            "chacha20-ietf",
            "xchacha20",
            "chacha20",
            "none",
        ],
        ("cipher", "ssr") => &[
            "aes-128-ctr",
            "aes-192-ctr",
            "aes-256-ctr",
            "aes-128-cfb",
            "aes-192-cfb",
            "aes-256-cfb",
            "rc4-md5",
            "chacha20-ietf",
            "xchacha20",
            "chacha20",
            "none",
        ],
        ("cipher", "vmess") => &[
            "auto",
            "aes-128-gcm",
            "chacha20-poly1305",
            "aes-128-cfb",
            "none",
            "zero",
        ],
        ("protocol", "ssr") => &[
            "origin",
            "auth_sha1_v4",
            "auth_aes128_md5",
            "auth_aes128_sha1",
            "auth_chain_a",
            "auth_chain_b",
        ],
        ("protocol", "hysteria") => &["udp", "wechat-video", "faketcp"],
        ("obfs", "ssr") => &[
            "plain",
            "http_simple",
            "http_post",
            "random_head",
            "tls1.2_ticket_auth",
            "tls1.2_ticket_fastauth",
        ],
        ("obfs", "hysteria2") => &["salamander", "gecko"],
        ("transport", _) => &["TCP", "UDP"],
        ("network", "vmess") => &["tcp", "ws", "http", "h2", "grpc", "mekya", "mkcp"],
        ("network", "vless") => &["tcp", "ws", "http", "h2", "grpc", "xhttp"],
        ("network", "trojan") => &["tcp", "ws", "grpc"],
        ("flow", _) => &["xtls-rprx-vision"],
        ("clientFingerprint", _) => &[
            "chrome",
            "firefox",
            "safari",
            "ios",
            "android",
            "edge",
            "360",
            "qq",
            "random",
            "chrome120",
            "firefox120",
            "safari16",
            "none",
        ],
        ("plugin", _) => &[
            "obfs",
            "v2ray-plugin",
            "gost-plugin",
            "shadow-tls",
            "restls",
            "jls",
            "kcptun",
        ],
        ("obfsMode", _) => &["http", "tls", "shadow-tls", "restls", "jls"],
        ("congestionController", _) => &["cubic", "new_reno", "bbr", "bbr_meta_v1", "bbr_meta_v2"],
        ("udpRelayMode", _) => &["native", "quic"],
        ("ipVersion", _) => &["dual", "ipv4", "ipv6", "ipv4-prefer", "ipv6-prefer"],
        _ => &[],
    }
}

fn lookup<'a>(value: &'a Value, key: &str) -> Option<(&'a String, &'a Value)> {
    let map = value.as_object()?;
    map.get_key_value(key)
        .or_else(|| map.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)))
}

fn offers(kind: &str, doc: &Value, key: &str) -> bool {
    let value = |name| lookup(doc, name).and_then(|(_, v)| v.as_str());
    let network = |transport| {
        value("network") == Some(transport) && choices(kind, "network").contains(&transport)
    };
    match key {
        "privateKey" | "privateKeyPassphrase" => kind == "ssh",
        "preSharedKey" | "allowedIps" => kind == "wireguard",
        "obfs" | "up" | "down" => kind == "hysteria2",
        "obfsPassword" => {
            kind == "hysteria2" && lookup(doc, "obfs").is_some_and(|(_, v)| !v.is_null())
        }
        "protocol" | "obfsSecret" => kind == "hysteria",
        "network" => !choices(kind, key).is_empty(),
        "flow" => kind == "vless",
        "wsPath" | "wsHost" => network("ws"),
        "grpcServiceName" => network("grpc"),
        "xhttpPath" | "xhttpHost" => network("xhttp"),
        "tls" => matches!(kind, "socks5" | "http" | "vmess" | "vless" | "gost-relay"),
        "sni" => matches!(
            kind,
            "http"
                | "trojan"
                | "hysteria"
                | "hysteria2"
                | "tuic"
                | "shadowquic"
                | "gost-relay"
                | "anytls"
                | "masque"
                | "trusttunnel"
        ),
        "servername" => matches!(kind, "vmess" | "vless"),
        "alpn" => matches!(
            kind,
            "vmess"
                | "vless"
                | "trojan"
                | "hysteria"
                | "hysteria2"
                | "tuic"
                | "shadowquic"
                | "anytls"
                | "trusttunnel"
        ),
        "skipCertVerify" => matches!(
            kind,
            "socks5"
                | "http"
                | "vmess"
                | "vless"
                | "trojan"
                | "hysteria"
                | "hysteria2"
                | "tuic"
                | "gost-relay"
                | "anytls"
                | "masque"
                | "trusttunnel"
        ),
        "clientFingerprint" => matches!(
            kind,
            "ss" | "vmess" | "vless" | "snell" | "trojan" | "gost-relay" | "anytls" | "trusttunnel"
        ),
        "realityPublicKey" | "realityShortId" => matches!(kind, "vmess" | "vless" | "trojan"),
        "plugin" | "udpOverTcp" => kind == "ss",
        "pluginMode" | "pluginHost" => {
            kind == "ss"
                && match value("plugin") {
                    Some("obfs" | "v2ray-plugin" | "gost-plugin") => true,
                    Some("kcptun") => key == "pluginMode",
                    Some("shadow-tls" | "restls" | "jls") => key == "pluginHost",
                    _ => false,
                }
        }
        "protocolParam" | "obfsParam" => kind == "ssr",
        "obfsMode" | "obfsHost" | "version" => kind == "snell",
        "ports" | "hopInterval" => matches!(kind, "hysteria" | "hysteria2"),
        "congestionController" => matches!(kind, "tuic" | "shadowquic" | "masque" | "trusttunnel"),
        "udpRelayMode" | "reduceRtt" => kind == "tuic",
        "ip" | "ipv6" | "dns" | "remoteDnsResolve" | "mtu" => {
            matches!(kind, "wireguard" | "masque")
        }
        "tfo" | "mptcp" => !matches!(
            kind,
            "dns"
                | "reject"
                | "rematch"
                | "hysteria"
                | "hysteria2"
                | "tuic"
                | "wireguard"
                | "shadowquic"
                | "masque"
                | "tailscale"
                | "zerotier"
                | "easytier"
        ),
        "interfaceName" | "routingMark" | "ipVersion" => {
            !matches!(kind, "dns" | "reject" | "rematch")
        }
        _ => false,
    }
}

fn set(doc: &mut Value, path: &[Value], item: Value) -> Option<()> {
    let (first, rest) = path.split_first()?;
    let name = first.as_str()?;
    let key = lookup(doc, name).map_or(name, |(k, _)| k).to_owned();
    let fields = doc.as_object_mut()?;
    if rest.is_empty() {
        fields.insert(key.clone(), item);
    } else {
        let child = fields.entry(key.clone()).or_insert(Value::Null);
        if !child.is_object() {
            *child = json!({});
        }
        set(child, rest, item)?;
    }
    let v = &fields[&key];
    if v.is_null() || v == "" || v.as_object().is_some_and(Fields::is_empty) {
        fields.shift_remove(&key);
    }
    Some(())
}

fn change_type(doc: &mut Value, paths: &Fields, old: &str, new: &str) -> Option<()> {
    set(doc, &[json!("type")], json!(new))?;
    for (field, path) in paths {
        let path = path.as_array()?;
        let Some(current) = path
            .iter()
            .try_fold(&*doc, |item, k| lookup(item, k.as_str()?).map(|(_, v)| v))
        else {
            continue;
        };
        let allowed = choices(new, field);
        let compatible = choices(old, field) == allowed
            || current.as_str().is_some_and(|s| allowed.contains(&s));
        if !current.is_null()
            && (!compatible || (!fields(new).contains(&field.as_str()) && !offers(new, doc, field)))
        {
            set(doc, path, Value::Null)?;
        }
    }
    let defaults = match new {
        "vmess" => json!({"cipher":"auto","alterId":0}),
        "mieru" => json!({"transport":"TCP"}),
        _ => return Some(()),
    };
    for (key, value) in defaults.as_object()? {
        if lookup(doc, key).is_none_or(|(_, v)| v.is_null()) {
            set(doc, &[json!(key)], value.clone())?;
        }
    }
    Some(())
}

pub(super) fn edit(input: &Value) -> Option<Value> {
    let original = &input["value"];
    let kind = original["type"].as_str().unwrap_or_default();
    let paths = input["paths"].as_object()?;
    let mut doc = original.clone();
    if let Some(new) = input["type"].as_str() {
        if kind != new {
            change_type(&mut doc, paths, kind, new)?;
        }
    } else if let Some(field) = input["field"].as_str() {
        set(
            &mut doc,
            paths.get(field)?.as_array()?,
            input["item"].clone(),
        )?;
        for (key, path) in paths {
            if offers(kind, original, key) && !offers(kind, &doc, key) {
                set(&mut doc, path.as_array()?, Value::Null)?;
            }
        }
    } else if let Some(name) = input["key"].as_str() {
        set(&mut doc, &[json!(name)], input["item"].clone())?;
    } else {
        let mut options = Vec::new();
        let mut values = Fields::new();
        for key in paths.keys() {
            if offers(kind, original, key) {
                options.push(key);
            }
            let list = choices(kind, key);
            if !list.is_empty() {
                values.insert(key.clone(), json!(list));
            }
        }
        return Some(
            json!({"required":required(kind),"fields":fields(kind),"options":options,"choices":values}),
        );
    }
    Some(doc)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn editing_network_prunes_only_known_options_and_preserves_key_case() {
        let paths = json!({"network":["network"],"wsHost":["ws-opts","headers","Host"],"password":["password"]});
        let input = json!({"value":{"type":"trojan","Network":"ws","password":"pw","ws-opts":{"headers":{"host":"old"},"keep":true}},
            "field":"network","item":"grpc","paths":paths});
        let value = edit(&input).unwrap();
        assert_eq!(
            value,
            json!({"type":"trojan","Network":"grpc","password":"pw","ws-opts":{"keep":true}})
        );
        let next = edit(&json!({"value":value,"type":"vmess","paths":paths})).unwrap();
        assert_eq!(
            next,
            json!({"type":"vmess","Network":"grpc","cipher":"auto","alterId":0,"ws-opts":{"keep":true}})
        );
    }
}
