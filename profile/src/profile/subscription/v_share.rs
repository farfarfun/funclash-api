use super::{decode, decode_base64, parse_address, query_pairs};
use serde_json::{json, Value};
use std::collections::HashMap;

fn nonempty<'a>(text: &'a str, default: &'a str) -> &'a str {
    if text.is_empty() {
        default
    } else {
        text
    }
}

pub(super) fn parse(scheme: &str, body: &str) -> Option<(Value, String)> {
    if scheme == "vmess" && !body.contains('@') {
        return vmess_json(body);
    }
    let (address, fragment) = body.split_once('#').unwrap_or((body, ""));
    let (address, raw) = address.split_once('?').unwrap_or((address, ""));
    let (auth, server, port) = parse_address(address)?;
    if auth.contains(':') {
        return None;
    }
    let mut proxy =
        json!({"type": scheme, "server": server, "port": port, "udp": true, "uuid": decode(auth)?});
    apply_query(&mut proxy, raw)?;
    Some((proxy, decode(fragment)?))
}

fn apply_query(proxy: &mut Value, raw: &str) -> Option<()> {
    let mut query = HashMap::new();
    for pair in query_pairs(raw) {
        let (key, value) = pair?;
        if query.insert(key, value).is_some() {
            return None;
        }
    }
    let mut take = |key: &str| query.remove(key).unwrap_or_default();
    let encryption = take("encryption");
    if proxy["type"] == "vmess" {
        proxy["alterId"] = 0.into();
        proxy["cipher"] = nonempty(&encryption, "auto").into();
    } else {
        let flow = take("flow");
        if !flow.is_ascii() {
            return None;
        }
        if !flow.is_empty() {
            proxy["flow"] = flow.to_ascii_lowercase().into();
        }
        if !encryption.is_empty() {
            proxy["encryption"] = encryption.into();
        }
    }
    match take("security").to_ascii_lowercase().as_str() {
        "" | "none" => {}
        "tls" | "xtls" | "reality" => {
            proxy["tls"] = true.into();
            proxy["client-fingerprint"] = nonempty(&take("fp"), "chrome").into();
            let alpn = take("alpn");
            if !alpn.is_empty() {
                proxy["alpn"] = alpn.split(',').collect();
            }
            let pcs = take("pcs");
            if !pcs.is_empty() {
                proxy["fingerprint"] = pcs.into();
            }
        }
        _ => return None,
    }
    let sni = take("sni");
    if !sni.is_empty() {
        proxy["servername"] = sni.into();
    }
    let key = take("pbk");
    if !key.is_empty() {
        let mut opts = json!({"public-key": key, "short-id": take("sid")});
        match take("support-x25519mlkem768").as_str() {
            "" => {}
            "true" | "1" => opts["support-x25519mlkem768"] = true.into(),
            "false" | "0" => opts["support-x25519mlkem768"] = false.into(),
            _ => return None,
        }
        proxy["reality-opts"] = opts;
    }
    match take("packetEncoding").as_str() {
        "none" => {}
        "packet" => proxy["packet-addr"] = true.into(),
        "" | "xudp" => proxy["xudp"] = true.into(),
        _ => return None,
    }
    let kind = take("type").to_ascii_lowercase();
    let header = take("headerType").to_ascii_lowercase();
    let network = transport(nonempty(&kind, "tcp"), &header)?;
    match network {
        "tcp" => {}
        "grpc" => proxy["grpc-opts"] = json!({"grpc-service-name": take("serviceName")}),
        "http" | "h2" => http_options(
            proxy,
            network,
            &take("host"),
            &take("path"),
            &take("method"),
        )?,
        "xhttp" => {
            let mut opts = json!({});
            for key in ["host", "path", "mode"] {
                let value = take(key);
                if !value.is_empty() {
                    opts[key] = value.into();
                }
            }
            proxy["xhttp-opts"] = opts;
        }
        _ => return None,
    }
    proxy["network"] = network.into();
    query.is_empty().then_some(())
}

fn transport<'a>(net: &'a str, header: &str) -> Option<&'a str> {
    match (net, header) {
        ("tcp", "http") => Some("http"),
        ("http", "" | "none") => Some("h2"),
        (net, "" | "none") => Some(net),
        _ => None,
    }
}

fn http_options(
    proxy: &mut Value,
    network: &str,
    host: &str,
    path: &str,
    method: &str,
) -> Option<()> {
    let path = nonempty(path, "/");
    if network == "http" {
        let mut opts = json!({"headers": {}, "path": [path]});
        if !host.is_empty() {
            opts["headers"]["Host"] = json!([host]);
        }
        if !method.is_empty() {
            opts["method"] = method.into();
        }
        proxy["http-opts"] = opts;
    } else {
        if !method.is_empty() {
            return None;
        }
        let mut opts = json!({"path": path});
        if !host.is_empty() {
            opts["host"] = json!([host]);
        }
        proxy["h2-opts"] = opts;
    }
    Some(())
}

fn vmess_json(body: &str) -> Option<(Value, String)> {
    let fields: Value = serde_json::from_slice(&decode_base64(body.as_bytes())?).ok()?;
    for (key, value) in fields.as_object()? {
        match key.as_str() {
            "v" => {}
            "port" | "aid" => {
                let n = match value {
                    Value::String(text) => text.parse::<u16>().ok()?,
                    _ => u16::try_from(value.as_u64()?).ok()?,
                };
                if key == "port" && n == 0 {
                    return None;
                }
            }
            "ps" | "add" | "id" | "scy" | "net" | "type" | "host" | "path" | "tls" | "sni"
            | "alpn"
                if value.is_string() => {}
            "fp" if value == "" => {}
            _ => return None,
        }
    }
    let text = |key: &str| fields[key].as_str().unwrap_or_default();
    if text("add").is_empty() || text("id").is_empty() {
        return None;
    }
    let mut proxy = json!({
        "type": "vmess", "server": text("add"), "port": fields.get("port")?,
        "uuid": text("id"), "alterId": fields.get("aid").cloned().unwrap_or(0.into()),
        "cipher": nonempty(text("scy"), "auto"), "udp": true, "xudp": true,
        "tls": text("tls").to_ascii_lowercase().ends_with("tls"), "skip-cert-verify": false,
    });
    if !text("sni").is_empty() {
        proxy["servername"] = text("sni").into();
    }
    if fields["tls"].is_string() && fields["alpn"].is_string() {
        proxy["alpn"] = text("alpn").split(',').collect();
    }
    if let Some(net) = fields["net"].as_str() {
        let net = net.to_ascii_lowercase();
        let network = transport(&net, text("type"))?;
        let host = text("host");
        let path = text("path");
        match network {
            "tcp" => {}
            "http" | "h2" => http_options(&mut proxy, network, host, path, "")?,
            "grpc" => proxy["grpc-opts"] = json!({"grpc-service-name": fields.get("path")?}),
            "ws" | "httpupgrade" => {
                proxy["ws-opts"] = ws_options(host, path, network == "httpupgrade")?;
            }
            _ => return None,
        }
        proxy["network"] = if network == "httpupgrade" {
            "ws"
        } else {
            network
        }
        .into();
    }
    Some((proxy, fields["ps"].as_str()?.to_owned()))
}

fn ws_options(host: &str, path: &str, upgrade: bool) -> Option<Value> {
    let mut opts = json!({"headers": {}});
    if !host.is_empty() {
        opts["headers"]["Host"] = host.into();
    }
    if upgrade {
        opts["v2ray-http-upgrade"] = true.into();
    }
    let path = nonempty(path, "/");
    let path = if let Some((base, query)) = path.split_once('?') {
        if !base.starts_with('/')
            || base.starts_with("//")
            || !base
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/-._~".contains(&b))
        {
            return None;
        }
        let size = query.strip_prefix("ed=")?.parse::<u32>().ok()?;
        if upgrade {
            opts["v2ray-http-upgrade-fast-open"] = true.into();
        } else {
            opts["max-early-data"] = size.into();
            opts["early-data-header-name"] = "Sec-WebSocket-Protocol".into();
        }
        base
    } else {
        path
    };
    opts["path"] = path.into();
    Some(opts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};

    #[test]
    fn distinguishes_tcp_http_headers_from_h2_transport() {
        let (http, _) = parse("vless", "u@h:80?headerType=http&host=a&method=GET").unwrap();
        assert_eq!(
            http["http-opts"],
            json!({"headers":{"Host":["a"]},"method":"GET","path":["/"]})
        );
        let (h2, _) = parse("vmess", "u@h:80?type=http&host=a&packetEncoding=packet").unwrap();
        assert_eq!(h2["h2-opts"], json!({"host":["a"],"path":"/"}));
        assert_eq!(h2["packet-addr"], true);
        assert!(h2.get("xudp").is_none());
        assert!(h2.get("tls").is_none());
    }

    #[test]
    fn legacy_json_only_emits_known_fields_and_valid_types() {
        let mut spec = json!({"ps":"x", "add":"host", "port":"443", "id":"u", "net":"httpupgrade", "path":"/ws?ed=0"});
        let convert = |value: &Value| vmess_json(&STANDARD_NO_PAD.encode(value.to_string()));
        let (proxy, _) = convert(&spec).unwrap();
        assert_eq!(proxy["network"], "ws");
        assert_eq!(proxy["ws-opts"]["v2ray-http-upgrade-fast-open"], true);
        assert_eq!(proxy["tls"], false);
        for (key, bad) in [
            ("add", json!({"other": "field"})),
            ("id", json!(null)),
            ("port", json!(70000)),
            ("aid", json!([])),
            ("path", json!("/ws?ed=128&eh=custom")),
            ("other", json!("unknown")),
        ] {
            let mut changed = spec.clone();
            changed[key] = bad;
            assert!(convert(&changed).is_none());
        }
        spec.as_object_mut().unwrap().remove("ps");
        assert!(convert(&spec).is_none());
    }
}
