pub use super::routing::normalize;
use super::routing::normalize_proxy;
use super::*;
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use funroute::{AgeKeys, convert_ruleset};
use std::{io::Write, net::IpAddr};
use url::Url;

pub fn read_config(path: &Path) -> Result<Value> {
    routing::read_mapping(&fs::read_to_string(path)?)
}

pub fn replace_system_dns(config: &mut Value, servers: &[String]) -> bool {
    let Some(dns) = config.get_mut("dns").and_then(Value::as_object_mut) else {
        return false;
    };
    let mut found = false;
    for key in [
        "nameserver",
        "fallback",
        "direct-nameserver",
        "proxy-server-nameserver",
    ] {
        let Some(entries) = dns.get_mut(key).and_then(Value::as_array_mut) else {
            continue;
        };
        let dynamic = |entry: &Value| {
            matches!(entry.as_str(), Some("system" | "system://" | "dhcp://system"))
        };
        if !entries.iter().any(dynamic) {
            continue;
        }
        found = true;
        if servers.is_empty() {
            continue;
        }
        let original = std::mem::take(entries);
        entries.reserve(original.len() + servers.len());
        let mut expanded = false;
        for entry in original {
            if !dynamic(&entry) {
                entries.push(entry);
            } else if !expanded {
                entries.extend(servers.iter().cloned().map(Value::String));
                expanded = true;
            }
        }
    }
    found
}

pub fn patch(config: &mut Value, args: &Value) -> Result<()> {
    for (k, v) in args.as_object().context("invalid_arguments")? {
        if v.is_null() {
            continue;
        }
        match k.as_str() {
            "tun" => {
                if !config[k].is_object() {
                    config[k] = json!({});
                }
                for (key, val) in v.as_object().context("invalid_arguments")? {
                    if !val.is_null() {
                        config[k][key] = val.clone();
                    }
                }
            }
            "panel-port" | "skip-cert-verify" => {}
            "mode"
            | "log-level"
            | "mixed-port"
            | "allow-lan"
            | "ipv6"
            | "find-process-mode"
            | "tcp-concurrent"
            | "unified-delay"
            | "external-controller"
            | "secret"
            | "authentication"
            | "geo-auto-update"
            | "geo-update-interval"
            | "geox-url" => config[k] = v.clone(),
            _ => bail!("invalid_arguments"),
        }
    }
    ensure!(
        config["external-controller"]
            .as_str()
            .is_none_or(str::is_empty)
            || config["secret"].as_str().is_some_and(|s| !s.is_empty()),
        "controller requires a secret"
    );
    Ok(())
}

fn share(v: &Value) -> Option<String> {
    let text = |k: &str| v[k].as_str().unwrap_or_default();
    let kind = text("type");
    let host = text("server");
    let port = v["port"].as_u64().or_else(|| text("port").parse().ok())?;
    let name = text("name");
    if kind == "vmess" {
        let opts = &v["ws-opts"];
        let data = json!({"v":"2","ps":name,"add":host,"port":port.to_string(),"id":text("uuid"),"aid":v["alterId"].as_u64().unwrap_or(0).to_string(),"scy":text("cipher"),"net":v["network"].as_str().unwrap_or("tcp"),"tls":if v["tls"]==true{"tls"}else{""},"sni":text("servername"),"host":opts["headers"]["Host"].as_str().unwrap_or_default(),"path":opts["path"].as_str().unwrap_or_default()});
        return Some(format!("vmess://{}", STANDARD.encode(data.to_string())));
    }
    let mut url = Url::parse(&format!("{kind}://localhost")).ok()?;
    if let Ok(addr) = host.parse() {
        url.set_ip_host(addr).ok()?;
    } else {
        url.set_host(Some(host)).ok()?;
    }
    url.set_port(Some(port.try_into().ok()?)).ok()?;
    url.set_fragment(Some(name));
    let auth = match kind {
        "ss" if text("plugin").is_empty() => {
            URL_SAFE_NO_PAD.encode(format!("{}:{}", text("cipher"), text("password")))
        }
        "trojan" | "hysteria2" => text("password").into(),
        "tuic" | "vless" => text("uuid").into(),
        _ => return None,
    };
    url.set_username(&auth).ok()?;
    if kind == "tuic" {
        url.set_password(Some(text("password"))).ok()?;
    }
    if kind != "ss" {
        let mut query = url.query_pairs_mut();
        for (key, value) in [
            ("sni", text("servername")),
            ("sni", text("sni")),
            ("fp", text("client-fingerprint")),
            ("type", text("network")),
            ("flow", text("flow")),
            ("path", v["ws-opts"]["path"].as_str().unwrap_or_default()),
            (
                "host",
                v["ws-opts"]["headers"]["Host"].as_str().unwrap_or_default(),
            ),
            (
                "serviceName",
                v["grpc-opts"]["grpc-service-name"]
                    .as_str()
                    .unwrap_or_default(),
            ),
        ] {
            if !value.is_empty() {
                query.append_pair(key, value);
            }
        }
        if let Some(pk) = v["reality-opts"]["public-key"].as_str() {
            query
                .append_pair("security", "reality")
                .append_pair("pbk", pk)
                .append_pair(
                    "sid",
                    v["reality-opts"]["short-id"].as_str().unwrap_or_default(),
                );
        } else if v["tls"] == true {
            query.append_pair("security", "tls");
        }
        if v["skip-cert-verify"] == true {
            query.append_pair("allowInsecure", "1");
        }
    }
    Engine::subscription(url.as_str()).ok()?;
    Some(url.into())
}

pub fn invoke(method: &str, a: &Value) -> Result<Value> {
    Ok(match method {
        "getConfig" => read_config(Path::new(string(a)?))?,
        "validateConfig" => {
            let path = if a.is_object() { &a["path"] } else { a };
            let data = read_config(Path::new(string(path)?))?;
            if a["syntaxOnly"] != true {
                let map = data.as_object().context("expected mapping")?;
                funclash_common::subscription::validate_fields(map).map_err(anyhow::Error::msg)?;
                funclash_common::subscription::validate_policy(map).map_err(anyhow::Error::msg)?;
            }
            json!("")
        }
        "decryptConfig" => {
            let data = fs::read(string(&a["path"])?)?;
            let keys = AgeKeys::parse(string(&a["age-secret-key"])?)?;
            json!(std::str::from_utf8(&keys.decrypt(&data, None)?)?)
        }
        "validateFilters" => json!(
            list(a)?
                .iter()
                .map(|v| string(v)
                    .unwrap_or("")
                    .split('`')
                    .find_map(|re| fancy_regex::Regex::new(re).err())
                    .map(|e| e.to_string())
                    .unwrap_or_default())
                .collect::<Vec<_>>()
        ),
        "validateProxies" => json!(
            list(a)?
                .iter()
                .map(|v| {
                    let mut profile = json!({"proxies":[v]});
                    normalize_proxy(&mut profile["proxies"][0]);
                    Engine::from_yaml(&profile.to_string())
                        .err()
                        .map(|e| format!("{e:#}"))
                        .unwrap_or_default()
                })
                .collect::<Vec<_>>()
        ),
        "convertProxies" => {
            let text = fs::read_to_string(string(a)?)?;
            if routing::read_mapping(&text).is_ok() {
                return Ok(json!([]));
            }
            funclash_common::subscription::decode(&text, Engine::subscription)?.0
        }
        "decodeShareLinks" => json!(
            list(a)?
                .iter()
                .map(|v| Engine::subscription(v.as_str().unwrap_or_default()).unwrap_or_default())
                .collect::<Vec<_>>()
        ),
        "encodeShareLinks" => json!(
            list(a)?
                .iter()
                .map(|v| share(v).unwrap_or_default())
                .collect::<Vec<_>>()
        ),
        "dumpRuleSet" => json!(String::from_utf8(dump(&fs::read(string(a)?)?)?.1)?),
        _ => bail!("not_implemented"),
    })
}

fn dump(data: &[u8]) -> Result<(&'static str, Vec<u8>)> {
    for behavior in ["domain", "ipcidr"] {
        if let Ok(buf) = convert_ruleset(behavior, "mrs", data) {
            return Ok((behavior, buf));
        }
    }
    bail!("rule_set_invalid")
}

pub fn clear(home: &Path, id: &Value) -> Result<Value> {
    let id = id
        .as_i64()
        .filter(|n| *n > 0)
        .context("invalid_arguments")?;
    let root = home.join("profiles/providers");
    if root.exists() {
        ensure!(root.canonicalize()? == root, "invalid provider directory");
        let path = root.join(id.to_string());
        if path.exists() {
            fs::remove_dir_all(path)?;
        }
    }
    Ok(json!(""))
}

fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().context("invalid path")?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(bytes)?;
    tmp.persist(path)?;
    Ok(())
}

pub async fn side_load(engine: &Engine, home: &Path, provider: &Value, data: &str) -> Result<()> {
    let name = string(&provider["name"])?;
    let path = home.join(string(&provider["path"])?);
    ensure!(
        path.parent()
            .context("invalid path")?
            .canonicalize()?
            .starts_with(home)
            && !path.is_symlink(),
        "invalid provider path"
    );
    let before = fs::read(&path)?;
    write(&path, data.as_bytes())?;
    let result = if provider["type"] == "Proxy" {
        engine.refresh_proxy_provider(name).await
    } else {
        engine.refresh_rule_provider(name).await
    };
    if result.is_err() {
        write(&path, &before)?;
    }
    result
}

pub async fn compile(home: &Path, engine: Option<Engine>, args: &Value) -> Result<Value> {
    let name = string(&args["name"])?;
    ensure!(
        !name.is_empty()
            && !name.starts_with('.')
            && name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)),
        "invalid_arguments"
    );
    let root = home.join("providers/rules");
    fs::create_dir_all(&root)?;
    ensure!(root.canonicalize()? == root, "invalid rule set directory");
    let path = root.join(name);
    let url = args["url"].as_str().unwrap_or_default();
    let data = if url.is_empty() {
        fs::read(&path)?
    } else {
        let engine = match engine {
            Some(e) => e,
            None => Engine::from_yaml("{}")?,
        };
        let (status, _, bytes, _) = tokio::time::timeout(
            Duration::from_secs(30),
            engine.request("", url, Default::default(), 64 << 20),
        )
        .await??;
        ensure!(status.is_success(), "HTTP {status}");
        bytes
    };
    let (behavior, format) = if data.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        (dump(&data)?.0, "mrs")
    } else {
        let text = std::str::from_utf8(&data)?;
        let yaml = serde_saphyr::from_str::<Value>(text).ok();
        let items = yaml
            .as_ref()
            .and_then(|v| v["payload"].as_array().or_else(|| v["rules"].as_array()));
        let format = if items.is_some() { "yaml" } else { "text" };
        let lines = match items {
            Some(items) => items.iter().filter_map(Value::as_str).collect(),
            None => text.lines().collect::<Vec<_>>(),
        };
        let mut domains = Vec::new();
        let mut cidrs = Vec::new();
        let mut classical = false;
        let mut typed = false;
        for line in lines
            .into_iter()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('#') && !s.starts_with("//"))
        {
            if let Some((kind, body)) = line.split_once(',') {
                typed = true;
                let value = body.trim();
                match kind.trim().to_uppercase().as_str() {
                    "DOMAIN" if !value.contains(',') => domains.push(value.to_string()),
                    "DOMAIN-SUFFIX" if !value.contains(',') => domains.push(format!("+.{value}")),
                    "IP-CIDR" | "IP-CIDR6" if value.parse::<ipnet::IpNet>().is_ok() => {
                        cidrs.push(value.to_string())
                    }
                    _ => classical = true,
                }
            } else if let Ok(ip) = line.parse::<IpAddr>() {
                cidrs.push(ipnet::IpNet::from(ip).to_string());
            } else if line.parse::<ipnet::IpNet>().is_ok() {
                cidrs.push(line.to_owned());
            } else {
                domains.push(line.to_owned());
            }
        }
        let behavior = if classical || typed && !domains.is_empty() && !cidrs.is_empty() {
            "classical"
        } else if domains.is_empty() && cidrs.is_empty() {
            ensure!(url.is_empty(), "rule_set_empty");
            "classical"
        } else {
            ensure!(cidrs.is_empty() || domains.is_empty(), "rule_set_mixed");
            let (behavior, keys) = if domains.is_empty() {
                ("ipcidr", cidrs)
            } else {
                ("domain", domains)
            };
            let mrs = convert_ruleset(behavior, "text", keys.join("\n").as_bytes())?;
            write(&root.join(format!("{name}.mrs")), &mrs)?;
            behavior
        };
        (behavior, format)
    };
    if !url.is_empty() {
        write(&path, &data)?;
    }
    Ok(json!({"behavior":behavior,"format":format}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserve_host_defaults_and_explicit_controller_and_tun_settings() {
        let mut config = json!({"tun":{"enable":true},"external-controller-cors":{"allow-private-network":false}});
        normalize(&mut config).unwrap();
        assert_eq!(
            config["external-controller-cors"]["allow-origins"],
            json!([])
        );
        assert_eq!(
            config["external-controller-cors"]["allow-private-network"],
            false
        );
        assert_eq!(config["tun"]["auto-route"], false);
        assert_eq!(config["tun"]["auto-detect-interface"], false);

        let explicit = json!({
            "external-controller-cors":{"allow-origins":["https://panel.example"]},
            "tun":{"enable":true,"auto-route":true,"auto-detect-interface":true}
        });
        let mut config = explicit.clone();
        normalize(&mut config).unwrap();
        assert_eq!(config, explicit);
    }

    #[test]
    fn normalize_only_known_port_aliases_and_domain_payloads() {
        let mut config = json!({
            "proxies":[{"type":"hysteria","mport":"8000-8010"},{"type":"ss","mport":true}],
            "proxy-providers":{"group":{"type":"inline","payload":[{"type":"hysteria2","mport":"1000-1001","ports":"2000-2002"}]}},
            "sub-rules":{"branch":["DOMAIN,例子.test,选择","DOMAIN-KEYWORD,例子,DIRECT"]}
        });
        normalize(&mut config).unwrap();
        assert_eq!(
            config["proxies"][0],
            json!({"type":"hysteria","ports":"8000-8010"})
        );
        assert_eq!(config["proxies"][1]["mport"], true);
        assert_eq!(
            config["proxy-providers"]["group"]["payload"][0],
            json!({"type":"hysteria2","ports":"2000-2002"})
        );
        assert_eq!(
            config["sub-rules"]["branch"],
            json!(["DOMAIN,xn--fsqu00a.test,选择", "DOMAIN-KEYWORD,例子,DIRECT"])
        );
    }

    #[tokio::test]
    async fn candidate_rejects_bad_endpoint_without_replacing_active_config() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("candidate.yaml");
        let core = Core::new(tokio::sync::mpsc::channel(4).0);
        core.call("initClash", &json!({"home-dir":root.path()})).await?;
        let input = json!({"path":path,"runtime":true});
        fs::write(&path, "proxies: [{name: p, type: socks5, server: example.org, port: 0}]")?;
        assert!(core.call("validateConfig", &input).await.is_err());
        fs::write(&path, "rules: ['MATCH,DIRECT']")?;
        assert_eq!(core.call("validateConfig", &input).await?, "");
        assert!(core.state.lock().await.engine.is_none());
        Ok(())
    }

    #[test]
    fn only_pre_script_input_can_defer_validation() -> Result<()> {
        let file = tempfile::NamedTempFile::new()?;
        for input in ["rules: false", "rules: ['MATCH,private-target']"] {
            fs::write(file.path(), input)?;
            assert!(invoke("validateConfig", &json!(file.path())).is_err());
            assert_eq!(invoke("validateConfig", &json!({"path":file.path(), "syntaxOnly":true}))?, "");
        }
        fs::write(file.path(), "proxies: [{name: p, type: direct}]\nrules: ['MATCH,missing']")?;
        assert!(invoke("validateConfig", &json!(file.path())).is_err());
        assert_eq!(invoke("convertProxies", &json!(file.path()))?, json!([]));
        fs::write(file.path(), "rules: ['MATCH,DIRECT']")?;
        assert_eq!(invoke("validateConfig", &json!(file.path()))?, "");
        Ok(())
    }

    #[test]
    fn system_dns_replaces_only_dynamic_servers() {
        let mut cfg = json!({"dns":{"nameserver":["1.1.1.1","system://","system","dhcp://system"],"fallback":["dhcp://system"],"direct-nameserver":["tls://dns.example"]}});
        assert!(replace_system_dns(
            &mut cfg,
            &["192.0.2.1:53".into(), "[2001:db8::1]:53".into()]
        ));
        assert_eq!(
            cfg["dns"]["nameserver"],
            json!(["1.1.1.1", "192.0.2.1:53", "[2001:db8::1]:53"])
        );
        assert_eq!(
            cfg["dns"]["fallback"],
            json!(["192.0.2.1:53", "[2001:db8::1]:53"])
        );
        assert_eq!(
            cfg["dns"]["direct-nameserver"],
            json!(["tls://dns.example"])
        );
        assert!(!replace_system_dns(&mut cfg, &[]));
    }
}
