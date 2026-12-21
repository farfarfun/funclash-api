use anyhow::{Context, Result};
use serde_json::{Value, json};

pub fn normalize_proxy(proxy: &mut Value) {
    if matches!(proxy["type"].as_str(), Some("hysteria" | "hysteria2"))
        && let Some(fields) = proxy.as_object_mut()
        && let Some(ports) = fields.remove("mport")
        && !ports.is_null()
    {
        fields.entry("ports").or_insert(ports);
    }
}

fn normalize_domains(rules: &mut Value) {
    let Some(rules) = rules.as_array_mut() else {
        return;
    };
    for rule in rules {
        let Some((kind, rest)) = rule.as_str().and_then(|s| s.split_once(',')) else {
            continue;
        };
        let Some((domain, target)) = rest.split_once(',') else {
            continue;
        };
        if !domain.is_ascii()
            && (kind.trim().eq_ignore_ascii_case("DOMAIN")
                || kind.trim().eq_ignore_ascii_case("DOMAIN-SUFFIX"))
            && let Ok(url::Host::Domain(ascii)) = url::Host::parse(domain.trim())
        {
            *rule = format!("{kind},{ascii},{target}").into();
        }
    }
}

pub fn normalize(config: &mut Value) -> Result<()> {
    let map = config.as_object_mut().context("invalid_arguments")?;
    map.retain(|_, v| !v.is_null());
    if let Some(cors) = map
        .entry("external-controller-cors")
        .or_insert_with(|| json!({}))
        .as_object_mut()
    {
        cors.entry("allow-origins").or_insert_with(|| json!([]));
    }
    if let Some(proxies) = map.get_mut("proxies").and_then(Value::as_array_mut) {
        proxies.iter_mut().for_each(normalize_proxy);
    }
    if let Some(providers) = map
        .get_mut("proxy-providers")
        .and_then(Value::as_object_mut)
    {
        for provider in providers.values_mut() {
            if let Some(nodes) = provider.get_mut("payload").and_then(Value::as_array_mut) {
                nodes.iter_mut().for_each(normalize_proxy);
            }
        }
    }
    if let Some(rules) = map.get_mut("rules") {
        normalize_domains(rules);
    }
    if let Some(branches) = map.get_mut("sub-rules").and_then(Value::as_object_mut) {
        branches.values_mut().for_each(normalize_domains);
    }
    if let Some(ntp) = map.get_mut("ntp").and_then(Value::as_object_mut) {
        ntp.remove("write-to-system");
    }
    if let Some(tun) = map.get_mut("tun").and_then(Value::as_object_mut) {
        tun.retain(|_, v| !v.is_null());
        tun.remove("file-descriptor");
        tun.entry("auto-route").or_insert(false.into());
        tun.entry("auto-detect-interface").or_insert(false.into());
    }
    Ok(())
}

pub fn groups(config: &Value) -> Vec<&str> {
    let mut groups: Vec<_> = config["proxy-groups"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|g| g["name"].as_str())
        .collect();
    if !groups.contains(&"GLOBAL") {
        groups.insert(0, "GLOBAL");
    }
    groups
}

pub fn proxies(nodes: Value, config: &Value) -> Value {
    let mut names = groups(config);
    names.retain(|&name| nodes[name]["all"].is_array());
    json!({"proxies":nodes,"all":names})
}

pub fn restore(selected: &Value, mut select: impl FnMut(&str, &str) -> Result<()>) {
    if let Some(picks) = selected.as_object() {
        for (group, member) in picks {
            if let Some(name) = member.as_str() {
                let _ = select(group, name);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_and_restore_without_reordering() {
        let mut config = json!({
            "proxy-groups":[{"name":"B"},{"name":"A"},{"name":"absent"}],
            "proxies":[{"type":"hysteria2","mport":"1-8","ports":"9-12"}],
            "rules":["DOMAIN,例子.com,B"],
            "tun":{"file-descriptor":8},
            "ntp":{"write-to-system":true}
        });
        normalize(&mut config).unwrap();
        assert_eq!(config["proxies"][0], json!({"type":"hysteria2","ports":"9-12"}));
        assert_eq!(config["rules"][0], "DOMAIN,xn--fsqu00a.com,B");
        assert!(config["tun"].get("file-descriptor").is_none());
        assert_eq!(config["ntp"], json!({}));
        let once = config.clone();
        normalize(&mut config).unwrap();
        assert_eq!(config, once);
        let nodes = json!({"A":{"all":[]},"B":{"all":[]},"GLOBAL":{"all":[]}});
        assert_eq!(proxies(nodes, &config)["all"], json!(["GLOBAL","B","A"]));
        let mut picks = Vec::new();
        restore(&json!({"A":"node","B":null}), |group, member| {
            picks.push(format!("{group}/{member}"));
            Ok(())
        });
        assert_eq!(picks, ["A/node"]);
    }
}
