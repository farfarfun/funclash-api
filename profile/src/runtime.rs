use crate::{digest, profile::prepend_rules};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::{fs, path::PathBuf};

type Fields = Map<String, Value>;

fn rule_lines<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Vec<String>, D::Error> {
    Vec::<Value>::deserialize(deserializer)?
        .into_iter()
        .map(|value| match value {
            Value::String(text) => Ok(text),
            item => crate::profile::render(&item)
                .ok_or_else(|| serde::de::Error::custom("invalid rule")),
        })
        .collect()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Request {
    profiles_path: PathBuf,
    profile_id: i64,
    raw: Fields,
    script: Option<String>,
    #[serde(default)]
    subscription: bool,
    patch: Fields,
    overrides: Value,
    keep_empty_dns: bool,
    append_system_dns: bool,
    proxy_groups: Vec<Value>,
    #[serde(deserialize_with = "rule_lines")]
    rules: Vec<String>,
    #[serde(deserialize_with = "rule_lines")]
    added_rules: Vec<String>,
    default_ua: String,
    authentication: Vec<String>,
    proxy_providers: Fields,
    rule_providers: Fields,
    match_target: Option<String>,
    panel_port: Option<i64>,
    safe_mode: bool,
}

fn section<'a>(map: &'a mut Fields, key: &str) -> &'a mut Fields {
    let item = map.entry(key).or_insert(Value::Null);
    if !item.is_object() {
        *item = json!({});
    }
    item.as_object_mut().unwrap()
}

pub(crate) fn split_servers(value: &mut Value) {
    if let Some(text) = value.as_str() {
        let parts: Vec<_> = text
            .split([',', ' ', ';'])
            .filter(|s| !s.is_empty())
            .collect();
        if parts.len() > 1 {
            *value = json!(parts);
        }
    }
}

pub(crate) fn selected(overrides: &Value, name: &str, keep_empty: bool) -> Fields {
    let mut fields = Fields::new();
    let values = &overrides[name];
    let keys = &overrides[format!("{name}-override-keys")];
    for key in keys
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        let (dest, field, value) = if let Some((group, child)) = key.split_once('.') {
            let value = &values[group][child];
            let value = if group == "sniff" && value.is_null() {
                json!({"ports":[]})
            } else {
                value.clone()
            };
            (Some(group), child, value)
        } else {
            (None, key, values[key].clone())
        };
        if value.is_null()
            || ((!keep_empty || field == "nameserver")
                && (value == ""
                    || value.as_array().is_some_and(Vec::is_empty)
                    || value.as_object().is_some_and(Fields::is_empty)))
        {
            continue;
        }
        let map = match dest {
            Some(group) => section(&mut fields, group),
            None => &mut fields,
        };
        map.insert(field.into(), value);
    }
    fields
}

pub fn merge_dns(dns: &mut Fields, changes: Fields) {
    for (key, value) in changes {
        if key == "fallback-filter" {
            if let Value::Object(fields) = value {
                section(dns, &key).extend(fields);
                continue;
            }
        }
        dns.insert(key, value);
    }
}

fn configure_dns(
    raw: &mut Fields,
    mut changes: Fields,
    append_system: bool,
) -> Result<(), &'static str> {
    let dns = section(raw, "dns");
    if dns.get("enable") != Some(&Value::Bool(true)) {
        dns.insert("enable".into(), true.into());
        dns.insert("enhanced-mode".into(), "fake-ip".into());
        dns.insert(
            "nameserver".into(),
            json!([
                "https://doh.pub/dns-query",
                "https://dns.alidns.com/dns-query"
            ]),
        );
    }
    for policy in ["nameserver-policy", "proxy-server-nameserver-policy"] {
        if let Some(Value::Object(servers)) = changes.get_mut(policy) {
            servers.values_mut().for_each(split_servers);
        }
    }
    merge_dns(dns, changes);
    if append_system {
        let servers = dns.entry("nameserver").or_insert(Value::Null);
        if servers.is_null() {
            *servers = json!([]);
        }
        let list = servers.as_array_mut().ok_or("invalid nameserver")?;
        if !list.iter().all(Value::is_string) {
            return Err("invalid nameserver");
        }
        if !list.iter().any(|v| v == "system://") {
            list.push("system://".into());
        }
    }
    Ok(())
}

fn configure_sniffer(raw: &mut Fields, changes: Fields) {
    if changes.is_empty() && !raw.get("sniffer").is_some_and(Value::is_object) {
        return;
    }
    let sniffer = section(raw, "sniffer");
    for (key, value) in changes {
        if key != "sniff" {
            sniffer.insert(key, value);
            continue;
        }
        let Value::Object(protocols) = value else {
            continue;
        };
        let mut sniff = sniffer
            .get_mut("sniff")
            .map(Value::take)
            .unwrap_or_default();
        let entries = match &mut sniff {
            Value::Object(map) if !map.is_empty() => std::mem::take(map),
            _ => {
                let mut legacy = Fields::new();
                for name in sniffer
                    .get("sniffing")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                {
                    let mut config = json!({});
                    if let Some(ports @ Value::Array(_)) = sniffer.get("port-whitelist") {
                        config["ports"] = ports.clone();
                    }
                    legacy.insert(name.to_uppercase(), config);
                }
                legacy
            }
        };
        let mut merged = entries;
        merged.retain(|key, _| !protocols.keys().any(|name| key.eq_ignore_ascii_case(name)));
        merged.extend(protocols);
        sniffer.insert(key, Value::Object(merged));
    }
    if let Some(Value::Object(protocols)) = sniffer.get_mut("sniff") {
        for config in protocols.values_mut() {
            if let Some(Value::Array(ports)) = config.get_mut("ports") {
                for port in ports.iter_mut().filter(|port| !port.is_string()) {
                    *port = Value::String(port.to_string());
                }
            }
        }
    }
}

fn providers(raw: &mut Fields, name: &str, profiles: &std::path::Path, directory: PathBuf, mut injected: Fields) {
    if let Some(Value::Object(entries)) = raw.get_mut(name) {
        for (label, entry) in entries.iter_mut() {
            if !entry.is_object() || entry["type"] == "inline" {
                continue;
            }
            let url = entry["url"].as_str().filter(|text| !text.is_empty());
            let key = match url {
                Some(url) => format!("{label}@{url}"),
                None => format!("{name}/{label}"),
            };
            let relative = directory.join(digest(key.as_bytes()));
            let path = profiles.join(&relative);
            if let Some(url) = url {
                let old = profiles.join(&directory).join(digest(url.as_bytes()));
                // A cache miss can be fetched again. Never replace an existing per-provider cache.
                if old.symlink_metadata().is_ok_and(|meta| meta.is_file())
                    && fs::hard_link(&old, &path).is_ok()
                {
                    let _ = fs::remove_file(old);
                }
            }
            let cache = if url.is_some() { PathBuf::from("profiles").join(relative) } else { path };
            entry["path"] = cache.to_string_lossy().into_owned().into();
        }
        if !injected.is_empty() {
            injected.extend(std::mem::take(entries));
        }
    }
    if !injected.is_empty() {
        raw.insert(name.into(), Value::Object(injected));
    }
}

fn exclude_panel(tun: &mut Fields, port: i64) {
    if !(1..=65535).contains(&port) {
        return;
    }
    for key in ["exclude-src-port", "exclude-dst-port"] {
        let mut ports: Vec<_> = tun
            .get(key)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|item| {
                item.as_i64()
                    .or_else(|| item.as_f64().map(|n| n as i64))
                    .or_else(|| item.as_str()?.trim().parse().ok())
            })
            .collect();
        if !ports.contains(&port) {
            ports.push(port);
        }
        tun.insert(key.into(), json!(ports));
    }
}

fn controller(raw: &mut Fields, patch: &Fields, safe: bool) -> Result<(), &'static str> {
    let secret = patch
        .get("secret")
        .and_then(Value::as_str)
        .ok_or("invalid controller secret")?;
    let address = match patch.get("external-controller").and_then(Value::as_str) {
        Some("127.0.0.1:9090") if !safe && !secret.is_empty() => "127.0.0.1:9090",
        _ => "",
    };
    raw.insert("external-controller".into(), address.into());
    raw.insert("secret".into(), secret.into());
    for key in [
        "external-controller-tls",
        "external-controller-unix",
        "external-controller-pipe",
    ] {
        raw.insert(key.into(), "".into());
    }
    if raw
        .get("iptables")
        .and_then(|v| v["inbound-interface"].as_str())
        .is_some_and(|s| s.contains(' '))
    {
        raw.insert("iptables".into(), json!({"enable": false}));
    }
    raw.insert("external-ui".into(), "".into());
    match patch.get("interface-name-mode").and_then(Value::as_str) {
        Some("follow") => (),
        Some("custom") => {
            raw.insert(
                "interface-name".into(),
                patch
                    .get("interface-name")
                    .cloned()
                    .ok_or("missing interface")?,
            );
        }
        _ => {
            raw.insert("interface-name".into(), "".into());
        }
    }
    raw.insert("external-ui-url".into(), "".into());
    Ok(())
}

fn remove_redirect(tun: &mut Fields) {
    for key in [
        "auto-redirect",
        "include-mac-address",
        "exclude-mac-address",
    ] {
        tun.remove(key);
    }
}

fn safe_mode(raw: &mut Fields) {
    if let Some(Value::Object(tun)) = raw.get_mut("tun") {
        remove_redirect(tun);
    }
    for key in ["listeners", "tunnels"] {
        raw.insert(key.into(), json!([]));
    }
    for key in ["ss-config", "vmess-config"] {
        raw.insert(key.into(), "".into());
    }
    for key in ["tuic-server", "iptables"] {
        raw.insert(key.into(), json!({"enable":false}));
    }
    section(raw, "dns").insert("listen".into(), "".into());
    if let Some(Value::Object(ntp)) = raw.get_mut("ntp") {
        ntp.insert("write-to-system".into(), false.into());
    }
}

#[cfg(feature = "script")]
fn transform(raw: Fields, script: &str) -> Result<Fields, String> {
    let mut input = raw;
    if input.get("proxy-providers").is_none_or(Value::is_null) {
        input.insert("proxy-providers".into(), json!({}));
    }
    let output = crate::script::evaluate(script, &Value::Object(input).to_string())
        .map_err(|_| "profile script failed")?;
    serde_json::from_str(&output).map_err(|_| "invalid profile script result".into())
}

#[cfg(not(feature = "script"))]
fn transform(_: Fields, _: &str) -> Result<Fields, String> {
    Err("script execution unavailable".into())
}

fn source(raw: Fields, script: Option<&str>, subscription: bool) -> Result<Fields, String> {
    let script = script.filter(|s| !s.is_empty());
    let mut raw = match script {
        Some(code) => transform(raw, code)?,
        None => raw,
    };
    crate::validate_fields(&raw)?;
    if subscription || script.is_some() {
        safe_mode(&mut raw);
        raw.remove("bind-address");
        raw.remove("lan-allowed-ips");
        raw.remove("lan-disallowed-ips");
        section(&mut raw, "dns").remove("listen-routing-mark");
    }
    Ok(raw)
}

fn origins(trace: &mut Fields, req: &Request, raw: &Fields, dns: &Fields, present: &[String]) {
    let scripted = req.script.as_ref().is_some_and(|s| !s.is_empty());
    let untrusted = req.subscription || scripted;
    let defaults = raw.get("dns").is_none_or(|v| v["enable"] != true);
    for key in [
        "dns.enable",
        "dns.nameserver",
        "dns.fallback",
        "dns.enhanced-mode",
        "dns.fake-ip-range",
        "dns.nameserver-policy",
        "dns.listen",
        "rules",
        "listeners",
        "tunnels",
        "bind-address",
        "mixed-port",
        "allow-lan",
        "external-controller",
        "tun",
    ] {
        let mut steps = Vec::new();
        if present.iter().any(|name| name == key) {
            steps.push(if req.subscription {
                "subscription"
            } else {
                "local"
            });
        }
        if scripted {
            steps.push("script");
        }
        let inbound = matches!(key, "listeners" | "tunnels" | "bind-address" | "dns.listen");
        if untrusted && inbound {
            steps.push("filtered");
        }
        if let Some(field) = key.strip_prefix("dns.") {
            if defaults && matches!(field, "enable" | "nameserver" | "enhanced-mode") {
                steps.push("default");
            }
            if let Some(value) = dns.get(field) {
                steps.push(
                    if value == ""
                        || value.as_array().is_some_and(Vec::is_empty)
                        || value.as_object().is_some_and(Fields::is_empty)
                    {
                        "clear"
                    } else {
                        "override"
                    },
                );
            }
            if field == "nameserver" && req.append_system_dns {
                steps.push("system");
            }
        }
        match key {
            "rules" if !req.rules.is_empty() => steps.push("custom"),
            "rules" => {
                if !req.added_rules.is_empty() {
                    steps.push("prepend");
                }
                if req.match_target.is_some() {
                    steps.push("match");
                }
            }
            "tun" => {
                if req.panel_port.is_some_and(|p| (1..=65535).contains(&p)) {
                    steps.push("panel");
                }
                if !selected(&req.overrides, "tun", false).is_empty() {
                    steps.push("override");
                }
                steps.push("settings");
            }
            "mixed-port" | "allow-lan" | "external-controller" => steps.push("settings"),
            _ => {}
        }
        if req.safe_mode
            && (matches!(
                key,
                "listeners" | "tunnels" | "dns.listen" | "external-controller" | "tun"
            ))
        {
            steps.push("safe");
        }
        if !steps.is_empty() {
            trace.insert(key.into(), json!(steps));
        }
    }
}

pub fn prepare(request: &str) -> Result<Value, String> {
    let req: Request = serde_json::from_str(request).map_err(|_| "invalid profile request")?;
    assemble(req, None)
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn preview(input: Value) -> Value {
    let mut trace = Fields::new();
    let result = serde_json::from_value(input)
        .map_err(|_| "invalid profile request".to_owned())
        .and_then(|req| assemble(req, Some(&mut trace)));
    match result {
        Ok(config) => {
            json!({"yaml":String::from_utf8_lossy(&crate::yaml::encode(&config)), "trace":trace})
        }
        Err(error) => json!({"error":error}),
    }
}

fn assemble(mut req: Request, trace: Option<&mut Fields>) -> Result<Value, String> {
    let input = std::mem::take(&mut req.raw);
    let mut present = Vec::new();
    if trace.is_some() {
        present.extend(input.keys().cloned());
        if let Some(Value::Object(fields)) = input.get("dns") {
            present.extend(fields.keys().map(|k| format!("dns.{k}")));
        }
    }
    let mut raw = source(input, req.script.as_deref(), req.subscription)?;
    let dns = selected(&req.overrides, "dns", req.keep_empty_dns);
    if let Some(trace) = trace {
        origins(trace, &req, &raw, &dns, &present);
    }
    let patch = req.patch;
    controller(&mut raw, &patch, req.safe_mode)?;
    for key in [
        "tcp-concurrent",
        "unified-delay",
        "ipv6",
        "log-level",
        "port",
        "socks-port",
        "keep-alive-interval",
        "keep-alive-idle",
        "disable-keep-alive",
        "routing-mark",
        "mixed-port",
        "redir-port",
        "tproxy-port",
        "find-process-mode",
        "allow-lan",
    ] {
        raw.insert(
            key.into(),
            patch.get(key).ok_or("missing network setting")?.clone(),
        );
    }
    raw.insert("authentication".into(), json!(req.authentication));
    raw.insert("skip-auth-prefixes".into(), json!([]));
    raw.insert(
        "mode".into(),
        patch.get("mode").ok_or("missing mode")?.clone(),
    );
    let tun = section(&mut raw, "tun");
    if let Some(port) = req.panel_port {
        exclude_panel(tun, port);
    }
    tun.extend(selected(&req.overrides, "tun", false));
    tun.extend(
        patch
            .get("tun")
            .and_then(Value::as_object)
            .ok_or("invalid tun")?
            .clone(),
    );
    if !cfg!(target_os = "linux") {
        remove_redirect(tun);
    } else if tun.get("auto-redirect") != Some(&Value::Bool(true)) {
        tun.remove("exclude-mac-address");
        tun.remove("include-mac-address");
    }
    for key in ["geodata-loader", "geo-auto-update", "geo-update-interval"] {
        raw.insert(
            key.into(),
            patch.get(key).ok_or("missing geo setting")?.clone(),
        );
    }
    configure_sniffer(&mut raw, selected(&req.overrides, "sniffer", false));
    section(&mut raw, "profile").insert("store-selected".into(), false.into());
    let cache = PathBuf::from("providers")
        .join(req.profile_id.to_string());
    providers(
        &mut raw,
        "proxy-providers",
        &req.profiles_path,
        cache.join("proxies"),
        req.proxy_providers,
    );
    providers(
        &mut raw,
        "rule-providers",
        &req.profiles_path,
        cache.join("rules"),
        req.rule_providers,
    );
    raw.insert(
        "geox-url".into(),
        patch.get("geox-url").ok_or("missing geo URLs")?.clone(),
    );
    raw.insert(
        "global-ua".into(),
        patch
            .get("global-ua")
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or(req.default_ua.into()),
    );
    let hosts = section(&mut raw, "hosts");
    if let Some(Value::Object(changes)) = patch.get("hosts") {
        for (key, value) in changes {
            let mut value = value.clone();
            split_servers(&mut value);
            hosts.insert(key.clone(), value);
        }
    }
    configure_dns(&mut raw, dns, req.append_system_dns)?;
    let ntp = selected(&req.overrides, "ntp", false);
    if !ntp.is_empty() {
        section(&mut raw, "ntp").extend(ntp);
    }
    if req.safe_mode {
        safe_mode(&mut raw);
    }
    if !req.proxy_groups.is_empty() {
        raw.insert(
            "proxy-groups".into(),
            Value::Array(
                req.proxy_groups
                    .into_iter()
                    .map(|group| {
                        if group.get("id").is_some() {
                            crate::profile::editor::definition(&group)
                        } else {
                            group
                        }
                    })
                    .collect(),
            ),
        );
    }
    let mut rules = raw.shift_remove("rules").unwrap_or_default();
    if req.rules.is_empty() {
        if rules.is_null() {
            rules = json!([]);
        }
        prepend_rules(
            rules.as_array_mut().ok_or("invalid rules")?,
            &req.added_rules,
            req.match_target.as_deref(),
            false,
        )?;
    } else {
        rules = json!(req.rules);
    }
    raw.insert("rules".into(), rules);
    crate::validate_fields(&raw)?;
    crate::validate_policy(&raw)?;
    Ok(Value::Object(raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_only_merges_the_fallback_filter_and_appends_system_once() {
        let mut raw = Fields::new();
        raw.insert(
            "dns".into(),
            json!({
                "enable":true, "nameserver":["9.9.9.9","8.8.8.8"],
                "nameserver-policy":{"a.com":"9.9.9.9","b.com":"8.8.8.8"},
                "fallback-filter":{"geoip":false,"domain":["keep.me"]}
            }),
        );
        let changes = json!({"nameserver":["1.1.1.1"],"nameserver-policy":{"a.com":"1.1.1.1"},
            "fallback-filter":{"geoip":true}});
        configure_dns(&mut raw, changes.as_object().unwrap().clone(), true).unwrap();
        configure_dns(&mut raw, Fields::new(), true).unwrap();
        assert_eq!(
            raw["dns"],
            json!({"enable":true,"nameserver":["1.1.1.1","system://"],
            "nameserver-policy":{"a.com":"1.1.1.1"},"fallback-filter":{"geoip":true,"domain":["keep.me"]}})
        );
    }

    #[test]
    fn panel_exclusions_respect_existing_ports_and_ignore_invalid_inputs() {
        let mut tun = Fields::new();
        tun.insert("exclude-src-port".into(), json!([22, "8818"]));
        tun.insert("exclude-dst-port".into(), json!([53]));
        exclude_panel(&mut tun, 8818);
        exclude_panel(&mut tun, 0);
        exclude_panel(&mut tun, 70000);
        assert_eq!(tun["exclude-src-port"], json!([22, 8818]));
        assert_eq!(tun["exclude-dst-port"], json!([53, 8818]));
    }

    #[test]
    fn cache_migration_does_not_replace_a_newer_file_or_a_local_provider() {
        let dir = std::env::temp_dir().join(format!("profile-cache-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let old = dir.join(digest(b"https://example.org"));
        let new = dir.join(digest(b"first@https://example.org"));
        fs::write(&old, "legacy").unwrap();
        fs::write(&new, "current").unwrap();
        let mut raw = Fields::new();
        raw.insert(
            "proxy-providers".into(),
            json!({
                "first":{"url":"https://example.org","path":"../../../untrusted"}
            }),
        );
        let mut injected = Fields::new();
        injected.insert("local".into(), json!({"type":"file","path":"/trusted"}));
        providers(&mut raw, "proxy-providers", &dir, PathBuf::new(), injected);
        assert!(PathBuf::from(raw["proxy-providers"]["first"]["path"].as_str().unwrap()).is_relative());
        assert_eq!(fs::read_to_string(new).unwrap(), "current");
        assert_eq!(fs::read_to_string(old).unwrap(), "legacy");
        assert_eq!(raw["proxy-providers"]["local"]["path"], "/trusted");
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(feature = "script")]
    #[test]
    fn script_sees_source_and_cannot_publish_listeners_or_errors() {
        let raw = json!({"listeners":[{"port":42}],"rules":false});
        let script = r#"function main(c) {
            if (c.listeners[0].port !== 42 || !c['proxy-providers']) throw Error('private');
            c.rules = ['MATCH,DIRECT'];
            c.listeners.push({port: 80});
            c.dns = {listen: '0.0.0.0:53'};
            return c;
        }"#;
        let result = source(raw.as_object().unwrap().clone(), Some(script), true).unwrap();
        assert_eq!(result["listeners"], json!([]));
        assert_eq!(result["dns"]["listen"], "");
        assert_eq!(result["rules"][0], "MATCH,DIRECT");
        assert_eq!(
            source(
                Fields::new(),
                Some("function main(c){throw Error('private')}"),
                false
            )
            .unwrap_err(),
            "profile script failed"
        );
    }

    #[test]
    fn targets_are_checked_after_rules_and_group_overrides() {
        let mut raw = json!({
            "proxy-groups":[{"name":"Work","type":"select","proxies":["DIRECT"]}],
            "rules":["DOMAIN-REGEX,^a{1,3}$,Work","SUB-RULE,(NETWORK,TCP),nested","MATCH,REJECT"],
            "sub-rules":{"nested":["IP-CIDR,10.0.0.0/8,Work,src,no-resolve"]}
        });
        let check = |v: &Value| crate::validate_policy(v.as_object().unwrap());
        check(&raw).unwrap();
        raw["sub-rules"]["nested"][0] = "MATCH,private-target".into();
        assert_eq!(
            check(&raw).unwrap_err(),
            "sub-rules[0][0]: missing or unknown rule target"
        );
        raw["proxy-groups"] = json!([]);
        assert!(check(&raw).unwrap_err().starts_with("rules[0]"));
    }

    #[test]
    fn subscriptions_cannot_turn_on_linux_firewall_rules() {
        let input =
            json!({"tun":{"auto-redirect":true,"exclude-mac-address":["02:00:00:00:00:01"]}});
        let clean = source(input.as_object().unwrap().clone(), None, true).unwrap();
        assert_eq!(clean["tun"], json!({}));
        let trusted = source(input.as_object().unwrap().clone(), None, false).unwrap();
        assert_eq!(trusted["tun"], input["tun"]);
    }

    #[test]
    fn invalid_requests_do_not_expose_the_input() {
        assert_eq!(
            prepare(r#"{"raw":{"password":"private"}}"#),
            Err("invalid profile request".into())
        );
    }
}

pub fn prepare_profile(request: &str) -> Result<(PreparedProfile, String), String> {
    let config = prepare(request)?;
    let yaml = crate::yaml::encode(&config);
    let digest = digest(&yaml);
    Ok((PreparedProfile { yaml }, digest))
}

pub struct PreparedProfile {
    yaml: Vec<u8>,
}

impl PreparedProfile {
    pub fn preview(&self) -> Result<String, String> {
        String::from_utf8(self.yaml.clone()).map_err(|e| e.to_string())
    }

    pub fn write_to(&self, path: String) -> Result<(), String> {
        use std::io::Write;
        let mut file = std::fs::File::create(path).map_err(|e| e.to_string())?;
        file.write_all(&self.yaml)
            .and_then(|_| file.sync_all())
            .map_err(|e| e.to_string())
    }
}
