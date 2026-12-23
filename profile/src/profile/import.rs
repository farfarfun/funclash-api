use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};

mod providers;
mod references;
pub(crate) use references::push_rule_sets;
pub use references::resolve;

type Fields = Map<String, Value>;
type Names = HashMap<String, String>;

pub(super) fn parse_rule(line: &str) -> Value {
    references::rule(line, &Names::new(), &Names::new())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct App {
    profiles: providers::Directory,
    rule_providers: providers::Directory,
    proxies: Vec<Value>,
    group_names: HashSet<String>,
    reserved: HashSet<String>,
    actions: HashSet<String>,
    overrides: HashMap<String, Vec<String>>,
}

fn text(item: &Value) -> String {
    match item {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        _ => item.to_string(),
    }
}

fn comparable(item: &Value) -> Value {
    fn normalize(node: &mut Value) {
        match node {
            Value::Number(n) => *node = n.to_string().into(),
            Value::Array(list) => list.iter_mut().for_each(normalize),
            Value::Object(map) => map.values_mut().for_each(normalize),
            _ => (),
        }
    }
    let mut value = item.clone();
    if let Some(fields) = value.as_object_mut() {
        fields.retain(|key, _| key != "name" && key != "dialer-proxy");
    }
    normalize(&mut value);
    value
}

fn identity(item: &Value) -> Option<Value> {
    let server = text(&item["server"]);
    if server.is_empty() {
        return None;
    }
    let kind = text(&item["type"]);
    let keys: &[&str] = match kind.as_str() {
        "ss" | "ssr" | "trojan" | "anytls" | "hysteria2" => &["password"],
        "vmess" | "vless" => &["uuid"],
        "tuic" => &["uuid", "password"],
        "mieru" | "socks5" | "http" | "ssh" | "shadowquic" | "trusttunnel" | "gost-relay"
        | "openvpn" => &["username", "password"],
        _ => return None,
    };
    let fields = item.as_object()?;
    let port = text(&item["port"]).trim().parse::<i64>().ok();
    let credentials: Vec<_> = keys
        .iter()
        .map(|&key| {
            fields
                .get(key)
                .or_else(|| {
                    fields
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(key))
                        .map(|(_, v)| v)
                })
                .filter(|v| !v.is_null())
                .map(text)
        })
        .collect();
    Some(json!([
        text(&item["name"]),
        kind,
        server,
        port,
        credentials
    ]))
}

fn renamed_list(list: &Value, names: &Names) -> Vec<String> {
    let mut seen = HashSet::new();
    list.as_array()
        .into_iter()
        .flatten()
        .map(|v| {
            let original = text(v);
            names.get(&original).cloned().unwrap_or(original)
        })
        .filter(|item| seen.insert(item.clone()))
        .collect()
}

fn update_group(group: &mut Value, names: &Names, providers: &Names) {
    let Some(map) = group.as_object_mut() else {
        return;
    };
    map.insert("id".into(), 0.into());
    if map.shift_remove("include-all") == Some(true.into()) {
        map.insert("include-all-proxies".into(), true.into());
    }
    map.shift_remove("include-all-providers");
    normalize_text(map, names);
    for (key, table) in [("proxies", names), ("use", providers)] {
        if let Some(list) = map.get_mut(key) {
            *list = json!(renamed_list(list, table));
        }
    }
    normalize_positions(map, providers);
}

pub(super) fn normalize_text(map: &mut Fields, names: &Names) {
    for key in [
        "name",
        "url",
        "filter",
        "exclude-filter",
        "exclude-type",
        "expected-status",
        "hash-key",
        "default-selected",
        "empty-fallback",
        "icon",
    ] {
        if let Some(value) = map.get_mut(key).filter(|v| !v.is_null()) {
            let original = text(value);
            *value = if key == "default-selected" {
                names.get(&original).cloned().unwrap_or(original).into()
            } else {
                original.into()
            };
        }
    }
}

pub(super) fn normalize_positions(map: &mut Fields, providers: &Names) {
    if let Some(Value::Object(positions)) = map.shift_remove("use-position") {
        let count = map
            .get("proxies")
            .and_then(Value::as_array)
            .map_or(0, Vec::len) as i64;
        let used: HashSet<_> = map
            .get("use")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        let mut kept = Fields::new();
        for (key, value) in positions {
            let name = providers.get(&key).unwrap_or(&key);
            if let Ok(n) = text(&value).trim().parse::<i64>() {
                if used.contains(name.as_str()) && n < count {
                    kept.insert(name.clone(), n.max(0).into());
                }
            }
        }
        if !kept.is_empty() {
            map.insert("use-position".into(), kept.into());
        }
    }
}

#[derive(Default)]
struct Nodes {
    names: Names,
    added: Vec<Value>,
    groups: Vec<Value>,
    dialers: Names,
}

fn nodes(document: &mut Value, app: &mut App, providers: &Names) -> Nodes {
    let mut held = HashMap::new();
    let mut identities = HashSet::new();
    let mut existing = HashSet::new();
    for item in std::mem::take(&mut app.proxies) {
        let name = text(&item["name"]);
        if !name.is_empty() {
            held.entry(comparable(&item))
                .or_insert_with(|| name.clone());
            identities.extend(identity(&item));
        }
        existing.insert(name);
    }
    let mut take = |key: &str| -> Vec<Value> {
        let Some(Value::Array(mut items)) = document.get_mut(key).map(Value::take) else {
            return Vec::new();
        };
        items.retain(Value::is_object);
        items
    };
    let proxies = take("proxies");
    let groups = take("proxy-groups");
    let kept: HashSet<_> = proxies
        .iter()
        .map(|v| text(&v["name"]))
        .filter(|name| !app.group_names.contains(name))
        .chain(groups.iter().map(|v| text(&v["name"])))
        .filter(|name| !existing.contains(name))
        .collect();
    let taken = existing
        .into_iter()
        .chain(std::mem::take(&mut app.group_names))
        .chain(app.reserved.iter().cloned())
        .chain(kept.iter().cloned())
        .collect();
    let mut allocate = super::name_allocator(taken);
    let mut used = HashSet::new();
    let mut assign = |name: &String, proxy: bool| {
        if (!proxy || !app.reserved.contains(name))
            && kept.contains(name)
            && used.insert(name.clone())
        {
            name.clone()
        } else {
            allocate(name.clone())
        }
    };
    let mut result = Nodes::default();
    for mut proxy in proxies {
        let name = text(&proxy["name"]);
        let dialer = text(&proxy["dialer-proxy"]);
        let assigned = if let Some(original) = held.get(&comparable(&proxy)) {
            original.clone()
        } else if identity(&proxy).is_some_and(|key| identities.contains(&key)) {
            name.clone()
        } else {
            let new = assign(&name, true);
            proxy["name"] = new.clone().into();
            proxy.as_object_mut().unwrap().shift_remove("dialer-proxy");
            result.added.push(proxy);
            new
        };
        result.names.entry(name).or_insert_with(|| assigned.clone());
        if !dialer.is_empty() {
            result.dialers.insert(assigned, dialer);
        }
    }
    for mut group in groups {
        let name = text(&group["name"]);
        let assigned = assign(&name, false);
        result.names.entry(name).or_insert_with(|| assigned.clone());
        group["name"] = assigned.into();
        result.groups.push(group);
    }
    for target in result.dialers.values_mut() {
        if let Some(new) = result.names.get(target) {
            target.clone_from(new);
        }
    }
    for group in &mut result.groups {
        update_group(group, &result.names, providers);
    }
    result
}

fn selected_overrides(doc: &Value, keys: HashMap<String, Vec<String>>) -> Fields {
    let mut out = Fields::new();
    for (name, paths) in keys {
        let Some(input) = doc.get(&name).and_then(Value::as_object) else {
            continue;
        };
        let mut fields = json!({});
        let mut selected = Vec::new();
        for path in paths {
            if let Some((section, key)) = path.split_once('.') {
                let Some(value) = input.get(section).and_then(|s| s.get(key)) else {
                    continue;
                };
                fields[section][key] = value.clone();
            } else {
                let Some(value) = input.get(&path) else {
                    continue;
                };
                fields[&path] = value.clone();
            }
            selected.push(path);
        }
        out.insert(format!("{name}-override-keys"), json!(selected));
        out.insert(name, fields);
    }
    out
}

pub fn plan_import(bytes: &[u8], request: &str) -> Option<String> {
    let mut app: App = serde_json::from_str(request).ok()?;
    let mut doc = crate::read_mapping(std::str::from_utf8(bytes).ok()?).ok()?;
    if ![
        "proxies",
        "proxy-groups",
        "proxy-providers",
        "rule-providers",
        "rules",
        "dns",
        "ntp",
        "sniffer",
    ]
    .iter()
    .any(|key| doc.get(*key).is_some())
    {
        return None;
    }
    let proxies = providers::collect(
        &doc["proxy-providers"],
        std::mem::take(&mut app.profiles),
        true,
    );
    let sets = providers::collect(
        &doc["rule-providers"],
        std::mem::take(&mut app.rule_providers),
        false,
    );
    let nodes = nodes(&mut doc, &mut app, &proxies.names);
    let mut rules = Vec::new();
    for item in doc["rules"].as_array().into_iter().flatten() {
        let line = text(item);
        let kind = line.split(',').next()?.trim().to_uppercase();
        if !app.actions.contains(&kind) {
            return Some(json!({"invalidRule":line}).to_string());
        }
        rules.push(references::rule(&line, &nodes.names, &sets.names));
    }
    let mut names = nodes.names;
    names.retain(|old, new| old != new);
    references::overrides(&mut doc, &names, &sets.names);
    let mut overrides = selected_overrides(&doc, app.overrides);
    overrides.insert("proxy-providers".into(), proxies.options.into());
    Some(
        json!({
            "proxyProviders":proxies.added, "ruleProviders":sets.added,
            "proxies":nodes.added, "dialers":nodes.dialers, "groups":nodes.groups,
            "rules":rules, "overrides":overrides
        })
        .to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_first_references_and_distinct_credentials() {
        let request = json!({
            "proxies":[{"name":"A","port":"443","password":"p","type":"ss","server":"test"}],
            "profiles":{"labels":[],"sources":[]},"ruleProviders":{"labels":[],"sources":[]},
            "groupNames":["G"],"reserved":["DIRECT"],"actions":["MATCH"],"overrides":{}
        });
        let source = r#"
proxies:
  - {name: B, password: p, type: ss, server: test, port: 443, dialer-proxy: G}
  - {name: A, port: 443, password: p, type: ss, server: test, udp: true}
  - {name: A, port: 443, password: q, type: ss, server: test, dialer-proxy: B}
  - {name: DIRECT}
proxy-groups:
  - {name: G, proxies: [B, A, DIRECT]}
  - {name: G}
  - {name: A-01}
rules: ["MATCH,B", "MATCH,DIRECT"]
"#;
        let result: Value =
            serde_json::from_str(&plan_import(source.as_bytes(), &request.to_string()).unwrap())
                .unwrap();
        assert_eq!(result["groups"][0]["proxies"], json!(["A", "DIRECT-01"]));
        assert_eq!(result["rules"][0]["ruleTarget"], "A");
        assert_eq!(result["rules"][1]["ruleTarget"], "DIRECT-01");
        assert_eq!(result["proxies"][0]["name"], "A-02");
        assert_eq!(result["proxies"][1]["name"], "DIRECT-01");
        assert_eq!(result["groups"][0]["name"], "G");
        assert_eq!(result["groups"][1]["name"], "G-01");
        assert_eq!(result["groups"][2]["name"], "A-01");
        assert_eq!(result["dialers"], json!({"A":"G","A-02":"A"}));
        assert!(plan_import(b"[]", &request.to_string()).is_none());
        assert!(plan_import(b"proxies: []", "[]").is_none());
    }
}
