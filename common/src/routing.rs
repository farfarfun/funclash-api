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

pub fn proxies(mut nodes: Value, config: &Value) -> Value {
    let mut names = groups(config);
    names.retain(|&name| nodes[name]["all"].is_array());
    for &name in &names {
        if !nodes[name]["hidden"].is_boolean() {
            nodes[name]["hidden"] = funclash_profile::profile::group_hidden(name, &nodes[name]).into();
        }
    }
    let mut response = json!({"all":names});
    response["proxies"] = nodes;
    response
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
        let response = proxies(nodes, &config);
        assert_eq!(response["all"], json!(["GLOBAL","B","A"]));
        assert_eq!(response["proxies"]["GLOBAL"]["hidden"],true);
        assert_eq!(response["proxies"]["B"]["hidden"],false);
        let mut picks = Vec::new();
        restore(&json!({"A":"node","B":null}), |group, member| {
            picks.push(format!("{group}/{member}"));
            Ok(())
        });
        assert_eq!(picks, ["A/node"]);
    }
}

pub fn read_mapping(text: &str) -> Result<Value> {
    funclash_profile::read_mapping_detailed(text).map_err(anyhow::Error::msg)
}

#[derive(Default)]
pub struct ProxyCache(std::sync::Mutex<Option<Topology>>);

struct Topology {
    generation: u64,
    revision: String,
    selectors: Vec<String>,
}

impl ProxyCache {
    pub fn delta(
        &self,
        generation: u64,
        args: &Value,
        selected: impl Fn(&str) -> Option<(String, Option<Value>)>,
    ) -> Option<Value> {
        if args["compact"] != true {
            return None;
        }
        let cache = self.0.lock().unwrap();
        let topology = cache.as_ref()?;
        if generation != topology.generation || args["revision"] != topology.revision {
            return None;
        }
        let mut picks = json!({});
        let mut smart = Value::Null;
        for name in &topology.selectors {
            let (member, status) = selected(name)?;
            picks[name] = member.into();
            if let Some(status) = status {
                smart[name] = status;
            }
        }
        let selection = selection_digest(&picks, &smart).ok()?;
        Some(changes(args, &topology.revision, selection, picks, smart))
    }

    pub fn snapshot(&self, generation: u64, response: Value, args: &Value) -> Result<Value> {
        compact(response, args, |revision, picks| {
            *self.0.lock().unwrap() = Some(Topology {
                generation,
                revision: revision.to_owned(),
                selectors: picks.as_object().unwrap().keys().cloned().collect(),
            });
        })
    }
}

fn digest(data: &Value) -> Result<String> {
    use sha2::{Digest, Sha256};
    let mut digest = Sha256::new();
    serde_json::to_writer(&mut digest, data)?;
    Ok(format!("{:x}", digest.finalize()))
}

fn selection_digest(picks: &Value, smart: &Value) -> Result<String> {
    if smart.is_null() { digest(picks) } else { digest(&json!([picks, smart])) }
}

fn changes(args: &Value, revision: &str, selection: String, picks: Value, smart: Value) -> Value {
    if args["selectionRevision"] == selection {
        json!({"revision":revision,"selectionRevision":selection,"unchanged":true})
    } else {
        let mut response = json!({"revision":revision,"selectionRevision":selection,"selections":picks});
        if !smart.is_null() {
            response["smart"] = smart;
        }
        response
    }
}

pub fn snapshot(response: Value, args: &Value) -> Result<Value> {
    compact(response, args, |_, _| {})
}

fn compact(mut response: Value, args: &Value, remember: impl FnOnce(&str, &Value)) -> Result<Value> {
    if args["compact"] != true {
        return Ok(response);
    }
    let mut picks = json!({});
    let mut smart = Value::Null;
    for (name, node) in response["proxies"].as_object_mut().context("missing nodes")? {
        let fields = node.as_object_mut().context("invalid node")?;
        if let Some(status) = fields.remove("smart") {
            smart[name] = status;
        }
        if let Some(now) = fields.remove("now") {
            picks[name] = now;
        }
        fields.retain(|key, _| matches!(key.as_str(),
            "name" | "type" | "all" | "hidden" | "icon" | "testUrl"
        ));
    }
    let revision = digest(&response)?;
    let selection = selection_digest(&picks, &smart)?;
    remember(&revision, &picks);
    if args["revision"] == revision {
        return Ok(changes(args, &revision, selection, picks, smart));
    }
    response["revision"] = revision.into();
    response["selectionRevision"] = selection.into();
    if let Value::Object(groups) = smart {
        for (name, status) in groups {
            response["proxies"][name]["smart"] = status;
        }
    }
    for (name, now) in picks.as_object().unwrap() {
        response["proxies"][name]["now"] = now.clone();
    }
    Ok(response)
}

#[cfg(test)]
mod snapshot_tests {
    use super::*;

    #[test]
    fn smart_quality_updates_do_not_resend_node_lists() -> Result<()> {
        let cache = ProxyCache::default();
        let full = json!({"all":["A"],"proxies":{"A":{"name":"A","type":"Smart","smart":{"score":20},"now":"a","all":["a"]}}});
        let first = cache.snapshot(1, full, &json!({"compact":true}))?;
        let args = json!({"compact":true,"revision":first["revision"],"selectionRevision":first["selectionRevision"]});
        let update = cache.delta(1, &args, |_| Some(("a".into(), Some(json!({"score":25}))))).unwrap();
        assert_eq!(update["smart"]["A"]["score"],25);
        assert!(update.get("proxies").is_none());
        assert_eq!(first["proxies"]["A"]["smart"]["score"],20);
        Ok(())
    }

    #[test]
    fn large_selection_update_has_bounded_wire_size() -> Result<()> {
        let names: Vec<_> = (0..20_000).map(|i| format!("node-{i}")).collect();
        let mut nodes = json!({});
        for name in &names {
            nodes[name] = json!({"name": name, "type": "ss"});
        }
        nodes["A"] = json!({"name":"A", "type":"Selector", "all":names, "now":"node-0"});
        let mut full = json!({"all":["A"], "proxies":nodes});
        let cache = ProxyCache::default();
        let first = cache.snapshot(1, full.clone(), &json!({"compact":true}))?;
        let request = json!({"compact":true, "revision":first["revision"],
            "selectionRevision":first["selectionRevision"]});
        let same = cache.delta(1, &request, |name| {
            assert_eq!(name, "A");
            Some(("node-0".into(), None))
        }).unwrap();
        assert_eq!(same["unchanged"], true);
        assert!(cache.delta(2, &request, |_| unreachable!()).is_none());
        assert!(cache.delta(1, &Value::Null, |_| unreachable!()).is_none());
        full["proxies"]["A"]["now"] = "node-19999".into();
        let delta = snapshot(full, &json!({"compact":true, "revision":first["revision"]}))?;
        assert_eq!(delta["selections"]["A"], "node-19999");
        assert_eq!(cache.delta(1, &request, |_| Some(("node-19999".into(), None))).unwrap(), delta);
        assert!(serde_json::to_vec(&first)?.len() > 1_000_000);
        let unchanged = snapshot(json!({"all":first["all"],"proxies":first["proxies"]}), &json!({
            "compact":true, "revision":first["revision"], "selectionRevision":first["selectionRevision"]
        }))?;
        let bytes = |value: &Value| serde_json::to_vec(value).unwrap().len();
        println!("20000 nodes, bytes full={} selection={} unchanged={}", bytes(&first), bytes(&delta), bytes(&unchanged));
        assert!(bytes(&delta) < 256);
        assert!(bytes(&unchanged) < 256);
        assert_eq!(unchanged["unchanged"], true);
        Ok(())
    }

    #[test]
    fn only_send_selections_when_the_topology_matches() -> Result<()> {
        let mut full = read_mapping("all: [A]\nproxies: {A: {name: A, type: Selector, all: [x,y], now: x, history: [1]}}")?;
        assert_eq!(snapshot(full.clone(), &Value::Null)?, full);
        let first = snapshot(full.clone(), &json!({"compact":true}))?;
        assert_eq!(first["proxies"]["A"]["now"], "x");
        assert!(first["proxies"]["A"].get("history").is_none());
        let request = json!({"compact":true,"revision":first["revision"]});
        full["proxies"]["A"]["now"] = "y".into();
        let delta = snapshot(full.clone(), &request)?;
        assert_eq!(delta["selections"]["A"], "y");
        assert!(delta.get("proxies").is_none());
        let unchanged = snapshot(full.clone(), &json!({
            "compact":true,"revision":delta["revision"],"selectionRevision":delta["selectionRevision"]
        }))?;
        assert_eq!(unchanged["unchanged"], true);
        assert!(unchanged.get("selections").is_none());
        full["proxies"]["A"]["all"] = json!(["y","x"]);
        assert_ne!(snapshot(full, &request)?["revision"], first["revision"]);
        assert!(read_mapping("not a mapping").is_err());
        Ok(())
    }
}
