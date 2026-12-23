use super::*;
use crate::profile::subscription::decode;

fn renamed<'a>(input: &'a str, names: &'a Names) -> &'a str {
    names.get(input).map(String::as_str).unwrap_or(input)
}

fn host_proxy(head: &str) -> Option<(usize, &str)> {
    let (scheme, host) = head.split_once("://")?;
    matches!(
        scheme.to_ascii_lowercase().as_str(),
        "ts" | "tailscale" | "et" | "easytier"
    )
    .then(|| {
        (
            scheme.len() + 3,
            host.split(['/', '?']).next().unwrap_or_default(),
        )
    })
}

fn server_proxies(input: &str, out: &mut Vec<String>) {
    let (head, fragment) = input.split_once('#').unwrap_or((input, ""));
    if let Some((_, host)) = host_proxy(head).filter(|(_, s)| !s.is_empty()) {
        out.push(decode(host).unwrap_or_else(|| host.to_owned()));
    }
    let decoded = decode(fragment);
    if let Some(name) = decoded
        .as_deref()
        .unwrap_or(fragment)
        .rsplit('&')
        .find(|s| !s.contains('='))
        .filter(|s| !s.is_empty())
    {
        out.push(name.to_string());
    }
}

fn server(input: &str, names: &Names) -> String {
    let (head, fragment) = input
        .split_once('#')
        .map_or((input, None), |(a, b)| (a, Some(b)));
    let mut output = head.to_owned();
    if let Some((start, host)) = host_proxy(head) {
        if let Some(name) = names.get(decode(host).as_deref().unwrap_or(host)) {
            output.replace_range(start..start + host.len(), name);
        }
    }
    if let Some(fragment) = fragment {
        for (i, part) in fragment.split('&').enumerate() {
            output.push(if i == 0 { '#' } else { '&' });
            if !part.contains('=') {
                if let Some(name) = names.get(decode(part).as_deref().unwrap_or(part)) {
                    output.push_str(
                        &name
                            .replace('%', "%25")
                            .replace(' ', "%20")
                            .replace(',', "%2C")
                            .replace(';', "%3B"),
                    );
                    continue;
                }
            }
            output.push_str(part);
        }
    }
    output
}

fn set_list(input: &str, policy: bool) -> Option<&str> {
    let (prefix, rest) = input.split_once(':')?;
    if !prefix.eq_ignore_ascii_case("rule-set") {
        return None;
    }
    let end = if policy && !rest.contains(',') {
        rest.len()
    } else {
        rest.find(':').unwrap_or(rest.len())
    };
    Some(&rest[..end])
}

fn rule_sets(input: &str, names: &Names, policy: bool) -> String {
    let Some(list) = set_list(input, policy) else {
        return input.to_owned();
    };
    let mapped = list
        .split(',')
        .map(|name| renamed(name, names))
        .collect::<Vec<_>>();
    let mut value = input.to_owned();
    let start = "rule-set:".len();
    value.replace_range(start..start + list.len(), &mapped.join(","));
    value
}

fn visit_sets(input: &str, mut visit: impl FnMut(usize, &str)) {
    for start in std::iter::once(0).chain(input.match_indices('(').map(|(pos, _)| pos + 1)) {
        let tail = &input[start..];
        let Some(end) = tail.find([',', '(', ')']) else {
            continue;
        };
        if !tail[..end].trim().eq_ignore_ascii_case("RULE-SET") || tail.as_bytes()[end] != b',' {
            continue;
        }
        let rest = &tail[end + 1..];
        let name = rest.split([',', '(', ')']).next().unwrap_or_default();
        if !name.trim().is_empty() {
            visit(
                start + end + 1 + name.len() - name.trim_start().len(),
                name.trim(),
            );
        }
    }
}

fn nested(input: &str, sets: &Names) -> String {
    let mut out = String::with_capacity(input.len());
    let mut last = 0;
    visit_sets(input, |first, name| {
        if let Some(new) = sets.get(name) {
            out.push_str(&input[last..first]);
            out.push_str(new);
            last = first + name.len();
        }
    });
    out.push_str(&input[last..]);
    out
}

fn servers(value: &str) -> Vec<&str> {
    let parts: Vec<_> = value
        .split([',', ' ', ';'])
        .filter(|p| !p.is_empty())
        .collect();
    if parts.len() < 2 {
        vec![value]
    } else {
        parts
    }
}

fn policy_servers(entry: &Value, names: &Names) -> String {
    let value = match entry.as_array() {
        Some(list) => list.iter().map(text).collect::<Vec<_>>().join(", "),
        None => text(entry),
    };
    let parts = servers(&value);
    let mapped: Vec<_> = parts.iter().map(|p| server(p, names)).collect();
    if mapped == parts {
        value
    } else {
        mapped.join(", ")
    }
}

pub(super) fn overrides(doc: &mut Value, proxies: &Names, sets: &Names) {
    if let Some(Value::Object(dns)) = doc.get_mut("dns") {
        for key in [
            "default-nameserver",
            "nameserver",
            "fallback",
            "proxy-server-nameserver",
            "direct-nameserver",
        ] {
            if let Some(Value::Array(list)) = dns.get_mut(key) {
                for value in list {
                    if let Some(s) = value.as_str() {
                        *value = server(s, proxies).into();
                    }
                }
            }
        }
        for key in ["nameserver-policy", "proxy-server-nameserver-policy"] {
            if let Some(Value::Object(policy)) = dns.get_mut(key) {
                *policy = std::mem::take(policy)
                    .into_iter()
                    .map(|(k, v)| {
                        (
                            rule_sets(&k, sets, true),
                            policy_servers(&v, proxies).into(),
                        )
                    })
                    .collect();
            }
        }
        if let Some(Value::Array(filter)) = dns.get_mut("fake-ip-filter") {
            for value in filter {
                if let Some(s) = value.as_str() {
                    *value = nested(&rule_sets(s, sets, false), sets).into();
                }
            }
        }
    }
    if let Some(Value::Object(ntp)) = doc.get_mut("ntp") {
        if let Some(dialer) = ntp.get_mut("dialer-proxy") {
            if let Some(new) = dialer.as_str().and_then(|s| proxies.get(s)) {
                *dialer = new.clone().into();
            }
        }
    }
    if let Some(Value::Object(sniffer)) = doc.get_mut("sniffer") {
        for key in [
            "force-domain",
            "skip-domain",
            "skip-src-address",
            "skip-dst-address",
        ] {
            if let Some(Value::Array(list)) = sniffer.get_mut(key) {
                for value in list {
                    if let Some(s) = value.as_str() {
                        *value = rule_sets(s, sets, false).into();
                    }
                }
            }
        }
        if let Some(Value::Object(sniff)) = sniffer.get_mut("sniff") {
            *sniff = std::mem::take(sniff)
                .into_iter()
                .map(|(key, v)| (key.to_uppercase(), v))
                .collect();
        }
    }
}

pub(super) fn rule(line: &str, names: &Names, sets: &Names) -> Value {
    let fields: Vec<_> = line.split(',').map(str::trim).collect();
    let kind = fields[0].to_uppercase();
    let rest = &fields[1..];
    let mut rule = json!({"id":0,"ruleAction":kind.replace('-', "_")});
    let (payload, target) = match kind.as_str() {
        "MATCH" => (String::new(), rest.first()),
        "AND" | "OR" | "NOT" | "SUB-RULE" | "DOMAIN-REGEX" | "PROCESS-NAME-REGEX"
        | "PROCESS-PATH-REGEX" => {
            let value = rest[..rest.len().saturating_sub(1)].join(",");
            let payload = if matches!(kind.as_str(), "AND" | "OR" | "NOT" | "SUB-RULE") {
                nested(&value, sets)
            } else {
                value
            };
            (payload, rest.last())
        }
        _ => {
            let params = rest.get(2..).unwrap_or_default();
            rule["src"] = params.contains(&"src").into();
            rule["noResolve"] = params.contains(&"no-resolve").into();
            (
                rest.first().copied().unwrap_or_default().to_owned(),
                rest.get(1),
            )
        }
    };
    if !payload.is_empty() {
        if kind == "RULE-SET" {
            rule["ruleProvider"] = renamed(&payload, sets).into();
        } else {
            rule["content"] = payload.into();
        }
    }
    if let Some(&target) = target.filter(|s| !s.is_empty()) {
        if kind == "SUB-RULE" {
            rule["subRule"] = target.into();
        } else {
            rule["ruleTarget"] = renamed(target, names).into();
        }
    }
    rule
}

fn strings(value: &Value) -> impl Iterator<Item = &str> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
}

fn push_list(list: &mut Vec<String>, value: &str, policy: bool) {
    if let Some(names) = set_list(value, policy) {
        list.extend(names.split(',').map(str::to_owned));
    }
}

pub(crate) fn push_rule_sets(sets: &mut Vec<String>, rule: &Value) {
    match rule["ruleAction"].as_str() {
        Some("RULE_SET") => sets.extend(rule["ruleProvider"].as_str().map(str::to_owned)),
        Some("AND" | "OR" | "NOT" | "SUB_RULE") => {
            if let Some(s) = rule["content"].as_str() {
                visit_sets(s, |_, name| sets.push(name.to_owned()));
            }
        }
        _ => {}
    }
}

fn active_references(input: &Value) -> Value {
    let doc = &input["overrides"];
    let mut sets = Vec::new();
    let mut proxies = Vec::new();
    let mut providers = Vec::new();
    for item in input["rules"].as_array().into_iter().flatten() {
        push_rule_sets(&mut sets, item);
    }
    let dns = crate::runtime::selected(doc, "dns", true);
    let ntp = crate::runtime::selected(doc, "ntp", true);
    let sniffer = crate::runtime::selected(doc, "sniffer", true);
    for (key, value) in &dns {
        match key.as_str() {
            "default-nameserver"
            | "nameserver"
            | "fallback"
            | "proxy-server-nameserver"
            | "direct-nameserver" => {
                for name in strings(value) {
                    server_proxies(name, &mut proxies);
                }
            }
            "nameserver-policy" | "proxy-server-nameserver-policy" => {
                for (domain, value) in value.as_object().into_iter().flatten() {
                    push_list(&mut sets, domain, true);
                    for name in servers(value.as_str().unwrap_or_default()) {
                        server_proxies(name, &mut proxies);
                    }
                }
            }
            "fake-ip-filter" => {
                for entry in strings(value) {
                    if dns.get("fake-ip-filter-mode").is_some_and(|m| m == "rule") {
                        push_rule_sets(&mut sets, &rule(entry, &Names::new(), &Names::new()));
                    } else {
                        push_list(&mut sets, entry, false);
                    }
                }
            }
            _ => {}
        }
    }
    for key in [
        "force-domain",
        "skip-domain",
        "skip-src-address",
        "skip-dst-address",
    ] {
        if let Some(value) = sniffer.get(key) {
            for entry in strings(value) {
                push_list(&mut sets, entry, false);
            }
        }
    }
    let ntp = ntp
        .get("dialer-proxy")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    for group in input["groups"].as_array().into_iter().flatten() {
        providers.extend(strings(&group["use"]));
    }
    if input["names"].is_array() {
        let mut used: HashSet<_> = proxies.iter().map(String::as_str).chain(ntp).collect();
        used.extend(strings(&input["targets"]));
        for group in input["groups"].as_array().into_iter().flatten() {
            used.extend(strings(&group["proxies"]));
            used.extend(group["default-selected"].as_str());
        }
        return json!(strings(&input["names"])
            .filter(|s| used.contains(*s))
            .collect::<Vec<_>>());
    }
    json!({"rule":sets, "proxy":providers, "dns":proxies, "ntp":ntp})
}

pub(crate) fn resolve(input: &Value) -> Option<Value> {
    let mut doc = input["overrides"].clone();
    if let Some(value) = input["server"].as_str() {
        let mut out = Vec::new();
        server_proxies(value, &mut out);
        return Some(json!(out));
    }
    if !input["rename"].is_object() {
        return Some(active_references(input));
    }
    let names: Names = serde_json::from_value(input["rename"].clone()).ok()?;
    match input["kind"].as_str()? {
        "rule" => {
            let mut item = input["rule"].clone();
            match item["ruleAction"].as_str()? {
                "RULE_SET" => {
                    if let Some(new) = item["ruleProvider"].as_str().and_then(|s| names.get(s)) {
                        item["ruleProvider"] = new.clone().into();
                    }
                }
                "AND" | "OR" | "NOT" | "SUB_RULE" => {
                    if let Some(content) = item["content"].as_str() {
                        item["content"] = nested(content, &names).into();
                    }
                }
                _ => {}
            }
            return Some(item);
        }
        "group" => {
            let mut group = input["group"].clone();
            for key in ["default-selected", "empty-fallback"] {
                if let Some(new) = group[key].as_str().and_then(|s| names.get(s)) {
                    group[key] = new.clone().into();
                }
            }
            if let Some(items) = group["proxies"].as_array_mut() {
                for item in items {
                    if let Some(new) = item.as_str().and_then(|s| names.get(s)) {
                        *item = new.clone().into();
                    }
                }
            }
            return Some(group);
        }
        "picks" => {
            let groups = input["groups"].as_bool()?;
            let key = |s: &str| {
                if groups {
                    renamed(s, &names).to_string()
                } else {
                    s.to_owned()
                }
            };
            let mut selected = Fields::new();
            for (group, value) in input["selected"].as_object()? {
                let node = value.as_str()?;
                let pick = if strings(&input["members"][group]).any(|s| s == node) {
                    renamed(node, &names)
                } else {
                    node
                };
                selected.insert(key(group), json!(pick));
            }
            return Some(
                json!({"selected":selected, "current": input["current"].as_str().map(key),
                "open":strings(&input["open"]).map(key).collect::<Vec<_>>() }),
            );
        }
        "sets" => overrides(&mut doc, &Names::new(), &names),
        "proxies" => overrides(&mut doc, &names, &Names::new()),
        "providers" => {
            let map = doc["proxy-providers"].as_object_mut()?;
            *map = std::mem::take(map)
                .into_iter()
                .map(|(k, v)| (renamed(&k, &names).to_string(), v))
                .collect();
        }
        _ => return None,
    }
    Some(doc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_sites_and_edits_share_the_import_rules() {
        let mut input = json!({
            "groups":[{"use":["airport"]}],
            "rules":[{"ruleAction":"AND","content":"((RULE-SET,ads),(NETWORK,UDP))"}],
            "overrides":{
                "dns-override-keys":["nameserver-policy","nameserver"],
                "dns":{"nameserver":["ts://Tail#Out","1.1.1.1#x%20y"],
                       "nameserver-policy":{"rule-set:region:cn":"8.8.8.8#A"},
                       "fallback":["1.1.1.1#disabled"]},
                "ntp":{"dialer-proxy":"disabled"}
            }
        });
        let refs = resolve(&input).unwrap();
        assert_eq!(refs["rule"], json!(["ads", "region:cn"]));
        assert_eq!(refs["proxy"], json!(["airport"]));
        assert_eq!(refs["dns"], json!(["A", "Tail", "Out", "x y"]));
        assert!(refs["ntp"].is_null());
        input["names"] = json!(["A", "disabled", "Tail"]);
        assert_eq!(resolve(&input).unwrap(), json!(["A", "Tail"]));
        let picks = resolve(&json!({
            "kind":"picks","groups":false,"rename":{"old":"new"},
            "selected":{"implicit":"old","explicit":"old"},
            "members":{"explicit":["old"]}
        }))
        .unwrap();
        assert_eq!(
            picks["selected"],
            json!({"implicit":"old","explicit":"new"})
        );
    }

    #[test]
    fn changes_only_proxy_references_and_nested_rule_sets() {
        let names = Names::from([("A B".to_string(), "X, Y".to_string())]);
        let sets = Names::from([("ads".to_string(), "ads(1)".to_string())]);
        assert_eq!(
            server("ts://A%20B/path#A%20B&h3=true", &names),
            "ts://X, Y/path#X%2C%20Y&h3=true"
        );
        assert_eq!(
            rule("AND,((RULE-SET,ads),(NETWORK,UDP)),A B", &names, &sets)["content"],
            "((RULE-SET,ads(1)),(NETWORK,UDP))"
        );
        assert_eq!(
            rule("SUB-RULE,(NETWORK,TCP),A B", &names, &sets)["subRule"],
            "A B"
        );
        assert_eq!(
            rule("DOMAIN-REGEX,^a{1,3}$,A B", &names, &sets)["content"],
            "^a{1,3}$"
        );
        assert_eq!(
            rule_sets("rule-set:ads,cn:extra", &sets, false),
            "rule-set:ads(1),cn:extra"
        );
    }
}
