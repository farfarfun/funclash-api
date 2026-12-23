use super::*;
use crate::profile::subscription::decode;

fn renamed<'a>(input: &'a str, names: &'a Names) -> &'a str {
    names.get(input).map(String::as_str).unwrap_or(input)
}

fn server(input: &str, names: &Names) -> String {
    let (head, fragment) = input
        .split_once('#')
        .map_or((input, None), |(a, b)| (a, Some(b)));
    let mut output = head.to_owned();
    if let Some((scheme, host)) = head.split_once("://") {
        if matches!(
            scheme.to_ascii_lowercase().as_str(),
            "ts" | "tailscale" | "et" | "easytier"
        ) {
            let host = host.split(['/', '?']).next().unwrap_or_default();
            let start = scheme.len() + 3;
            if let Some(name) = names.get(decode(host).as_deref().unwrap_or(host)) {
                output.replace_range(start..start + host.len(), name);
            }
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

fn rule_sets(input: &str, names: &Names, policy: bool) -> String {
    let Some((prefix, rest)) = input.split_once(':') else {
        return input.to_owned();
    };
    if !prefix.eq_ignore_ascii_case("rule-set") {
        return input.to_owned();
    }
    let end = if policy && !rest.contains(',') {
        rest.len()
    } else {
        rest.find(':').unwrap_or(rest.len())
    };
    let names = rest[..end]
        .split(',')
        .map(|name| renamed(name, names))
        .collect::<Vec<_>>();
    format!("{prefix}:{}{}", names.join(","), &rest[end..])
}

fn nested(input: &str, sets: &Names) -> String {
    let mut out = String::with_capacity(input.len());
    let mut last = 0;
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
        if let Some(new) = sets.get(name.trim()) {
            let first = start + end + 1 + name.len() - name.trim_start().len();
            out.push_str(&input[last..first]);
            out.push_str(new);
            last = first + name.trim().len();
        }
    }
    out.push_str(&input[last..]);
    out
}

fn policy_servers(entry: &Value, names: &Names) -> String {
    let value = match entry.as_array() {
        Some(list) => list.iter().map(text).collect::<Vec<_>>().join(", "),
        None => text(entry),
    };
    let mut parts: Vec<_> = value
        .split([',', ' ', ';'])
        .filter(|p| !p.is_empty())
        .collect();
    if parts.len() < 2 {
        parts = vec![&value];
    }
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

#[cfg(test)]
mod tests {
    use super::*;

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
