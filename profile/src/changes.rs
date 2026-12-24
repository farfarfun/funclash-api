use serde_json::{json, Value};
use std::collections::HashMap;

fn entries<'a>(config: &'a Value, key: &str) -> HashMap<&'a str, &'a Value> {
    if let Some(rows) = config[key].as_object() {
        return rows.iter().map(|(k, v)| (k.as_str(), v)).collect();
    }
    config[key]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| Some((row["name"].as_str()?, row)))
        .collect()
}

fn delta(old: &HashMap<&str, &Value>, new: &HashMap<&str, &Value>) -> Value {
    let mut same = 0;
    let mut changed = 0;
    for (name, value) in old {
        if let Some(next) = new.get(name) {
            if value == next {
                same += 1;
            } else {
                changed += 1;
            }
        }
    }
    let common = same + changed;
    json!([new.len() - common, old.len() - common, changed])
}

fn rules(config: &Value) -> &[Value] {
    config["rules"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
}

pub(crate) fn compare(input: &Value) -> Option<Value> {
    let old = crate::read_mapping(input["before"].as_str()?).ok()?;
    let new = crate::read_mapping(input["after"].as_str()?).ok()?;
    let mut result = json!({});
    let mut affected = false;
    for key in [
        "proxies",
        "proxy-groups",
        "dns",
        "proxy-providers",
        "rule-providers",
    ] {
        let before = entries(&old, key);
        let after = entries(&new, key);
        result[key] = delta(&before, &after);
        if key == "proxies" || key == "proxy-groups" {
            affected |= input["picks"]
                .as_object()
                .into_iter()
                .flatten()
                .flat_map(|(group, pick)| [Some(group.as_str()), pick.as_str()])
                .flatten()
                .any(|name| before.contains_key(name) && before.get(name) != after.get(name));
        }
    }
    let a = rules(&old);
    let b = rules(&new);
    let prefix = a.iter().zip(b).take_while(|(a, b)| a == b).count();
    let suffix = a[prefix..]
        .iter()
        .rev()
        .zip(b[prefix..].iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    let changed = a.len().min(b.len()) - prefix - suffix;
    result["rules"] = json!([
        b.len().saturating_sub(a.len()),
        a.len().saturating_sub(b.len()),
        changed
    ]);
    result["affected"] = affected.into();
    result["identical"] = (old == new).into();
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn review_counts_changes_and_never_returns_names_or_secrets() {
        let before = json!({"rules":["MATCH,Node"],"proxies":[{"name":"Node","password":"secret"},{"name":"Removed"}],"dns":{"enable":true}});
        let after = json!({"rules":["GEOIP,CN,DIRECT","MATCH,Node"],"proxies":[{"name":"Node","password":"private"}],"dns":{"enable":false}});
        let review = compare(&json!({"before":before.to_string(),"after":after.to_string(),"picks":{"Group":"Node"}})).unwrap();
        assert_eq!(review["proxies"], json!([0, 1, 1]));
        assert_eq!(review["rules"], json!([1, 0, 0]));
        assert_eq!(review["dns"], json!([0, 0, 1]));
        assert_eq!(review["affected"], true);
        for value in ["Node", "Removed", "secret", "private"] {
            assert!(!review.to_string().contains(value));
        }
    }
}
