use serde_json::Value;
use std::collections::{HashMap, HashSet};

type Targets<'a> = HashMap<&'a str, (&'a str, &'a str)>;

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or_default()
}

fn url(value: &Value) -> &str {
    text(value).trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
}

fn resolve<'a>(choices: &Targets<'a>) -> Targets<'a> {
    let mut resolved = HashMap::with_capacity(choices.len());
    for &group in choices.keys() {
        if resolved.contains_key(group) {
            continue;
        }
        let mut path = HashSet::new();
        let mut current = group;
        loop {
            if !path.insert(current) {
                for name in path {
                    resolved.insert(name, (name, ""));
                }
                break;
            }
            let target = choices[current];
            if choices.contains_key(target.0) && !resolved.contains_key(target.0) {
                current = target.0;
                continue;
            }
            let leaf = resolved.get(target.0).copied().unwrap_or(target);
            let cycle = choices.contains_key(leaf.0);
            for name in path {
                resolved.insert(name, if cycle { (name, "") } else { leaf });
            }
            break;
        }
    }
    resolved
}

fn priority(delay: i64) -> u8 {
    match delay {
        1.. => 0,
        0 => 1,
        -1 => 2,
        _ => 3,
    }
}

fn plan(request: &Value) -> Option<Vec<(&str, Vec<&str>)>> {
    let proxies = request["proxies"].as_object()?;
    let sort = request["sort"].as_str()?;
    let mut groups = Vec::new();
    let mut seen = HashSet::new();
    let mut choices = HashMap::new();
    for name in request["all"].as_array()?.iter().filter_map(Value::as_str) {
        let Some(raw) = proxies.get(name) else {
            continue;
        };
        let kind = text(&raw["type"]);
        if !matches!(
            kind,
            "Selector" | "URLTest" | "Fallback" | "LoadBalance" | "Relay"
        ) || !seen.insert(name)
        {
            continue;
        }
        let members: Vec<_> = raw["all"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter(|&key| proxies.get(key).is_some_and(Value::is_object))
            .collect();
        if sort == "delay" {
            let selected = text(&request["selected"][name]);
            let now = text(&raw["now"]);
            let use_now = if matches!(kind, "URLTest" | "Fallback") {
                !now.is_empty()
            } else {
                selected.is_empty() || (!members.is_empty() && !members.contains(&selected))
            };
            let target = if use_now { now } else { selected };
            if !target.is_empty() {
                choices.insert(name, (target, url(&raw["testUrl"])));
            }
        }
        groups.push((name, members));
    }
    match sort {
        "none" => (),
        "name" => {
            for (_, members) in &mut groups {
                members.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            }
        }
        "delay" => {
            let targets = resolve(&choices);
            let default = url(&request["defaultUrl"]);
            for (group, members) in &mut groups {
                let test = url(&proxies[*group]["testUrl"]);
                let test = if test.is_empty() { default } else { test };
                members.sort_by_cached_key(|&name| {
                    let (leaf, override_url) = targets.get(name).copied().unwrap_or((name, ""));
                    let test = if override_url.is_empty() {
                        test
                    } else {
                        override_url
                    };
                    let delay = request["delays"][test][leaf].as_i64().unwrap_or_default();
                    (priority(delay), delay, name.is_empty())
                });
            }
        }
        _ => return None,
    }
    Some(groups)
}

pub fn group_order(request: &str) -> Option<String> {
    let request = serde_json::from_str(request).ok()?;
    serde_json::to_string(&plan(&request)?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn keep_topology_and_sort_on_utf16_and_resolved_delays() {
        let mut data = json!({
            "all":["Main","invalid","Nested","Auto","Empty","unknown"],
            "proxies":{
                "Main":{"type":"Selector","all":["a","Nested","unknown","b","😀","\u{e000}","failed","timed"]},
                "Nested":{"type":"Selector","all":["a","Auto"],"now":"a","testUrl":"wrong"},
                "Auto":{"type":"URLTest","all":["a","b"],"now":"b","testUrl":" own "},
                "Empty":{"type":"Fallback","all":[]},
                "invalid":{"type":"Direct"},"a":{},"b":{},"😀":{},"\u{e000}":{},"failed":{},"timed":{}
            },
            "selected":{"Nested":"Auto","Auto":"a"},
            "delays":{"base":{"a":55,"b":55,"failed":-2,"timed":-1},"own":{"b":1}},
            "defaultUrl":" base ","sort":"none"
        });
        let original = plan(&data).unwrap();
        assert_eq!(original.len(), 4);
        assert_eq!(
            original[0].1,
            ["a", "Nested", "b", "😀", "\u{e000}", "failed", "timed"]
        );
        assert!(original[3].1.is_empty());
        data["sort"] = json!("name");
        assert_eq!(
            plan(&data).unwrap()[0].1,
            ["Nested", "a", "b", "failed", "timed", "😀", "\u{e000}"]
        );
        data["sort"] = json!("delay");
        assert_eq!(
            plan(&data).unwrap()[0].1,
            ["Nested", "a", "b", "😀", "\u{e000}", "timed", "failed"]
        );
        data["selected"]["Nested"] = json!("invalid");
        assert_eq!(plan(&data).unwrap()[0].1[0], "a");
        assert!(group_order("null").is_none());
    }

    #[test]
    fn cycle_and_deep_paths_do_not_recurse() {
        let choices = HashMap::from([("A", ("B", "a")), ("B", ("A", "b"))]);
        let result = resolve(&choices);
        assert_eq!(result["A"], ("A", ""));
        assert_eq!(result["B"], ("B", ""));
        let names: Vec<_> = (0..=20_000).map(|i| i.to_string()).collect();
        let chain = names
            .windows(2)
            .map(|p| (p[0].as_str(), (p[1].as_str(), "url")))
            .collect();
        assert_eq!(resolve(&chain)["0"], ("20000", "url"));
    }
}
