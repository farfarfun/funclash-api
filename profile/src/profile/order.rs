use serde_json::{json, Value};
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

fn choose<'a>(group: &'a Value, saved: &'a Value, members: &[&str]) -> &'a str {
    let selected = text(saved);
    let now = text(&group["now"]);
    let use_now = if matches!(text(&group["type"]), "URLTest" | "Fallback" | "Smart") {
        !now.is_empty()
    } else {
        selected.is_empty() || (!members.is_empty() && !members.contains(&selected))
    };
    if use_now {
        now
    } else {
        selected
    }
}

fn effective<'a>(local: &'a str, fallback: &'a str) -> &'a str {
    if local.is_empty() {
        fallback
    } else {
        local
    }
}

fn target<'a>(targets: &Targets<'a>, name: &'a str, default: &'a str) -> (&'a str, &'a str) {
    let (leaf, test) = targets.get(name).copied().unwrap_or((name, ""));
    (leaf, effective(test, default))
}

pub const MAX_CONCURRENT: usize = 32;

pub(crate) fn selection(request: &Value) -> Option<Value> {
    let groups = request["groups"].as_object()?;
    let mut choices = Targets::new();
    for (name, group) in groups {
        let members: Vec<_> = group["all"]
            .as_array()?
            .iter()
            .filter_map(Value::as_str)
            .collect();
        let child = choose(group, &request["selected"][name], &members);
        if !child.is_empty() {
            choices.insert(name, (child, url(&group["testUrl"])));
        }
    }
    let targets = resolve(&choices);
    let default = url(&request["defaultUrl"]);
    if let Some(batches) = request.get("batches") {
        let mut seen = HashSet::new();
        let mut probes = Vec::new();
        for batch in batches.as_array()? {
            let test = effective(url(&batch["testUrl"]), default);
            for item in batch["names"].as_array()? {
                let pair = target(&targets, item.as_str()?, test);
                if !pair.0.is_empty() && seen.insert(pair) {
                    probes.push(pair);
                }
            }
        }
        return Some(json!({"probes":probes,"concurrency":MAX_CONCURRENT}));
    }
    let mut selections = json!({});
    let mut hidden = json!({});
    for (name, group) in groups {
        let child = choices.get(name.as_str()).map_or("", |choice| choice.0);
        let (leaf, test) = target(&targets, name, "");
        selections[name] = json!([child, leaf, (!test.is_empty()).then_some(test)]);
        if request["delays"].is_null() {
            continue;
        }
        let test = effective(url(&group["testUrl"]), default);
        let members = group["all"].as_array()?;
        let mut skip = Vec::new();
        for item in members {
            let member = item.as_str()?;
            let (leaf, test) = target(&targets, member, test);
            if member != child
                && !matches!(
                    text(&request["types"][leaf]),
                    "Reject"
                        | "RejectDrop"
                        | "Pass"
                        | "PassRule"
                        | "Rematch"
                        | "Compatible"
                        | "Dns"
                )
                && request["delays"][test][leaf]
                    .as_i64()
                    .is_some_and(|d| d <= 0)
            {
                skip.push(member);
            }
        }
        if !skip.is_empty() && skip.len() < members.len() {
            hidden[name] = json!(skip);
        }
    }
    Some(json!({"selections":selections, "hidden":hidden}))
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
            "Selector" | "URLTest" | "Fallback" | "Smart" | "LoadBalance" | "Relay"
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
            let target = choose(raw, &request["selected"][name], &members);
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
                let test = effective(url(&proxies[*group]["testUrl"]), default);
                members.sort_by_cached_key(|&name| {
                    let (leaf, test) = target(&targets, name, test);
                    let delay = request["delays"][test][leaf].as_i64().unwrap_or_default();
                    (priority(delay), delay, name.is_empty())
                });
            }
        }
        _ => return None,
    }
    Some(groups)
}

pub fn group_hidden(name: &str, node: &Value) -> bool {
    node["hidden"].as_bool().unwrap_or(name == "GLOBAL")
}

pub(crate) fn group_order(request: &Value) -> Option<String> {
    let groups = plan(request)?;
    if request["visibility"] != true {
        return serde_json::to_string(&groups).ok();
    }
    let rows: Vec<_> = groups
        .into_iter()
        .map(|(name, members)| (name, group_hidden(name, &request["proxies"][name]), members))
        .collect();
    serde_json::to_string(&rows).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn selection_keeps_current_and_builtin_nodes_and_deduplicates_by_url() {
        let mut input = json!({
            "groups":{
                "G":{"type":"Selector","now":"n","all":["n","x","Auto","REJECT"]},
                "Auto":{"type":"Fallback","now":"x","all":["x","n"],"testUrl":" own "},
                "None":{"type":"LoadBalance","all":["x","n"]}
            },
            "types":{"REJECT":"Reject"},
            "defaultUrl":"base","selected":{"G":"removed","Auto":"n"},
            "delays":{"base":{"n":-1,"x":0,"REJECT":-2},"own":{"x":-2}}
        });
        let view = selection(&input).unwrap();
        assert_eq!(view["selections"]["G"], json!(["n", "n", null]));
        assert_eq!(view["selections"]["Auto"], json!(["x", "x", "own"]));
        assert_eq!(view["hidden"], json!({"G":["x","Auto"]}));
        input["batches"] = json!([{"names":["","G","n","Auto","x"]},
            {"names":["x","n","Auto"],"testUrl":"own"}]);
        assert_eq!(
            selection(&input).unwrap()["probes"],
            json!([["n", "base"], ["x", "own"], ["x", "base"], ["n", "own"]])
        );
        input["groups"]["Auto"]["now"] = json!("");
        assert_eq!(selection(&input).unwrap()["probes"][1], json!(["n", "own"]));
    }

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
        assert!(group_order(&Value::Null).is_none());
    }

    #[test]
    fn legacy_groups_without_visibility_still_offer_their_members() {
        let mut request = json!({"all":["Work","GLOBAL"], "sort":"none", "visibility":true,
            "proxies":{"Work":{"type":"Selector","all":["A"]},"GLOBAL":{"type":"Selector","all":[]},"A":{}}});
        let rows = |r: &Value| serde_json::from_str::<Value>(&group_order(r).unwrap()).unwrap();
        assert_eq!(
            rows(&request),
            json!([["Work", false, ["A"]], ["GLOBAL", true, []]])
        );
        request["proxies"]["GLOBAL"]["hidden"] = false.into();
        assert_eq!(rows(&request)[1][1], false);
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
