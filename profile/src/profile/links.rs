use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};

pub(super) fn base<'a>(name: &'a str, fallback: &'a str) -> &'a str {
    let name = name.trim();
    if name.is_empty()
        || name
            .strip_prefix('-')
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    {
        fallback
    } else {
        name
    }
}

fn named(value: &Value) -> &str {
    base(
        value["name"].as_str().unwrap_or_default(),
        value["server"]
            .as_str()
            .or_else(|| value["type"].as_str())
            .unwrap_or("null"),
    )
}

fn preserve(next: &mut Value, previous: &Value, linked: &Value) {
    let (Some(edited), Some(old), Some(carried)) = (
        next.as_object_mut(),
        previous.as_object(),
        linked.as_object(),
    ) else {
        return;
    };
    for (key, value) in old {
        if let Some(field) = carried.get(key) {
            if let Some(item) = edited.get_mut(key) {
                preserve(item, value, field)
            }
        } else if !edited.contains_key(key) {
            edited.insert(key.clone(), value.clone());
        }
    }
}

fn read(input: &Value) -> Option<Value> {
    let links = input["links"].as_array()?;
    let mut positions: HashMap<&str, VecDeque<usize>> = HashMap::new();
    for (i, link) in links.iter().enumerate() {
        positions.entry(link.as_str()?).or_default().push_back(i);
    }
    let mut lines = vec![];
    let mut kept = vec![false; links.len()];
    for (i, line) in input["text"].as_str()?.split('\n').enumerate() {
        let link = line.trim();
        if link.is_empty() {
            continue;
        }
        let index = positions.get_mut(link).and_then(VecDeque::pop_front);
        if let Some(j) = index {
            kept[j] = true
        }
        lines.push(json!([i + 1, link, index]));
    }
    let dropped: Vec<_> = (0..links.len())
        .filter(|&i| !kept[i] && links[i] != "")
        .collect();
    Some(json!({"lines":lines,"dropped":dropped}))
}

fn apply(input: &Value, mut reserved: Vec<String>) -> Option<Value> {
    let previous = input["previous"].as_array()?;
    let links = input["links"].as_array()?;
    if previous.len() != links.len() {
        return None;
    }
    let lines = input["lines"].as_array()?;
    let kept: HashSet<_> = lines.iter().filter_map(|line| line[2].as_u64()).collect();
    let mut dropped = HashMap::new();
    let mut following: HashMap<Option<usize>, Vec<Value>> = HashMap::new();
    let mut anchor = None;
    for (i, value) in previous.iter().enumerate() {
        let name = value["name"].as_str().unwrap_or_default();
        if links[i] == "" {
            following.entry(anchor).or_default().push(json!(i));
        } else if kept.contains(&(i as u64)) {
            anchor = Some(i);
        } else {
            dropped.insert(name, i);
            continue;
        }
        reserved.push(name.to_owned());
    }
    let mut allocate = super::name_allocator(reserved);
    let mut result = following.remove(&None).unwrap_or_default();
    for line in lines {
        if let Some(i) = line[2].as_u64().map(|i| i as usize) {
            previous.get(i)?;
            result.push(json!(i));
            result.extend(following.remove(&Some(i)).unwrap_or_default());
            continue;
        }
        let key = line[0].as_u64()?.to_string();
        for item in input["decoded"][&key].as_array().into_iter().flatten() {
            let mut next = item.clone();
            let name = named(item);
            let allocated = allocate(name.to_owned());
            let index = if name == allocated {
                dropped.remove(name)
            } else {
                None
            };
            next.as_object_mut()?
                .insert("name".into(), allocated.into());
            if let Some(i) = index {
                if next["type"] == previous[i]["type"] {
                    preserve(&mut next, &previous[i], &input["linked"][i.to_string()]);
                }
            }
            result.push(json!({"definition":next,"index":index}));
        }
    }
    Some(Value::Array(result))
}

fn issues(input: &Value, reserved: Vec<String>) -> Option<Value> {
    let proxies = input["proxies"].as_array()?;
    let groups: HashSet<_> = input["groups"]
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let mut names = HashMap::new();
    let mut duplicates = HashSet::new();
    for proxy in proxies {
        let name = proxy[1].as_str()?;
        let id = proxy[0].as_i64()?;
        if names.insert(name, id).is_some_and(|other| other != id) {
            duplicates.insert(name);
        }
    }
    let mut result = serde_json::Map::new();
    for proxy in proxies {
        let name = proxy[1].as_str()?;
        let mut errors = Vec::new();
        if name.is_empty() {
            errors.push(json!(["emptyName"]))
        } else if reserved.iter().any(|s| s == name) {
            errors.push(json!(["reservedName", name]))
        } else if groups.contains(name) || duplicates.contains(name) {
            errors.push(json!(["duplicateName", name]))
        }
        if let Some(core) = proxy[2].as_str() {
            errors.push(json!(["coreRejected", core]))
        }
        if !errors.is_empty() {
            result.insert(proxy[0].to_string(), Value::Array(errors));
        }
    }
    Some(Value::Object(result))
}

fn batches(input: &Value) -> Option<Value> {
    let mut seen = HashSet::new();
    let mut result = vec![];
    let mut shares = vec![];
    let mut position = 0;
    let schemes = input["schemes"].as_array()?;
    for item in input["links"].as_array()? {
        let link = item.as_str()?;
        if !seen.insert(link) {
            continue;
        }
        let share = link.split_once("://").is_some_and(|(scheme, rest)| {
            !rest.is_empty()
                && !link.contains('\n')
                && schemes
                    .iter()
                    .any(|s| s.as_str().is_some_and(|s| scheme.eq_ignore_ascii_case(s)))
        });
        if share {
            if shares.is_empty() {
                position = result.len();
            }
            shares.push(link);
        } else {
            result.push(json!({"url":link,"shares":[]}));
        }
    }
    if !shares.is_empty() {
        result.insert(position, json!({"url":"","shares":shares}));
    }
    Some(Value::Array(result))
}

pub(crate) fn edit(input: &Value) -> Option<Value> {
    let mut reserved: Vec<String> = input["reserved"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect();
    match input["action"].as_str()? {
        "batches" => batches(input),
        "issues" => issues(input, reserved),
        "read" => read(input),
        "apply" => apply(input, reserved),
        "preserve" => {
            let mut next = input["next"].clone();
            if next["type"] == input["previous"]["type"] {
                preserve(&mut next, &input["previous"], &input["linked"])
            }
            Some(next)
        }
        "copy" => {
            let name = input["name"].as_str()?;
            let base = name
                .rsplit_once('-')
                .filter(|(_, suffix)| {
                    suffix.len() >= 2 && suffix.bytes().all(|c| c.is_ascii_digit())
                })
                .map_or(name, |(s, _)| s);
            reserved.push(base.to_owned());
            Some(super::name_allocator(reserved)(base.to_owned()).into())
        }
        "import" => {
            let mut allocate = super::name_allocator(reserved);
            let mut rows = input["definitions"].as_array()?.clone();
            for row in &mut rows {
                let name = allocate(named(row).to_owned());
                row.as_object_mut()?.insert("name".into(), name.into());
            }
            Some(Value::Array(rows))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn batch_import_groups_shares_once_at_the_first_share() {
        let input = json!({"action":"batches","schemes":["ss"],"links":["url1","ss://a","url2","ss://a","SS://b","url1"]});
        assert_eq!(
            edit(&input),
            Some(json!([
                {"url":"url1","shares":[]},{"url":"","shares":["ss://a","SS://b"]},{"url":"url2","shares":[]}
            ]))
        );
    }

    #[test]
    fn repeated_links_are_consumed_in_order_and_hidden_rows_follow_their_anchor() {
        let mut input = json!({"action":"read","links":["a","","a","b"],"text":"a\na\n\nnew"});
        let read = edit(&input).unwrap();
        assert_eq!(
            read["lines"],
            json!([[1, "a", 0], [2, "a", 2], [4, "new", null]])
        );
        assert_eq!(read["dropped"], json!([3]));
        input["lines"] = read["lines"].clone();
        input["action"] = "apply".into();
        input["previous"] =
            json!([{"name":"a"},{"name":"x"},{"name":"a2"},{"name":"b","type":"ss","udp":true}]);
        input["linked"] = json!({"3":{"name":"b","type":"ss"}});
        input["decoded"] = json!({"4":[{"name":"b","type":"ss"},{"name":"b"}]});
        let result = edit(&input).unwrap();
        assert_eq!(
            &result.as_array().unwrap()[..3],
            &[json!(0), json!(1), json!(2)]
        );
        assert_eq!(result[3]["index"], 3);
        assert_eq!(result[3]["definition"]["udp"], true);
        assert_eq!(result[4]["definition"]["name"], "b-01");
    }
}
