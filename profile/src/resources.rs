use serde_json::{json, Value};

fn orphans(input: &Value) -> Option<Value> {
    let live = input["live"].as_array()?;
    let kind = input["kind"].as_str()?;
    let ids = kind != "cache";
    if !matches!(kind, "cache" | "profile" | "provider" | "script")
        || live
            .iter()
            .any(|v| if ids { !v.is_i64() } else { !v.is_string() })
    {
        return None;
    }
    let live: std::collections::HashSet<_> = live.iter().collect();
    let mut stale = vec![];
    for (index, entry) in input["entries"].as_array()?.iter().enumerate() {
        if entry[1].as_bool()? && kind != "provider" {
            continue;
        }
        let name = entry[0].as_str()?;
        let keep = if ids {
            let name = name.trim();
            let id = match name.strip_prefix("0x").or_else(|| name.strip_prefix("0X")) {
                Some(hex) => u64::from_str_radix(hex, 16).ok().map(|v| v as i64),
                None => name.parse::<i64>().ok(),
            };
            id.is_some_and(|id| live.contains(&Value::from(id)))
        } else {
            live.contains(&entry[0])
        };
        if !keep {
            stale.push(index);
        }
    }
    Some(json!(stale))
}

pub fn plan(input: &Value) -> Option<Value> {
    let item = &input["item"];
    let previous = &input["previous"];
    let before = &input["before"];
    let latest = &input["latest"];
    match input["action"].as_str()? {
        "orphans" => orphans(input),
        "load" => {
            let remote = item["remote"].as_bool()?;
            let download = remote && (input["refresh"] == true || item["file"] != previous["file"]);
            Some(json!(if input["content"] == true {
                "compile"
            } else if download {
                "download"
            } else {
                "reuse"
            }))
        }
        "prepare" => Some(json!(if input["ready"].as_bool()? {
            "reuse"
        } else if item["remote"].as_bool()? && !input["cached"].as_bool()? {
            "download"
        } else {
            "compile"
        })),
        "merge" => {
            let stale = !before.is_null() && latest["file"] != before["file"];
            if stale {
                return Some(json!({"stale":true,"discard":latest["file"] != item["file"]}));
            }
            let label = if !latest.is_null() && before["label"] == item["label"] {
                &latest["label"]
            } else {
                &item["label"]
            };
            let changed =
                latest["behavior"] != item["behavior"] || latest["format"] != item["format"];
            Some(json!({
                "label":label.as_str()?,
                "changed":changed,
                "evict":!previous.is_null() && previous["file"] != item["file"],
            }))
        }
        "external" => {
            if input["type"] != "Rule" || input["vehicle"] != "File" || !input["path"].is_string() {
                return Some(Value::Null);
            }
            let Some(entries) = input.get("entries") else {
                return Some(json!("lookup"));
            };
            let entries = entries.as_array()?;
            Some(json!(entries.iter().position(|entry| entry["remote"]
                == true
                && entry["path"] == input["path"])))
        }
        "apply" => {
            if input["custom"] != true
                || input["active"] != input["profile"]
                || !input["profile"].is_i64()
            {
                return Some(json!("skip"));
            }
            let labels = input["labels"].as_array()?;
            let used = input["used"].as_array()?;
            let names: std::collections::HashSet<_> =
                labels.iter().filter_map(Value::as_str).collect();
            Some(json!(if !used
                .iter()
                .filter_map(Value::as_str)
                .any(|name| names.contains(name))
            {
                "skip"
            } else if input["force"] == true {
                "force"
            } else {
                "apply"
            }))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleanup_protects_live_files_and_unrelated_directories() {
        let mut request = json!({"action":"orphans","kind":"profile","live":[17,9007199254740993_i64],
            "entries":[["017",false],["9007199254740993",false],["0x11",false],["bad",false],["123",true]]});
        assert_eq!(plan(&request).unwrap(), json!([3]));
        request["kind"] = json!("provider");
        assert_eq!(plan(&request).unwrap(), json!([3, 4]));
        request["live"] = json!(["17"]);
        assert!(plan(&request).is_none());
        request["kind"] = json!("cache");
        assert_eq!(plan(&request).unwrap(), json!([0, 1, 2, 3]));
    }

    #[test]
    fn remote_edits_keep_the_new_label_and_never_reinstate_a_deleted_set() {
        let mut request = json!({
            "action":"merge","before":{"file":"a","label":"old"},
            "latest":{"file":"a","label":"new","behavior":"classical"},
            "item":{"file":"a","label":"old","behavior":"domain"}
        });
        let merged = plan(&request).unwrap();
        assert_eq!(merged["label"], "new");
        assert_eq!(merged["changed"], true);
        request["latest"] = Value::Null;
        assert_eq!(
            plan(&request).unwrap(),
            json!({"stale":true,"discard":true})
        );
        request["latest"] = json!({"file":"b"});
        request["item"]["file"] = json!("b");
        assert_eq!(
            plan(&request).unwrap(),
            json!({"stale":true,"discard":false})
        );
    }

    #[test]
    fn only_rule_files_need_a_local_store_lookup() {
        let mut input = json!({"action":"external","type":"Proxy","vehicle":"File","path":"a"});
        assert_eq!(plan(&input), Some(Value::Null));
        input["type"] = json!("Rule");
        assert_eq!(plan(&input), Some(json!("lookup")));
        input["entries"] = json!([{"remote":true,"path":"a"}]);
        assert_eq!(plan(&input), Some(json!(0)));
    }

    #[test]
    fn changed_profile_cannot_be_reloaded_for_old_references() {
        let mut req = json!({"action":"apply","active":2,"profile":1,"custom":true,
            "used":["ads"],"labels":["ads"],"force":true});
        assert_eq!(plan(&req).unwrap(), "skip");
        req["profile"] = json!(2);
        assert_eq!(plan(&req).unwrap(), "force");
        req["labels"] = json!(["other"]);
        assert_eq!(plan(&req).unwrap(), "skip");
    }
}
