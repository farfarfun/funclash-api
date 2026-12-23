use crate::rows::{put, query};
use funclash_profile::profile::resolve;
use rusqlite::{params, Connection, Error, Result};
use serde_json::{json, Value};

fn rewrite(input: Value) -> Result<Value> {
    resolve(&input).ok_or(Error::InvalidQuery)
}

pub fn using(db: &Connection, kind: &str, name: &str) -> Result<Value> {
    let mut ids = Vec::new();
    for profile in query(
        db,
        "profiles",
        if kind == "rule" { "custom" } else { "" },
        &Value::Null,
    )? {
        let id = &profile["id"];
        let input = match kind {
            "rule" => json!({"rules":query(db,"rules","owner",id)?}),
            "proxy" => json!({"groups":query(db,"proxy_groups","owner",id)?}),
            _ => return Err(Error::InvalidQuery),
        };
        if rewrite(input)?[kind]
            .as_array()
            .is_some_and(|list| list.iter().any(|v| v == name))
        {
            ids.push(id.clone());
        }
    }
    Ok(Value::Array(ids))
}

fn provider(group: &mut Value, old: &str, new: &str) {
    let Some(items) = group["use"].as_array_mut() else {
        return;
    };
    if !items.iter().any(|s| s == old) {
        return;
    }
    for item in items {
        if item == old {
            *item = new.into()
        }
    }
    if let Some(positions) = group.get_mut("use-position").and_then(Value::as_object_mut) {
        if let Some(v) = positions.remove(old) {
            positions.insert(new.into(), v);
        }
    }
}

pub fn follow_edit(db: &Connection, table: &str, rows: &[Value]) -> Result<Value> {
    let [item] = rows else {
        return Err(Error::InvalidQuery);
    };
    let id = item["id"].as_i64().ok_or(Error::InvalidQuery)?;
    let Some(previous) = query(db, table, "id", &json!(id))?.pop() else {
        return Ok(Value::Null);
    };
    let (kind, path) = match table {
        "profiles" if previous["type"] != "custom" => ("providers", "/label"),
        "profiles" => return Ok(Value::Null),
        "clash_providers" => ("sets", "/label"),
        "custom_proxies" => ("proxies", "/definition/name"),
        "proxy_groups" if item["profileId"] == previous["profileId"] => ("groups", "/name"),
        _ => return Err(Error::InvalidQuery),
    };
    let old = previous
        .pointer(path)
        .and_then(Value::as_str)
        .unwrap_or_default();
    let new = item
        .pointer(path)
        .and_then(Value::as_str)
        .ok_or(Error::InvalidQuery)?;
    if old.is_empty() || old == new {
        return Ok(Value::Null);
    }
    let mut args = json!({"kind":kind,"old":old,"new":new});
    if kind == "groups" {
        args["ids"] = json!([previous["profileId"]]);
    }
    rename(db, &args)
}

pub fn rename(db: &Connection, args: &Value) -> Result<Value> {
    let old = args["old"].as_str().ok_or(Error::InvalidQuery)?;
    let new = args["new"].as_str().ok_or(Error::InvalidQuery)?;
    let kind = args["kind"].as_str().ok_or(Error::InvalidQuery)?;
    let names = json!({(old):new});
    let mut changed = Vec::new();
    let profiles = if let Some(ids) = args["ids"].as_array() {
        query(db, "profiles", "", &Value::Null)?
            .into_iter()
            .filter(|p| ids.contains(&p["id"]))
            .collect()
    } else {
        query(db, "profiles", "custom", &Value::Null)?
    };
    for mut profile in profiles {
        let before = profile.clone();
        let id = profile["id"].as_i64().ok_or(Error::InvalidQuery)?;
        let groups = query(db, "proxy_groups", "owner", &profile["id"])?;
        match kind {
            "sets" => {
                let rules = query(db, "rules", "owner", &profile["id"])?;
                let mut updated = Vec::new();
                for item in rules {
                    if !matches!(
                        item["ruleAction"].as_str(),
                        Some("RULE_SET" | "AND" | "OR" | "NOT" | "SUB_RULE")
                    ) {
                        continue;
                    }
                    let next = rewrite(json!({"kind":"rule","rule":item,"rename":names}))?;
                    if item != next {
                        updated.push(next)
                    }
                }
                put(db, "rules", &updated, false, None, false)?;
            }
            "proxies" | "groups" | "providers" => {
                if kind == "proxies" && groups.iter().any(|g| g["name"] == old || g["name"] == new)
                {
                    continue;
                }
                let mut updated = Vec::new();
                let mut members = serde_json::Map::new();
                for group in groups {
                    let next = if kind == "providers" {
                        let mut next = group.clone();
                        provider(&mut next, old, new);
                        next
                    } else {
                        members.insert(
                            group["name"].as_str().ok_or(Error::InvalidQuery)?.into(),
                            group["proxies"].clone(),
                        );
                        rewrite(json!({"kind":"group","group":group,"rename":names}))?
                    };
                    if group != next {
                        updated.push(next)
                    }
                }
                put(db, "proxy_groups", &updated, false, None, false)?;
                if kind != "providers" {
                    targets(db, "rules", id, old, new)?;
                    targets(db, "proxy_dialers", id, old, new)?;
                    let picks = rewrite(
                        json!({"kind":"picks","rename":names,"members":members,"groups":kind=="groups","current":profile["currentGroupName"],"open":profile["unfoldSet"],"selected":profile["selectedMap"]}),
                    )?;
                    profile["selectedMap"] = picks["selected"].clone();
                    profile["unfoldSet"] = picks["open"].clone();
                    profile["currentGroupName"] = picks["current"].clone();
                }
            }
            _ => return Err(Error::InvalidQuery),
        }
        if profile["overrides"].is_object()
            && (kind != "providers" || profile["overrides"]["proxy-providers"].is_object())
        {
            profile["overrides"] = rewrite(
                json!({"kind":if kind=="groups"{"proxies"}else{kind},"overrides":profile["overrides"],"rename":names}),
            )?;
        }
        if profile != before {
            put(
                db,
                "profiles",
                std::slice::from_ref(&profile),
                false,
                None,
                false,
            )?;
            changed.push(json!([before, profile]));
        }
    }
    Ok(Value::Array(changed))
}

pub fn targets(db: &Connection, table: &str, id: i64, old: &str, new: &str) -> Result<usize> {
    let sql = match table {
        "rules" => "UPDATE rules SET rule_target=? WHERE profile_id=? AND rule_target=?",
        "proxy_dialers" => "UPDATE proxy_dialers SET target=? WHERE profile_id=? AND target=?",
        _ => return Err(Error::InvalidQuery),
    };
    db.execute(sql, params![new, id, old])
}
