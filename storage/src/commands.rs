use crate::{references, rows};
use rusqlite::{params, Connection, Error, Result};
use serde_json::{json, Value};

pub fn revision(db: &Connection) -> Result<String> {
    let other: i64 = db.pragma_query_value(None, "data_version", |r| r.get(0))?;
    Ok(format!("{other}:{}", db.total_changes()))
}

fn text<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    args[key].as_str().ok_or(Error::InvalidQuery)
}
fn number(args: &Value, key: &str) -> Result<i64> {
    args[key].as_i64().ok_or(Error::InvalidQuery)
}
fn column(db: &Connection, sql: &str, arg: Option<String>) -> Result<Value> {
    let mut stmt = db.prepare_cached(sql)?;
    let rows = stmt.query_map(rusqlite::params_from_iter(arg), |r| match r.get_ref(0)? {
        rusqlite::types::ValueRef::Integer(n) => Ok(n.into()),
        _ => Ok(Value::String(r.get(0)?)),
    })?;
    rows.collect::<Result<Vec<_>>>().map(Value::Array)
}

pub fn read(db: &Connection, command: &crate::contract::Command, args: &Value) -> Result<Value> {
    let table = command.table;
    match command.action {
        "readSubscriptionPolicy" => crate::panel::policy(db, args, false),
        "revision" => Ok(revision(db)?.into()),
        "draftFile" => crate::subscriptions::draft_file(db, number(args, "id")?, args["text"] == true),
        "draftSubscription" => crate::subscriptions::draft(db, args),
        "preview" => crate::recovery::preview(db, args),
        "query" => rows::query(
            db,
            table,
            args["filter"].as_str().unwrap_or_default(),
            &args["arg"],
        )
        .map(Value::Array),
        "ids" => column(
            db,
            match table {
                "profiles" => "SELECT id FROM profiles ORDER BY id",
                "scripts" => "SELECT id FROM scripts ORDER BY id",
                "custom" => "SELECT id FROM profiles WHERE type='custom'",
                _ => return Err(Error::InvalidQuery),
            },
            None,
        ),
        "providerFiles" => {
            let mut stmt = db.prepare_cached(
                "SELECT id,url FROM clash_providers WHERE kind='rule' ORDER BY id",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(funclash_profile::digest(
                    format!("{}@{}", r.get::<_, i64>(0)?, r.get::<_, String>(1)?).as_bytes(),
                ))
            })?;
            Ok(json!(rows.collect::<Result<Vec<_>>>()?))
        }
        "names" => column(
            db,
            "SELECT DISTINCT name FROM proxy_groups WHERE profile_id IS NOT CAST(? AS INTEGER)",
            Some(args["except"].as_i64().unwrap_or(i64::MIN).to_string()),
        ),
        "count" => {
            let sql = match table {
                "rules" => "SELECT COUNT(*) FROM rules WHERE profile_id=?",
                "proxy_groups" => "SELECT COUNT(*) FROM proxy_groups WHERE profile_id=?",
                _ => return Err(Error::InvalidQuery),
            };
            db.query_row(sql, [number(args, "owner")?], |r| {
                Ok(json!([r.get::<_, i64>(0)?]))
            })
        }
        "using" => references::using(db, text(args, "kind")?, text(args, "name")?),
        "targets" => {
            let sql=match table{
                "rules"=>"SELECT DISTINCT profile_id,rule_target FROM rules WHERE profile_id IS NOT NULL AND rule_target IN (SELECT value FROM json_each(?))",
                "proxy_dialers"=>"SELECT DISTINCT profile_id,target FROM proxy_dialers WHERE target IN (SELECT value FROM json_each(?))",
                _=>return Err(Error::InvalidQuery)
            };
            let mut stmt = db.prepare_cached(sql)?;
            let values = stmt.query_map([args["names"].to_string()], |r| {
                Ok(json!([r.get::<_, i64>(0)?, r.get::<_, String>(1)?]))
            })?;
            values.collect::<Result<Vec<_>>>().map(Value::Array)
        }
        _ => Err(Error::InvalidQuery),
    }
}

fn touch(db: &Connection, url: &str) -> Result<()> {
    db.execute("INSERT INTO icon_records(url,last_accessed) VALUES(?,CAST(unixepoch('subsec')*1000 AS INTEGER)) ON CONFLICT(url) DO UPDATE SET last_accessed=excluded.last_accessed",[url])?;
    db.execute("DELETE FROM icon_records WHERE rowid IN (SELECT rowid FROM icon_records ORDER BY last_accessed DESC,rowid DESC LIMIT -1 OFFSET 1000)",[])?;
    Ok(())
}

pub fn write(db: &Connection, command: &crate::contract::Command, args: &Value) -> Result<Value> {
    let table = command.table;
    let owner = || number(args, "owner");
    let items = || args["rows"].as_array().ok_or(Error::InvalidQuery);
    let before = db.total_changes();
    let mut changes = Value::Null;
    match command.action {
        "activateSubscription" | "deleteSubscription" | "resumeSubscriptions" => {
            return crate::subscriptions::transition(db, args)
        }
        "editSubscriptionPolicy" => return crate::panel::policy(db, args, true),
        "confirmSelection" => {
            let id = number(args, "id")?;
            let group = text(args, "group")?;
            let proxy = text(args, "proxy")?;
            let mut profile = rows::query(db, "profiles", "id", &json!(id))?
                .pop()
                .ok_or(Error::InvalidQuery)?;
            let picks = profile["selectedMap"]
                .as_object_mut()
                .ok_or(Error::InvalidQuery)?;
            if group.is_empty()
                || args["active"] != id
                || crate::subscriptions::active(db)?.is_some_and(|active| active != Some(id))
            {
                return Err(Error::InvalidQuery);
            }
            if proxy.is_empty() {
                picks.remove(group);
            } else {
                picks.insert(group.to_string(), json!(proxy));
            }
            db.execute(
                "UPDATE profiles SET selected_map=? WHERE id=?",
                params![profile["selectedMap"].to_string(), id],
            )?;
        }
        "saveSubscription" => return crate::subscriptions::commit(db, args),
        "renameReferences" => changes = references::rename(db, args)?,
        "save" | "edit" => {
            if command.action == "edit" {
                changes = references::follow_edit(db, table, items()?)?
            }
            if let Some(icon) = args["icon"].as_str() {
                touch(db, icon)?
            }
            rows::put(db, table, items()?, false, None, false)?;
        }
        "replace" => rows::replace(db, table, items()?, args["owner"].as_i64())?,
        "remove" => rows::remove(db, table, &args["ids"])?,
        "restore" => {
            rows::restore(db, args)?;
            if !args["settings"].is_null() {
                crate::settings::restore(db, &args["settings"])?;
                return crate::subscriptions::transition(
                    db,
                    &json!({"op":"resumeSubscriptions","active":args["active"],"reset":true}),
                );
            }
        }
        "import" => {
            let first = args["fromWebDav"] == true
                && !db.query_row("SELECT EXISTS(SELECT 1 FROM profiles)", [], |r| {
                    r.get::<_, bool>(0)
                })?;
            rows::put(db, "profiles", items()?, false, None, true)?;
            if first {
                return crate::subscriptions::transition(
                    db,
                    &json!({"op":"activateSubscription","id":args["rows"][0]["id"]}),
                );
            }
        }
        "order" => {
            db.execute(
                "UPDATE rules SET \"order\"=? WHERE id=?",
                params![text(args, "order")?, number(args, "id")?],
            )?;
        }
        "enable" => {
            db.execute(
                "DELETE FROM disabled_rules WHERE profile_id=? AND rule_id=?",
                [owner()?, number(args, "id")?],
            )?;
        }
        "clearDialer" => {
            db.execute(
                "DELETE FROM proxy_dialers WHERE profile_id=? AND proxy_id=?",
                [owner()?, number(args, "id")?],
            )?;
        }
        "renameTarget" => {
            references::targets(db, table, owner()?, text(args, "old")?, text(args, "new")?)?;
        }
        "forget" => {
            db.execute("DELETE FROM icon_records WHERE url=?", [text(args, "url")?])?;
        }
        "icon" => {
            let rows = rows::query(db, "icon_records", "url", &args["url"])?;
            if !rows.is_empty() || args["put"] == true {
                touch(db, text(args, "url")?)?
            }
            return Ok(Value::Array(rows));
        }
        _ => return Err(Error::InvalidQuery),
    }
    Ok(json!({"affected":db.total_changes()-before,"profiles":changes}))
}
