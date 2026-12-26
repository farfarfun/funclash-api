use rusqlite::{
    params_from_iter,
    types::{Value as Sql, ValueRef},
    Connection, Error, Result,
};
use serde_json::{json, Map, Value};

use funclash_profile::indexing::order;

pub(crate) const TABLES: &[&str] = &[
    "profiles",
    "scripts",
    "rules",
    "disabled_rules",
    "proxy_groups",
    "clash_providers",
    "custom_proxies",
    "proxy_dialers",
    "icon_sets",
];

fn fields(table: &str) -> Result<&'static str> {
    Ok(match table {
        "profiles" => "id type label current_group_name url airport_url age_secret_key last_update_date extend_type script_id match_target auto_update_duration_millis subscription_info auto_update selected_map unfold_set order overrides",
        "scripts" => "id label last_update_time url order",
        "rules" => "id profile_id rule_action content rule_target rule_provider sub_rule no_resolve src order",
        "disabled_rules" => "profile_id rule_id",
        "proxy_groups" => "id profile_id name type proxies use definition order",
        "clash_providers" => "id kind label url behavior format order",
        "custom_proxies" => "id definition order empty_options",
        "proxy_dialers" => "profile_id proxy_id target",
        "icon_sets" => "id name url icons last_update_time order",
        "icon_records" => "url last_accessed",
        _ => return Err(Error::InvalidQuery),
    })
}

fn key(column: &str) -> String {
    let mut words = column.split('_');
    let mut key = words.next().unwrap().to_string();
    for word in words {
        key.push_str(&word[..1].to_ascii_uppercase());
        key.push_str(&word[1..]);
    }
    key
}

fn decode(field: &str, raw: ValueRef<'_>) -> Result<Value> {
    Ok(match raw {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(n) if matches!(field, "autoUpdate" | "noResolve" | "src") => {
            (n != 0).into()
        }
        ValueRef::Integer(n) => n.into(),
        ValueRef::Text(data) => match field {
            "overrides" | "subscriptionInfo" | "definition" | "icons" => {
                serde_json::from_slice(data).unwrap_or(Value::Null)
            }
            "selectedMap" => {
                serde_json::from_slice::<std::collections::BTreeMap<String, String>>(data)
                    .map(|v| json!(v))
                    .unwrap_or_else(|_| json!({}))
            }
            "unfoldSet" | "emptyOptions" | "proxies" | "use" => {
                json!(serde_json::from_slice::<Vec<String>>(data).unwrap_or_default())
            }
            _ => std::str::from_utf8(data)
                .map_err(|_| Error::InvalidQuery)?
                .into(),
        },
        _ => return Err(Error::InvalidQuery),
    })
}

fn encode(value: &Value) -> Result<Sql> {
    Ok(match value {
        Value::Null => Sql::Null,
        Value::Bool(b) => Sql::Integer(i64::from(*b)),
        Value::Number(n) => Sql::Integer(n.as_i64().ok_or(Error::InvalidQuery)?),
        Value::String(s) => Sql::Text(s.clone()),
        _ => Sql::Text(value.to_string()),
    })
}

pub(crate) fn query(db: &Connection, table: &str, filter: &str, arg: &Value) -> Result<Vec<Value>> {
    let fields = fields(table)?.split(' ').collect::<Vec<_>>();
    let keys = fields.iter().map(|f| key(f)).collect::<Vec<_>>();
    let suffix = match (table, filter) {
        ("profiles" | "scripts" | "custom_proxies" | "proxy_groups", "id") => "WHERE id=?",
        ("clash_providers", "id") => "WHERE id=? AND kind='rule'",
        ("profiles", "custom") => "WHERE type='custom'",
        ("rules", "added") => {
            r#"WHERE (profile_id IS NULL OR profile_id=?1) AND id NOT IN (SELECT rule_id FROM disabled_rules WHERE profile_id=?1) ORDER BY profile_id IS NULL,"order" NULLS LAST,id"#
        }
        ("rules" | "proxy_groups", "owner") => {
            r#"WHERE profile_id IS ? ORDER BY "order" NULLS LAST,id"#
        }
        ("proxy_dialers" | "disabled_rules", "owner") => "WHERE profile_id=?",
        ("icon_records", "search") => {
            "WHERE instr(lower(url),lower(?))>0 ORDER BY last_accessed DESC,rowid DESC"
        }
        ("icon_records", "url") => "WHERE url=?",
        ("disabled_rules" | "proxy_dialers", "") => "",
        ("clash_providers", "") => r#"WHERE kind='rule' ORDER BY "order" NULLS LAST,id"#,
        (_, "") => r#"ORDER BY "order" NULLS LAST,id"#,
        _ => return Err(Error::InvalidQuery),
    };
    let mut stmt = db.prepare_cached(&format!(
        "SELECT \"{}\" FROM {table} {suffix}",
        fields.join("\",\"")
    ))?;
    let args = if stmt.parameter_count() == 0 {
        vec![]
    } else {
        vec![encode(arg)?]
    };
    let mut rows = stmt.query(params_from_iter(args))?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let mut data = Map::new();
        for (i, k) in keys.iter().enumerate() {
            data.insert(k.clone(), decode(k, row.get_ref(i)?)?);
        }
        if table == "proxy_groups" {
            if let Some(Value::Object(mut options)) = data.remove("definition") {
                options.append(&mut data);
                data = options;
            }
        }
        out.push(Value::Object(data));
    }
    Ok(out)
}

pub(crate) fn put(
    db: &Connection,
    table: &str,
    items: &[Value],
    rekey: bool,
    owner: Option<i64>,
    insert: bool,
) -> Result<()> {
    let fields = fields(table)?.split(' ').collect::<Vec<_>>();
    let keys = fields.iter().map(|f| key(f)).collect::<Vec<_>>();
    let updates = fields
        .iter()
        .map(|f| format!(r#""{f}"=excluded."{f}""#))
        .collect::<Vec<_>>()
        .join(",");
    let conflict = if insert {
        String::new()
    } else {
        format!("ON CONFLICT DO UPDATE SET {updates}")
    };
    let mut stmt = db.prepare_cached(&format!(
        "INSERT INTO {table}(\"{}\") VALUES({}) {conflict}",
        fields.join("\",\""),
        vec!["?"; fields.len()].join(",")
    ))?;
    for (i, item) in items.iter().enumerate() {
        let object = item.as_object().ok_or(Error::InvalidQuery)?;
        if keys[0] == "id" && !item["id"].is_i64() {
            return Err(Error::InvalidQuery);
        }
        let mut params = Vec::with_capacity(keys.len());
        for k in &keys {
            params.push(match (table, k.as_str()) {
                ("proxy_groups", "definition") => {
                    let options: Map<_, _> = object
                        .iter()
                        .filter(|(k, v)| !v.is_null() && !keys.contains(k))
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect();
                    Sql::Text(Value::Object(options).to_string())
                }
                ("clash_providers", "kind") => Sql::Text("rule".into()),
                ("profiles", "ageSecretKey" | "airportUrl") if item[k] == "" => Sql::Null,
                (_, "profileId") if owner.is_some() => Sql::Integer(owner.unwrap()),
                ("profiles", "order") if rekey => Sql::Integer(i as i64),
                ("rules" | "proxy_groups" | "custom_proxies", "order") if rekey => {
                    Sql::Text(order(i))
                }
                _ => encode(&item[k])?,
            });
        }
        stmt.execute(params_from_iter(params))?;
    }
    Ok(())
}

pub(crate) fn remove(db: &Connection, table: &str, ids: &Value) -> Result<()> {
    if !fields(table)?.starts_with("id ") {
        return Err(Error::InvalidQuery);
    }
    let mut stmt = db.prepare_cached(&format!("DELETE FROM {table} WHERE id=?"))?;
    for id in ids.as_array().ok_or(Error::InvalidQuery)? {
        stmt.execute([id.as_i64().ok_or(Error::InvalidQuery)?])?;
    }
    Ok(())
}

pub(crate) fn replace(
    db: &Connection,
    table: &str,
    items: &[Value],
    owner: Option<i64>,
) -> Result<()> {
    fields(table)?;
    if let Some(id) = owner {
        if !matches!(table, "rules" | "proxy_groups" | "proxy_dialers") {
            return Err(Error::InvalidQuery);
        }
        db.execute(&format!("DELETE FROM {table} WHERE profile_id=?"), [id])?;
    } else if matches!(table, "profiles" | "scripts" | "custom_proxies") {
        let ids: Vec<_> = items.iter().map(|row| &row["id"]).collect();
        db.execute(
            &format!("DELETE FROM {table} WHERE id NOT IN (SELECT value FROM json_each(?))"),
            [json!(ids).to_string()],
        )?;
    } else {
        db.execute(&format!("DELETE FROM {table}"), [])?;
    }
    put(db, table, items, true, owner, false)
}

pub(crate) fn restore(db: &Connection, args: &Value) -> Result<()> {
    db.execute_batch("PRAGMA defer_foreign_keys=ON")?;
    let overwrite = args["overwrite"] == true;
    for &table in TABLES {
        if table == "icon_sets" && args[table].is_null() {
            continue;
        }
        let rows = args[table].as_array().ok_or(Error::InvalidQuery)?;
        if overwrite {
            if table == "profiles" {
                let ids: Vec<_> = rows.iter().map(|row| &row["id"]).collect();
                db.execute(
                    "INSERT OR IGNORE INTO pending_cleanup(id)
                     SELECT id FROM profiles WHERE type!='custom' AND id NOT IN (SELECT value FROM json_each(?))",
                    [json!(ids).to_string()],
                )?;
            }
            replace(db, table, rows, None)?
        } else {
            put(
                db,
                table,
                rows,
                matches!(table, "rules" | "proxy_groups"),
                None,
                false,
            )?
        }
    }
    db.execute_batch("DELETE FROM rules WHERE profile_id NOT IN (SELECT id FROM profiles);
        DELETE FROM disabled_rules WHERE profile_id NOT IN (SELECT id FROM profiles) OR rule_id NOT IN (SELECT id FROM rules);
        DELETE FROM proxy_groups WHERE profile_id NOT IN (SELECT id FROM profiles);
        DELETE FROM proxy_dialers WHERE profile_id NOT IN (SELECT id FROM profiles) OR proxy_id NOT IN (SELECT id FROM custom_proxies);
        UPDATE subscription_state SET active=(SELECT id FROM profiles ORDER BY `order` NULLS LAST,id LIMIT 1)
          WHERE active IS NOT NULL AND active NOT IN (SELECT id FROM profiles);")
}
