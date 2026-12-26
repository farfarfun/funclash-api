use crate::{references, rows};
use funclash_profile::updates::INTERVAL_MINUTES;
use rusqlite::{params, Connection, Error, Result};
use serde_json::{json, Value};
use url::Url;

fn address(raw: &str) -> Result<Url> {
    let url = Url::parse(raw).map_err(|_| Error::InvalidQuery)?;
    if raw.len() > 8192
        || !matches!(url.scheme(), "http" | "https")
        || !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(Error::InvalidQuery);
    }
    Ok(url)
}

pub fn draft(db: &Connection, input: &Value) -> Result<Value> {
    let data = &input["data"];
    let label = data["label"].as_str().ok_or(Error::InvalidQuery)?.trim();
    if label.len() > 256 {
        return Err(Error::InvalidQuery);
    }
    let mut profile;
    let download;
    let mut previous = Value::Null;
    match input["method"].as_str() {
        Some("panel.importSubscription") => {
            let raw = data["url"].as_str().ok_or(Error::InvalidQuery)?;
            let url = address(raw)?;
            let id: i64 =
                db.query_row("SELECT 1 + (random() & 4503599627370495)", [], |r| r.get(0))?;
            let name = if label.is_empty() {
                url.host_str().ok_or(Error::InvalidQuery)?
            } else {
                label
            };
            profile = json!({"id":id,"type":"url","label":name,"url":raw,"extendType":"standard",
                "autoUpdateDurationMillis":86400000,"autoUpdate":true,"selectedMap":{},"unfoldSet":[]});
            download = true;
        }
        Some("panel.editSubscription") => {
            let key = data["id"].as_str().ok_or(Error::InvalidQuery)?;
            let id = key.parse::<i64>().map_err(|_| Error::InvalidQuery)?;
            previous = rows::query(db, "profiles", "id", &json!(id))?
                .pop()
                .ok_or(Error::InvalidQuery)?;
            let old = previous["url"].as_str().ok_or(Error::InvalidQuery)?;
            let site = previous["airportUrl"].as_str().unwrap_or_default();
            let expected = &data["expected"];
            let minutes = previous["autoUpdateDurationMillis"]
                .as_i64()
                .ok_or(Error::InvalidQuery)?
                / 60000;
            if previous["type"] != "url"
                || id.to_string() != key
                || label.is_empty()
                || expected["label"] != previous["label"]
                || expected["autoUpdate"] != previous["autoUpdate"]
                || expected["intervalMinutes"] != minutes
                || expected["airportUrl"] != if site == old { "" } else { site }
                || expected["updated"].as_i64().map(|ms| ms / 1000)
                    != previous["lastUpdateDate"].as_i64()
            {
                return Err(Error::InvalidQuery);
            }
            let source = data["url"].as_str().unwrap_or(old);
            let url = address(source)?;
            let settings = &data["settings"];
            download = old != source;
            profile = previous.clone();
            profile["url"] = json!(source);
            profile["label"] = json!(label);
            apply_settings(&mut profile, settings, url)?;
            if !download && site == old && settings["airportUrl"] == "" {
                profile["airportUrl"] = json!(site);
            }
        }
        _ => return Err(Error::InvalidQuery),
    }
    let mut result = json!({"previous":previous,"profile":profile,"download":download});
    if download && !previous.is_null() {
        let id = profile["id"].as_i64().ok_or(Error::InvalidQuery)?;
        result["fileRevision"] = match data["expected"].get("fileRevision") {
            Some(revision) if revision.is_string() => revision.clone(),
            Some(_) => return Err(Error::InvalidQuery),
            None => draft_file(db, id, false)?["revision"].take(),
        };
    }
    Ok(result)
}

pub fn apply_settings(profile: &mut Value, settings: &Value, url: Url) -> Result<()> {
    let site = settings["airportUrl"].as_str().ok_or(Error::InvalidQuery)?;
    if site.len() > 2048 || (!site.is_empty() && address(site)? == url) {
        return Err(Error::InvalidQuery);
    }
    let interval = settings["intervalMinutes"]
        .as_i64()
        .filter(|n| INTERVAL_MINUTES.contains(n))
        .ok_or(Error::InvalidQuery)?;
    let auto = settings["autoUpdate"]
        .as_bool()
        .ok_or(Error::InvalidQuery)?;
    profile["airportUrl"] = json!(site);
    profile["autoUpdateDurationMillis"] = json!(interval * 60000);
    profile["autoUpdate"] = json!(auto);
    Ok(())
}

pub fn draft_file(db: &Connection, id: i64, text: bool) -> Result<Value> {
    let home = std::path::Path::new(db.path().ok_or(Error::InvalidQuery)?)
        .parent().ok_or(Error::InvalidQuery)?;
    let path = home.join(format!("profiles/{id}.yaml"));
    let data = match std::fs::symlink_metadata(&path) {
        Ok(meta) if meta.is_file() => std::fs::read(path).map_err(|_| Error::InvalidQuery)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(json!({"revision":"missing","text":""})),
        _ => return Err(Error::InvalidQuery),
    };
    let revision = funclash_profile::digest(&data);
    let content = if text { std::str::from_utf8(&data).map_err(|_| Error::InvalidQuery)? } else { "" };
    Ok(json!({"revision":revision,"text":content}))
}

pub fn commit(db: &Connection, input: &Value) -> Result<Value> {
    let profile = &input["profile"];
    let previous = &input["previous"];
    let id = profile["id"].as_i64().ok_or(Error::InvalidQuery)?;
    let label = profile["label"].as_str().ok_or(Error::InvalidQuery)?;
    let url = profile["url"].as_str().ok_or(Error::InvalidQuery)?;
    if profile["type"] == "url"
        && profile["autoUpdateDurationMillis"] != previous["autoUpdateDurationMillis"]
    {
        let millis = profile["autoUpdateDurationMillis"].as_i64().ok_or(Error::InvalidQuery)?;
        if millis % 60000 != 0 || !INTERVAL_MINUTES.contains(&(millis / 60000)) {
            return Err(Error::InvalidQuery);
        }
    }
    let current = rows::query(db, "profiles", "id", &json!(id))?
        .pop()
        .unwrap_or_default();
    if &current != previous
        || db.query_row(
            "SELECT EXISTS(SELECT 1 FROM profiles WHERE id<>? AND ((url=? AND url<>'') OR label=?))",
            params![id, url, label],
            |r| r.get::<_, bool>(0),
        )?
    {
        return Err(Error::InvalidQuery);
    }
    if !previous.is_null() && profile["label"] != previous["label"] {
        references::rename(
            db,
            &json!({"kind":"providers","old":previous["label"],"new":label}),
        )?;
    }
    rows::put(
        db,
        "profiles",
        std::slice::from_ref(profile),
        false,
        None,
        previous.is_null(),
    )?;
    Ok(
        json!({"id":id,"profiles":[],"reload":!previous.is_null() && previous["url"] != profile["url"]}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;

    #[test]
    fn hidden_subscription_address_stays_private_on_edit() {
        let store = Store::open(":memory:").unwrap();
        let db = store.0.lock().unwrap();
        let url = "https://example.org/secret";
        let mut first = draft(&db, &json!({"method":"panel.importSubscription",
            "data":{"label":"one","url":url}})).unwrap();
        first["profile"]["airportUrl"] = json!(url);
        commit(&db, &first).unwrap();
        let id = first["profile"]["id"].to_string();
        let mut request = json!({"method":"panel.editSubscription","data":{"id":id,"label":"two",
            "settings":{"airportUrl":"","autoUpdate":true,"intervalMinutes":525601},
            "expected":{"label":"one","airportUrl":"","autoUpdate":true,"intervalMinutes":1440,"fileRevision":"1"}}});
        let edit = draft(&db, &request).unwrap();
        assert_eq!(edit["profile"]["airportUrl"], url);
        request["data"]["url"] = json!("https://example.org/new");
        assert_eq!(draft(&db, &request).unwrap()["profile"]["airportUrl"], "");
        request["data"]["expected"]["airportUrl"] = json!("https://example.org");
        assert!(draft(&db, &request).is_err());
        commit(&db, &edit).unwrap();
    }

    #[test]
    fn stale_edit_and_duplicate_import_leave_the_original_untouched() {
        let store = Store::open(":memory:").unwrap();
        let db = store.0.lock().unwrap();
        let import = |url: &str| {
            draft(
                &db,
                &json!({"method":"panel.importSubscription","data":{"label":"one","url":url}}),
            )
        };
        for url in ["file:///tmp/profile", "https://user:pw@example.org", "bad"] {
            assert!(import(url).is_err());
        }
        let first = import("https://example.org/sub").unwrap();
        commit(&db, &first).unwrap();
        assert!(commit(&db, &import("https://example.org/sub").unwrap()).is_err());
        let id = first["profile"]["id"].to_string();
        let request = json!({"method":"panel.editSubscription","data":{"id":id,"label":"two",
            "settings":{"airportUrl":"","autoUpdate":false,"intervalMinutes":15},
            "expected":{"label":"one","airportUrl":"","autoUpdate":true,"intervalMinutes":1440}}});
        let edit = draft(&db, &request).unwrap();
        commit(&db, &edit).unwrap();
        assert!(commit(&db, &edit).is_err());
        assert!(draft(&db, &request).is_err());
        assert_eq!(
            rows::query(&db, "profiles", "", &Value::Null).unwrap()[0]["label"],
            "two"
        );
    }
}

pub fn active(db: &Connection) -> Result<Option<Option<i64>>> {
    use rusqlite::OptionalExtension;
    db.query_row(
        "SELECT active FROM subscription_state WHERE slot=1",
        [],
        |row| row.get(0),
    )
    .optional()
}

pub fn transition(db: &Connection, input: &Value) -> Result<Value> {
    let current = active(db)?;
    let fallback = input["active"].as_i64();
    let active = current.unwrap_or(fallback);
    let ids = db
        .prepare(r#"SELECT id FROM profiles ORDER BY "order" NULLS LAST,id"#)?
        .query_map([], |r| r.get::<_, i64>(0))?
        .collect::<Result<Vec<_>>>()?;
    let (next, stop) = if input["op"] == "resumeSubscriptions" {
        let selected = if input["reset"] == true {
            fallback
        } else {
            active
        };
        (
            selected.and_then(|id| {
                if ids.contains(&id) {
                    Some(id)
                } else {
                    ids.first().copied()
                }
            }),
            false,
        )
    } else {
        let id = input["id"].as_i64().ok_or(Error::InvalidQuery)?;
        let remove = input["op"] == "deleteSubscription";
        let plan = funclash_profile::updates::transition(active, ids.into_iter(), id, remove)
            .ok_or(Error::InvalidQuery)?;
        if remove {
            let profile = rows::query(db, "profiles", "id", &json!(id))?
                .pop()
                .ok_or(Error::InvalidQuery)?;
            if profile["type"] != "custom" {
                let raw = profile["label"].as_str().unwrap_or_default().trim();
                let source = profile["url"].as_str().and_then(|url| Url::parse(url).ok());
                let number = id.to_string();
                let label = if raw.is_empty() {
                    source.as_ref().and_then(Url::host_str).unwrap_or(&number)
                } else {
                    raw
                };
                let users = references::using(db, "proxy", label)?;
                if users
                    .as_array()
                    .ok_or(Error::InvalidQuery)?
                    .iter()
                    .any(|user| *user != id)
                {
                    return Err(Error::InvalidQuery);
                }
            }
            rows::remove(db, "profiles", &json!([id]))?;
            db.execute("INSERT OR IGNORE INTO pending_cleanup(id) VALUES(?)", [id])?;
        }
        (plan.active, plan.stop)
    };
    db.execute(
        "INSERT OR REPLACE INTO subscription_state(slot, active) VALUES(1,?)",
        [next],
    )?;
    Ok(json!({"active":next,"stop":stop}))
}

fn remove_files(home: &std::path::Path, id: i64) -> std::io::Result<()> {
    use std::{fs, io};
    let profiles = home.join("profiles");
    for (parent, name, folder) in [
        (profiles.clone(), format!("{id}.yaml"), false),
        (profiles.join("providers"), id.to_string(), true),
    ] {
        if !parent.try_exists()? {
            continue;
        }
        if parent.canonicalize()? != parent {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let path = parent.join(name);
        let removed = if folder {
            fs::remove_dir_all(path)
        } else {
            fs::remove_file(path)
        };
        if let Err(e) = removed {
            if e.kind() != io::ErrorKind::NotFound {
                return Err(e);
            }
        }
    }
    Ok(())
}

pub fn clean(db: &mut Connection) {
    let Some(home) = db
        .path()
        .map(std::path::Path::new)
        .filter(|p| p.file_name().is_some_and(|name| name == "database.sqlite"))
        .and_then(|p| p.parent()?.canonicalize().ok())
    else {
        return;
    };
    let Ok(tx) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return;
    };
    let pending = (|| -> Result<Vec<(i64, bool)>> {
        let mut stmt = tx.prepare(
            "SELECT q.id,p.id IS NOT NULL FROM pending_cleanup q LEFT JOIN profiles p ON p.id=q.id",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        rows.collect()
    })();
    for (id, reused) in pending.unwrap_or_default() {
        if reused || remove_files(&home, id).is_ok() {
            if tx
                .execute("DELETE FROM pending_cleanup WHERE id=?", [id])
                .is_err()
            {
                return;
            }
        }
    }
    let _ = tx.commit();
}
