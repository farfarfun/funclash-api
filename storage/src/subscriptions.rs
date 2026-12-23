use crate::{references, rows};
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
                || expected["airportUrl"] != previous["airportUrl"].as_str().unwrap_or_default()
                || expected["updated"].as_i64().map(|ms| ms / 1000)
                    != previous["lastUpdateDate"].as_i64()
            {
                return Err(Error::InvalidQuery);
            }
            let source = data["url"].as_str().unwrap_or(old);
            let url = address(source)?;
            let settings = &data["settings"];
            let site = settings["airportUrl"].as_str().ok_or(Error::InvalidQuery)?;
            if site.len() > 2048 || (!site.is_empty() && address(site)? == url) {
                return Err(Error::InvalidQuery);
            }
            let interval = settings["intervalMinutes"]
                .as_i64()
                .filter(|n| (1..=525600).contains(n))
                .ok_or(Error::InvalidQuery)?;
            let auto = settings["autoUpdate"]
                .as_bool()
                .ok_or(Error::InvalidQuery)?;
            download = old != source;
            profile = previous.clone();
            profile["url"] = json!(source);
            profile["label"] = json!(label);
            profile["airportUrl"] = json!(site);
            profile["autoUpdateDurationMillis"] = json!(interval * 60000);
            profile["autoUpdate"] = json!(auto);
        }
        _ => return Err(Error::InvalidQuery),
    }
    Ok(json!({"previous":previous,"profile":profile,"download":download}))
}

pub fn commit(db: &Connection, input: &Value) -> Result<Value> {
    let profile = &input["profile"];
    let previous = &input["previous"];
    let id = profile["id"].as_i64().ok_or(Error::InvalidQuery)?;
    let label = profile["label"].as_str().ok_or(Error::InvalidQuery)?;
    let url = profile["url"].as_str().ok_or(Error::InvalidQuery)?;
    let current = rows::query(db, "profiles", "id", &json!(id))?
        .pop()
        .unwrap_or_default();
    if &current != previous
        || db.query_row(
            "SELECT EXISTS(SELECT 1 FROM profiles WHERE id<>? AND (url=? OR label=?))",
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
