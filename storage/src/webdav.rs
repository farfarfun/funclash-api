use crate::{commands, rows, settings, subscriptions, vault};
use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use rusqlite::{Connection, OptionalExtension};
use serde_json::{json, Value};
use std::{collections::HashSet, fs, io::Write, path::Path, time::SystemTime};

const LIMIT: usize = 2 << 20;
const PURPOSE: &[u8] = b"FunClash desktop WebDAV v1";

fn key(db: &Connection, create: bool) -> Result<vault::Key> {
    let path = Path::new(db.path().context("no database")?).with_file_name("settings.key");
    ensure!(!path.is_symlink());
    if create && !path.try_exists()? {
        let mut options = fs::OpenOptions::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.write(true).create_new(true).open(path)?;
        let key: vault::Key = rand::random();
        file.write_all(&key)?;
        file.sync_all()?;
        return Ok(key);
    }
    let meta = fs::symlink_metadata(&path)?;
    ensure!(meta.is_file() && meta.len() == 32);
    Ok(fs::read(path)?.try_into().ok().context("invalid key")?)
}

fn summary(data: &Value) -> Value {
    json!({"configured":data.is_object(),"auto":data["auto"] == true,
        "failed":data["failed"] == true,"lastSync":data["lastSync"]})
}

fn manifest(db: &Connection, phrase: &str) -> Result<Value> {
    let mut items = vec![];
    for p in rows::query(db, "profiles", "", &Value::Null)? {
        if p["type"] != "url"
            || p["extendType"] != "standard"
            || p["ageSecretKey"].as_str().is_some_and(|s| !s.is_empty())
        {
            continue;
        }
        let url = p["url"].as_str().context("missing source")?;
        let site = p["airportUrl"].as_str().filter(|s| *s != url).unwrap_or("");
        let minutes = p["autoUpdateDurationMillis"].as_u64().unwrap_or(0) / 60000;
        let minutes = if minutes == 0 { 1440 } else { minutes as i64 };
        ensure!(funclash_profile::updates::INTERVAL_MINUTES.contains(&minutes), "edit the subscription update interval");
        items.push(
            json!({"url":url,"label":p["label"],"settings":{"airportUrl":site,
            "intervalMinutes":minutes,"autoUpdate":p["autoUpdate"]}}),
        );
    }
    ensure!((1..=128).contains(&items.len()));
    let body = serde_json::to_vec(&json!({"version":2,"subscriptions":items}))?;
    ensure!(body.len() + 44 <= LIMIT);
    Ok(json!({"file":STANDARD.encode(vault::backup(phrase,body)?),"count":items.len()}))
}

fn plan(db: &Connection, phrase: &str, file: &Value, verify_only: bool) -> Result<Value> {
    let bytes = STANDARD.decode(file.as_str().context("missing file")?)?;
    ensure!(bytes.len() <= LIMIT);
    let body: Value = serde_json::from_slice(&vault::restore(phrase, bytes)?)?;
    let items = body["subscriptions"]
        .as_array()
        .context("missing sources")?;
    ensure!(body["version"] == 2 && (1..=128).contains(&items.len()));
    let mut urls = HashSet::new();
    let mut labels = HashSet::new();
    if !verify_only {
        for row in rows::query(db, "profiles", "", &Value::Null)? {
            if row["type"] == "url" {
                urls.insert(row["url"].as_str().unwrap_or("").to_owned());
            }
            labels.insert(row["label"].as_str().unwrap_or("").trim().to_owned());
        }
    }
    let mut profiles = vec![];
    for item in items {
        let source = item["url"].as_str().context("missing URL")?;
        if !urls.insert(source.to_owned()) {
            continue;
        }
        ensure!(urls.len() <= 128);
        let mut draft = subscriptions::draft(
            db,
            &json!({"method":"panel.importSubscription","data":item}),
        )?;
        let profile = &mut draft["profile"];
        ensure!(
            verify_only
                || labels.insert(
                    profile["label"]
                        .as_str()
                        .context("missing name")?
                        .to_owned()
                )
        );
        if !item["settings"].is_null() {
            subscriptions::apply_settings(profile, &item["settings"], url::Url::parse(source)?)?;
        }
        profiles.push(profile.take());
    }
    Ok(json!({"profiles":profiles,"revision":commands::revision(db)?}))
}

pub fn execute(db: &Connection, input: &Value) -> Result<Value> {
    let private = settings::open(db)?;
    private.execute_batch("CREATE TABLE IF NOT EXISTS panel_backup(slot INTEGER PRIMARY KEY CHECK(slot=1),data BLOB NOT NULL)")?;
    let stored: Option<Vec<u8>> = private
        .query_row("SELECT data FROM panel_backup WHERE slot=1", [], |r| {
            r.get(0)
        })
        .optional()?;
    let mut data = match stored {
        None => Value::Null,
        Some(bytes) => serde_json::from_slice(&vault::decrypt(&key(db, false)?, PURPOSE, bytes)?)?,
    };
    let method = input["method"].as_str().unwrap_or("");
    let args = &input["data"];
    let configure = method == "panel.setWebDav";
    match input["op"].as_str() {
        Some("webDavSummary") => return Ok(summary(&data)),
        Some("webDavStart" | "webDavPlan") => {
            let (uri, user, password, phrase) =
                vault::credentials(if configure { args } else { &data })?;
            if input["op"] == "webDavPlan" {
                return plan(db, phrase, &input["file"], configure);
            }
            let mut result = if method == "panel.backupSubscriptions" {
                manifest(db, phrase)?
            } else {
                json!({})
            };
            result["uri"] = json!(uri.as_str());
            result["user"] = json!(user);
            result["password"] = json!(password);
            return Ok(result);
        }
        Some("webDavSave") if configure => {
            if args.is_null() {
                private.execute("DELETE FROM panel_backup", [])?;
                return Ok(summary(&Value::Null));
            }
            let (uri, user, password, phrase) = vault::credentials(args)?;
            data = json!({"uri":uri.as_str(),"user":user,"password":password,"passphrase":phrase,"auto":false});
        }
        Some("webDavSave")
            if method == "panel.setWebDavAuto" && data.is_object() && args.is_boolean() =>
        {
            data["auto"] = args.clone()
        }
        Some("webDavResult") if data.is_object() && args.is_boolean() => {
            data["failed"] = json!(args == false);
            if args == true {
                data["lastSync"] = json!(SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)?
                    .as_millis());
            }
        }
        _ => bail!("invalid command"),
    }
    let bytes = vault::seal(&key(db, true)?, PURPOSE, serde_json::to_vec(&data)?)?;
    private.execute("INSERT OR REPLACE INTO panel_backup VALUES(1,?)", [bytes])?;
    Ok(summary(&data))
}

#[test]
fn private_settings_and_additive_restore() {
    let home = std::env::temp_dir().join(format!("fc-dav-{}", rand::random::<u64>()));
    fs::create_dir(&home).unwrap();
    let store = crate::Store::open(home.join("database.sqlite").to_str().unwrap()).unwrap();
    let db = store.0.lock().unwrap();
    let mut save = json!({"op":"webDavSave","method":"panel.setWebDav","data":{"uri":"http://example.com","user":"me","password":"private-marker","passphrase":"another secret"}});
    assert!(execute(&db, &save).is_err());
    save["data"]["uri"] = json!("https://example.com");
    let summary = execute(&db, &save).unwrap();
    assert_eq!(summary["configured"], true);
    assert!(!summary.to_string().contains("private-marker"));
    assert!(
        !String::from_utf8_lossy(&fs::read(home.join("settings.sqlite")).unwrap())
            .contains("private-marker")
    );
    let mut draft=subscriptions::draft(&db,&json!({"method":"panel.importSubscription","data":{"label":"one","url":"https://example.org/sub"}})).unwrap();
    for minutes in [0_i64, 10_000_000_000] {
        draft["profile"]["autoUpdateDurationMillis"] = json!(minutes * 60000);
        assert!(subscriptions::commit(&db, &draft).is_err());
    }
    draft["profile"]["autoUpdateDurationMillis"] = json!(9_999_999_999_i64 * 60000);
    subscriptions::commit(&db, &draft).unwrap();
    let backup = execute(
        &db,
        &json!({"op":"webDavStart","method":"panel.backupSubscriptions"}),
    )
    .unwrap();
    let plan =
        json!({"op":"webDavPlan","method":"panel.restoreSubscriptions","file":backup["file"]});
    assert_eq!(execute(&db, &plan).unwrap()["profiles"], json!([]));
    db.execute("DELETE FROM profiles", []).unwrap();
    let restored = execute(&db, &plan).unwrap();
    let rows = &restored["profiles"];
    assert_eq!(rows[0]["label"], "one");
    assert_eq!(rows[0]["autoUpdateDurationMillis"], 9_999_999_999_i64 * 60000);
    drop(db);
    let import = |profiles: Value| -> Value {
        let args = json!({"op":"import","fromWebDav":true,"rows":profiles});
        serde_json::from_str(&store.request(&args.to_string()).unwrap()).unwrap()
    };
    let first = import(rows.clone());
    assert_eq!(first["result"]["active"], rows[0]["id"]);
    assert_eq!(first["changes"], json!(["Profiles", "CurrentProfile"]));
    let mut other = rows.clone();
    other[0]["id"] = json!(99);
    other[0]["label"] = json!("another");
    other[0]["url"] = json!("https://example.org/other");
    assert_eq!(import(other)["changes"], json!(["Profiles"]));
    drop(store);
    let store = crate::Store::open(home.join("database.sqlite").to_str().unwrap()).unwrap();
    assert_eq!(
        subscriptions::active(&store.0.lock().unwrap())
            .unwrap()
            .flatten(),
        rows[0]["id"].as_i64()
    );
    drop(store);
    fs::remove_dir_all(home).unwrap();
}
