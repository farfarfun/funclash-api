use crate::subscriptions;
use rusqlite::{Connection, Error, OptionalExtension, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

fn strings(value: &Value) -> bool {
    value
        .as_array()
        .is_some_and(|list| list.iter().all(Value::is_string))
}

fn valid(data: &Value) -> bool {
    let Some(values) = data.as_object() else {
        return false;
    };
    let net = &data["networkProps"];
    let auth = &net["authentication"];
    let vpn = &data["vpnProps"];
    let acl = &vpn["accessControlProps"];
    let dav = &data["davProps"];
    values.len() == 6
        && values.contains_key("davProps")
        && funclash_profile::lifecycle::valid_core(&data["patchClashConfig"])
        && data["checkCertificate"].is_boolean()
        && strings(&data["excludeSSIDs"])
        && [
            "systemProxy",
            "bypassPrivateRoute",
            "autoSetSystemDns",
            "appendSystemDns",
        ]
        .iter()
        .all(|k| net[*k].is_boolean())
        && strings(&net["bypassDomain"])
        && auth["enable"].is_boolean()
        && auth["username"].is_string()
        && auth["password"].is_string()
        && [
            "enable",
            "systemProxy",
            "ipv6",
            "allowBypass",
            "dnsHijacking",
        ]
        .iter()
        .all(|k| vpn[*k].is_boolean())
        && acl["enable"].is_boolean()
        && matches!(
            acl["mode"].as_str(),
            Some("acceptSelected" | "rejectSelected")
        )
        && strings(&acl["acceptList"])
        && strings(&acl["rejectList"])
        && (dav.is_null()
            || (dav["uri"]
                .as_str()
                .and_then(|u| url::Url::parse(u).ok())
                .is_some_and(|u| crate::dav::http(&u) && u.fragment().is_none())
                && dav["user"].is_string()
                && dav["password"].is_string()
                && dav["fileName"].as_str().is_some_and(|s| {
                    !s.is_empty() && !s.contains(['/', '\\']) && s != "." && s != ".."
                })))
}

fn path(db: &Connection) -> Result<PathBuf> {
    let parent = Path::new(db.path().ok_or(Error::InvalidQuery)?)
        .parent()
        .ok_or(Error::InvalidQuery)?;
    let path = parent.join("settings.sqlite");
    if path.is_symlink() {
        return Err(Error::InvalidQuery);
    }
    Ok(path)
}

pub fn attach(db: &Connection, settings: &Value) -> Result<()> {
    if !valid(settings) {
        return Err(Error::InvalidQuery);
    }
    let path = path(db)?;
    db.execute("ATTACH DATABASE ? AS business", [path.to_str().ok_or(Error::InvalidQuery)?])?;
    Ok(())
}

pub fn restore(db: &Connection, settings: &Value) -> Result<()> {
    db.execute_batch("PRAGMA business.secure_delete=ON;
        CREATE TABLE IF NOT EXISTS business.settings(slot INTEGER PRIMARY KEY CHECK(slot=1),data TEXT NOT NULL)")?;
    db.execute(
        "INSERT INTO business.settings(slot,data) VALUES(1,?) ON CONFLICT(slot) DO UPDATE SET data=excluded.data",
        [settings.to_string()],
    )?;
    Ok(())
}

pub fn open(db: &Connection) -> Result<Connection> {
    let private = Connection::open(path(db)?)?;
    private.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA secure_delete=ON;
        CREATE TABLE IF NOT EXISTS settings(slot INTEGER PRIMARY KEY CHECK(slot=1),data TEXT NOT NULL)")?;
    Ok(private)
}

pub fn execute(db: &Connection, args: &Value) -> Result<Value> {
    let data = &args["settings"];
    if args["op"] == "saveSettings" || args["op"] == "validateSettings" {
        if !valid(data) {
            return Err(Error::InvalidQuery);
        }
        if args["op"] == "validateSettings" {
            return Ok(Value::Bool(true));
        }
    }
    let private = open(db)?;
    match args["op"].as_str() {
        Some("saveSettings") => {
            private.execute("INSERT INTO settings(slot,data) VALUES(1,?) ON CONFLICT(slot) DO UPDATE SET data=excluded.data WHERE data!=excluded.data",[data.to_string()])?;
            Ok(Value::Bool(true))
        }
        Some("loadSettings") => {
            let saved: Option<String> = private
                .query_row("SELECT data FROM settings WHERE slot=1", [], |r| r.get(0))
                .optional()?;
            let mut value: Value = serde_json::from_str(&saved.ok_or(Error::InvalidQuery)?)
                .map_err(|_| Error::InvalidQuery)?;
            if !valid(&value) {
                return Err(Error::InvalidQuery);
            }
            value["currentProfileId"] = json!(subscriptions::active(db)?.flatten());
            Ok(value)
        }
        _ => Err(Error::InvalidQuery),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;
    use std::fs;

    fn fixture() -> Value {
        json!({
            "networkProps":{"authentication":{"enable":true,"username":"a","password":"private_marker"},"bypassDomain":[],"systemProxy":true,"autoSetSystemDns":true,"appendSystemDns":false,"bypassPrivateRoute":true},
            "vpnProps":{"enable":true,"systemProxy":true,"ipv6":true,"allowBypass":true,"dnsHijacking":true,"accessControlProps":{"enable":false,"mode":"rejectSelected","acceptList":[],"rejectList":[]}},
            "davProps":{"user":"a","password":"private_marker","fileName":"backup.zip","uri":"https://example.org/"},
            "patchClashConfig":{"mixed-port":7890,"mode":"rule","port":0,"redir-port":0,"tproxy-port":0,"socks-port":0},
            "checkCertificate":true,"excludeSSIDs":[]
        })
    }

    #[test]
    fn full_restore_commits_profiles_settings_and_files_together() {
        let home = std::env::temp_dir().join(format!("fc-restore-{}", rand::random::<u64>()));
        let stage = home.join("staging");
        fs::create_dir_all(stage.join("profiles")).unwrap();
        fs::create_dir(home.join("profiles")).unwrap();
        let file = home.join("profiles/1.yaml");
        fs::write(&file, "old").unwrap();
        let open = || Store::open(home.join("database.sqlite").to_str().unwrap()).unwrap();
        let store = open();
        let profile = json!({"id":1,"label":"old","type":"file","url":"","extendType":"standard",
            "autoUpdateDurationMillis":86400000,"autoUpdate":false,"selectedMap":{},"unfoldSet":[]});
        let run = |req: Value| store.request(&req.to_string());
        run(json!({"op":"saveProfiles","rows":[profile]})).unwrap();
        run(json!({"op":"saveSettings","settings":fixture()})).unwrap();
        let mut restore = json!({"op":"restore","home":home,"staging":stage,"overwrite":true,
            "Profiles":[profile],"Scripts":[],"Rules":[],"DisabledRules":[],"ProxyGroups":[],
            "RuleProviders":[],"CustomProxies":[],"ProxyDialers":[],"IconSets":null,
            "active":1,"settings":fixture()});
        restore["Profiles"][0]["label"] = json!("new");
        restore["settings"]["patchClashConfig"]["mixed-port"] = json!(7891);
        let check = |expected: &str, port: i64, active: Value| {
            let db = open();
            let query = |req| serde_json::from_str::<Value>(&db.request(req).unwrap()).unwrap();
            let settings = query(r#"{"op":"loadSettings"}"#);
            assert_eq!(settings["patchClashConfig"]["mixed-port"], port);
            assert_eq!(settings["currentProfileId"], active);
            assert_eq!(query(r#"{"op":"listProfiles"}"#)[0]["label"], expected);
            assert_eq!(fs::read_to_string(&file).unwrap(), expected);
        };
        assert!(run(restore.clone()).is_err());
        check("old", 7890, Value::Null);
        fs::write(stage.join("profiles/1.yaml"), "new").unwrap();
        store.0.lock().unwrap().busy_timeout(std::time::Duration::ZERO).unwrap();
        let private = Connection::open(home.join("settings.sqlite")).unwrap();
        for lock in ["BEGIN IMMEDIATE", "BEGIN; SELECT * FROM settings"] {
            private.execute_batch(lock).unwrap();
            assert!(run(restore.clone()).is_err());
            private.execute_batch("ROLLBACK").unwrap();
            check("old", 7890, Value::Null);
        }
        restore["revision"] = serde_json::from_str(&run(json!({"op":"revision"})).unwrap()).unwrap();
        let response: Value = serde_json::from_str(&run(restore).unwrap()).unwrap();
        assert_eq!(response["result"]["active"], 1);
        check("new", 7891, json!(1));
        drop(private);
        drop(store);
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn rejects_invalid_values_and_keeps_private_settings_out_of_backups() {
        let home = std::env::temp_dir().join(format!(
            "fc-settings-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&home).unwrap();
        let open = || Store::open(home.join("database.sqlite").to_str().unwrap()).unwrap();
        let store = open();
        let settings = fixture();
        let save =
            |data: Value| store.request(&json!({"op":"saveSettings","settings":data}).to_string());
        save(settings.clone()).unwrap();
        for (key, value) in [
            ("/networkProps/systemProxy", json!("yes")),
            ("/vpnProps/enable", json!(1)),
            ("/patchClashConfig/mode", json!("bad")),
            ("/davProps/uri", json!("file:///tmp")),
            ("/davProps/fileName", json!("../bad")),
            ("/patchClashConfig/mixed-port", json!(0)),
        ] {
            let mut bad = settings.clone();
            *bad.pointer_mut(key).unwrap() = value;
            assert!(save(bad).is_err());
        }
        let snapshot = home.join("copy.sqlite");
        store.snapshot(snapshot.to_str().unwrap()).unwrap();
        drop(store);
        assert!(!String::from_utf8_lossy(&fs::read(snapshot).unwrap()).contains("private_marker"));
        let saved: Value =
            serde_json::from_str(&open().request(r#"{"op":"loadSettings"}"#).unwrap()).unwrap();
        assert_eq!(saved["patchClashConfig"], settings["patchClashConfig"]);
        assert_eq!(saved["davProps"], settings["davProps"]);
        fs::remove_dir_all(home).unwrap();
    }
}
