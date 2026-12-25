use crate::{commands, recovery::Replacements, rows};
use base64::{engine::general_purpose::STANDARD, Engine};
use rusqlite::{params, Connection, Error, Result, TransactionBehavior};
use serde_json::{json, Value};
use std::{collections::HashMap, path::Path};

pub struct Draft {
    token: i64,
    owner: i64,
    revision: String,
    data: Value,
}

fn directory(db: &Connection, table: &str) -> Result<Value> {
    let mut labels = vec![];
    let mut sources = vec![];
    for row in rows::query(db, table, "", &Value::Null)? {
        let label = row["label"].as_str().ok_or(Error::InvalidQuery)?;
        labels.push(label.to_owned());
        if row["url"].as_str().is_some_and(|s| !s.is_empty()) {
            sources.push(json!([
                row["url"],
                row["ageSecretKey"].as_str().unwrap_or_default(),
                label
            ]));
        }
    }
    Ok(json!({"labels":labels,"sources":sources}))
}

fn seed(db: &Connection) -> Result<i64> {
    db.query_row("SELECT 1 + (random() & 4503599627370495)", [], |r| r.get(0))
}

pub fn preview(db: &Connection, args: &Value, pending: &mut Option<Draft>) -> Result<Value> {
    *pending = None;
    let owner = args["id"].as_i64().ok_or(Error::InvalidQuery)?;
    if !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM profiles WHERE id=? AND type='custom')",
        [owner],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(Error::InvalidQuery);
    }
    let revision = commands::revision(db)?;
    let bytes = STANDARD
        .decode(args["data"].as_str().ok_or(Error::InvalidQuery)?)
        .map_err(|_| Error::InvalidQuery)?;
    let proxies = rows::query(db, "custom_proxies", "", &Value::Null)?
        .into_iter()
        .map(|mut row| row["definition"].take())
        .collect::<Vec<_>>();
    let groups = db
        .prepare("SELECT DISTINCT name FROM proxy_groups WHERE profile_id!=?")?
        .query_map([owner], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>>>()?;
    let mut request = args["capabilities"].clone();
    if !request.is_object() {
        return Err(Error::InvalidQuery);
    }
    request["profiles"] = directory(db, "profiles")?;
    request["ruleProviders"] = directory(db, "clash_providers")?;
    request["proxies"] = Value::Array(proxies);
    request["groupNames"] = json!(groups);
    let Some(result) = funclash_profile::profile::plan_import(&bytes, &request.to_string()) else {
        return Ok(Value::Null);
    };
    let data: Value = serde_json::from_str(&result).map_err(|_| Error::InvalidQuery)?;
    if data["invalidRule"].is_string() {
        return Ok(data);
    }
    let groups = data["groups"].as_array().ok_or(Error::InvalidQuery)?;
    if !funclash_profile::profile::acyclic(groups, &data["dialers"]) {
        return Ok(Value::Null);
    }
    for group in groups {
        if !matches!(
            group["type"].as_str(),
            Some("select" | "url-test" | "fallback" | "load-balance" | "relay")
        ) {
            return Ok(json!({"invalidGroup":group["name"]}));
        }
    }
    let token = seed(db)?;
    *pending = Some(Draft {
        token,
        owner,
        revision,
        data,
    });
    Ok(json!({"token":token}))
}

impl Draft {
    pub fn accepts(&self, args: &Value) -> bool {
        args["token"] == self.token && args["id"] == self.owner
    }

    pub fn commit(mut self, db: &mut Connection) -> Result<Value> {
        let owner = self.owner;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if commands::revision(&tx)? != self.revision {
            return Err(Error::InvalidQuery);
        }
        let mut sequence = seed(&tx)?;
        let mut next = || {
            sequence += 1;
            sequence
        };
        let mut files = Replacements::begin(&tx)?;
        let mut jobs = vec![];
        let now = tx.query_row("SELECT unixepoch()", [], |row| row.get::<_, i64>(0))?;
        for (kind, table) in [
            ("proxyProviders", "profiles"),
            ("ruleProviders", "clash_providers"),
        ] {
            for source in self.data[kind].as_array().ok_or(Error::InvalidQuery)? {
                let id = next();
                let remote = source["url"] != "";
                if remote {
                    let url = url::Url::parse(source["url"].as_str().ok_or(Error::InvalidQuery)?)
                        .map_err(|_| Error::InvalidQuery)?;
                    if !crate::dav::http(&url) {
                        return Err(Error::InvalidQuery);
                    }
                }
                let proxy = table == "profiles";
                let mut item = json!({"id":id,"label":source["label"],"url":source["url"]});
                if proxy {
                    item["type"] = json!(if remote { "url" } else { "file" });
                    item["extendType"] = json!("standard");
                    item["ageSecretKey"] = source["ageSecretKey"].clone();
                    item["autoUpdateDurationMillis"] = json!(86400000);
                    item["autoUpdate"] = json!(remote);
                    item["selectedMap"] = json!({});
                    item["unfoldSet"] = json!([]);
                    if !remote {
                        item["lastUpdateDate"] = json!(now);
                    }
                } else {
                    item["behavior"] = json!("classical");
                    item["format"] = json!("yaml");
                }
                rows::put(&tx, table, &[item], false, None, true)?;
                if !remote {
                    let home = Path::new(tx.path().ok_or(Error::InvalidQuery)?)
                        .parent()
                        .ok_or(Error::InvalidQuery)?;
                    let name = if proxy {
                        format!("profiles/{id}.yaml")
                    } else {
                        format!(
                            "providers/rules/{}",
                            funclash_profile::digest(format!("{id}@").as_bytes())
                        )
                    };
                    files
                        .add_content(
                            home,
                            &name,
                            source["content"].as_str().ok_or(Error::InvalidQuery)?,
                        )
                        .map_err(|_| Error::InvalidQuery)?;
                }
                if remote || !proxy {
                    jobs.push(json!({"id":id,"label":source["label"],"kind":if proxy {"subscription"} else if remote {"downloadRule"} else {"compileRule"}}));
                }
            }
        }
        let proxies = self.data["proxies"]
            .as_array()
            .ok_or(Error::InvalidQuery)?
            .iter()
            .map(|def| json!({"id":next(),"definition":def,"emptyOptions":[]}))
            .collect::<Vec<_>>();
        rows::put(&tx, "custom_proxies", &proxies, false, None, true)?;
        for (key, table) in [("groups", "proxy_groups"), ("rules", "rules")] {
            let items = self.data[key].as_array_mut().ok_or(Error::InvalidQuery)?;
            for item in items.iter_mut() {
                item["id"] = json!(next());
                if key == "rules" {
                    for flag in ["noResolve", "src"] {
                        if item[flag].is_null() {
                            item[flag] = Value::Bool(false);
                        }
                    }
                }
            }
            rows::replace(&tx, table, items, Some(owner))?;
        }
        let ids = rows::query(&tx, "custom_proxies", "", &Value::Null)?
            .into_iter()
            .map(|row| {
                Ok((
                    row["definition"]["name"]
                        .as_str()
                        .ok_or(Error::InvalidQuery)?
                        .to_owned(),
                    row["id"].clone(),
                ))
            })
            .collect::<Result<HashMap<_, _>>>()?;
        let mut dialers = vec![];
        for (name, target) in self.data["dialers"]
            .as_object()
            .ok_or(Error::InvalidQuery)?
        {
            let id = ids.get(name).ok_or(Error::InvalidQuery)?;
            dialers.push(json!({"proxyId":id,"target":target}));
        }
        rows::replace(&tx, "proxy_dialers", &dialers, Some(owner))?;
        if tx.execute(
            "UPDATE profiles SET overrides=?,last_update_date=? WHERE id=? AND type='custom'",
            params![self.data["overrides"].to_string(), now, owner],
        )? != 1
        {
            return Err(Error::InvalidQuery);
        }
        files.publish().map_err(|_| Error::InvalidQuery)?;
        tx.commit()?;
        files.commit();
        Ok(Value::Array(jobs))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;

    #[test]
    fn import_is_atomic_and_remote_sources_survive_interruption_for_retry() {
        let root = std::env::temp_dir().join(format!(
            "fc-import-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        let open = || Store::open(root.join("database.sqlite").to_str().unwrap()).unwrap();
        let store = open();
        let call = |cmd: Value| -> Value {
            serde_json::from_str(&store.request(&cmd.to_string()).unwrap()).unwrap()
        };
        call(
            json!({"op":"saveProfiles","rows":[{"id":1,"type":"custom","label":"mine","url":"","extendType":"standard","autoUpdateDurationMillis":0,"autoUpdate":false,"selectedMap":{},"unfoldSet":[]}]}),
        );
        let preview = |text: &str| {
            call(
                json!({"op":"previewCustom","id":1,"data":STANDARD.encode(text),"capabilities":{"actions":["MATCH"],"reserved":["DIRECT"],"overrides":{}}}),
            )
        };
        let commit = |token: Value| json!({"op":"importCustom","id":1,"token":token["token"]});
        assert!(preview("proxy-groups: [{name: A, type: select, proxies: [A]}]").is_null());
        let content = r#"proxies: [{name: p, type: ss, server: a}]
proxy-providers: {sub: {type: http, url: https://example.org/sub}}
proxy-groups: [{name: g, type: select, proxies: [p], use: [sub]}]
rules: ["MATCH,g"]"#;
        let stale = commit(preview(content));
        let token = commit(preview(content));
        assert!(store.request(&stale.to_string()).is_err());
        call(json!({"op":"saveScripts","rows":[{"id":4,"label":"new","lastUpdateTime":5}]}));
        assert!(store.request(&token.to_string()).is_err());
        let sql = |sql: &str| store.0.lock().unwrap().execute_batch(sql).unwrap();
        sql("CREATE TRIGGER fail_import BEFORE INSERT ON rules BEGIN SELECT RAISE(ABORT,'failed'); END;");
        assert!(store
            .request(&commit(preview(content)).to_string())
            .is_err());
        assert_eq!(
            call(json!({"op":"listProfiles"})).as_array().unwrap().len(),
            1
        );
        assert_eq!(call(json!({"op":"listProxyGroups"})), json!([]));
        sql("DROP TRIGGER fail_import");
        let request = commit(preview(content));
        let result = call(request.clone());
        assert_eq!(result["result"][0]["kind"], "subscription");
        assert!(store.request(&request.to_string()).is_err());
        assert_eq!(call(commit(preview(content)))["result"], json!([]));
        assert_eq!(
            call(json!({"op":"listCustomProxies"}))
                .as_array()
                .unwrap()
                .len(),
            1
        );
        drop(store);
        let reopened = open();
        let profiles: Value =
            serde_json::from_str(&reopened.request(r#"{"op":"listProfiles"}"#).unwrap()).unwrap();
        let sub = &profiles[1];
        assert_eq!(sub["label"], "sub");
        assert_eq!(sub["autoUpdate"], true);
        assert!(sub["lastUpdateDate"].is_null());
        drop(reopened);
        std::fs::remove_dir_all(root).unwrap();
    }
}
