mod archive;
pub use archive::archive;
use rusqlite::Connection;
use std::sync::Mutex;

mod commands;
mod contract;
mod custom;
mod dav;
pub use dav::DavRequest;
mod legacy;
mod migration;
mod panel;
mod recovery;
mod references;
mod refresh;
mod rows;
mod settings;
mod subscriptions;
mod vault;
mod webdav;

pub struct Store(
    Mutex<Connection>,
    Mutex<refresh::Refreshes>,
    Mutex<Option<custom::Draft>>,
);

impl Store {
    pub fn open(path: &str) -> Result<Self, String> {
        let mut db = Connection::open(path).map_err(|_| "cannot open profile database")?;
        migration::migrate(&mut db).map_err(|_| "cannot upgrade profile database")?;
        Ok(Self(Mutex::new(db), Mutex::default(), Mutex::default()))
    }

    pub fn request(&self, request: &str) -> Result<String, String> {
        let mut input: serde_json::Value =
            serde_json::from_str(request).map_err(|_| "invalid storage request")?;
        let operation =
            contract::Command::resolve(&mut input).ok_or("unknown storage operation")?;
        let mut db = self.0.lock().map_err(|_| "profile database unavailable")?;
        let result = if operation.action == "custom" {
            let mut draft = self.2.lock().map_err(|_| "import unavailable")?;
            if input["op"] == "previewCustom" {
                custom::preview(&db, &input, &mut draft).map_err(|_| "invalid custom profile")?
            } else {
                let plan = draft
                    .take_if(|p| p.accepts(&input))
                    .ok_or("import expired")?;
                let jobs = plan
                    .commit(&mut db)
                    .map_err(|_| "cannot commit custom profile")?;
                operation.response(jobs)
            }
        } else if operation.action == "webdav" {
            webdav::execute(&db, &input)
                .map_err(|_| "invalid or unavailable subscription backup")?
        } else if operation.action == "settings" {
            settings::execute(&db, &input)
                .map_err(|_| "invalid or unavailable business settings")?
        } else if operation.action == "refresh" {
            let result = self
                .1
                .lock()
                .map_err(|_| "history unavailable")?
                .execute(&mut db, &input)
                .map_err(|_| "subscription changed or unavailable")?;
            match input["op"].as_str() {
                Some("commitRefresh" | "commitRollback") if result.is_null() => {
                    serde_json::json!({"changes":[],"result":null})
                }
                Some("commitRefresh" | "commitRollback") => operation.response(result),
                _ => result,
            }
        } else if !operation.query() {
            let restore_settings = operation.action == "restore" && !input["settings"].is_null();
            if restore_settings {
                settings::attach(&db, &input["settings"])
                    .map_err(|_| "invalid or unavailable business settings")?;
            }
            let result = self.write(&mut db, &operation, &input);
            if restore_settings {
                db.execute_batch("DETACH DATABASE business")
                    .map_err(|_| "cannot detach business settings")?;
            }
            result?
        } else {
            commands::read(&db, &operation, &input).map_err(|_| "cannot read local data")?
        };
        Ok(result.to_string())
    }

    fn write(
        &self,
        db: &mut Connection,
        operation: &contract::Command,
        command: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let tx = db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|_| "profile database busy")?;
        if let Some(expected) = command["revision"].as_str() {
            if commands::revision(&tx).map_err(|_| "cannot check local data")? != expected {
                return Err("local data changed".into());
            }
        }
        let mut files = recovery::Replacements::default();
        if matches!(operation.action, "restore" | "import") && !command["staging"].is_null() {
            files = recovery::Replacements::begin(&tx).map_err(|_| "cannot prepare file recovery")?;
            files.apply(&tx, command).map_err(|_| "cannot install backup files")?;
        }
        let result =
            commands::write(&tx, operation, command).map_err(|_| "cannot save local data")?;
        if operation.action == "saveSubscription" && !command["staged"].is_null() {
            files = recovery::Replacements::begin(&tx).map_err(|_| "cannot prepare file recovery")?;
            if !command["previous"].is_null() && !command["fileRevision"].is_string() {
                return Ok(serde_json::json!({"changes":[],"result":null}));
            }
            files.install_subscription(command).map_err(|_| "cannot install subscription")?;
        }
        if let Some(expected) = command.get("fileRevision") {
            let id = command["profile"]["id"].as_i64().ok_or("invalid profile")?;
            let file = subscriptions::draft_file(&tx, id, false).map_err(|_| "cannot read subscription")?;
            if expected != &file["revision"] {
                return Ok(serde_json::json!({"changes":[],"result":null}));
            }
        }
        files.publish().map_err(|_| "cannot publish files")?;
        tx.commit().map_err(|_| "cannot commit local data")?;
        files.commit();
        match operation.action {
            "restore" => self.1.lock().unwrap().invalidate(None),
            "deleteSubscription" => self.1.lock().unwrap().invalidate(command["id"].as_i64()),
            "saveSubscription" if !command["staged"].is_null()
                || ["url", "ageSecretKey"].iter().any(|&key| {
                    command["previous"][key].as_str().unwrap_or_default()
                        != command["profile"][key].as_str().unwrap_or_default()
                }) => self.1.lock().unwrap().invalidate(command["profile"]["id"].as_i64()),
            _ => {}
        }
        if matches!(
            operation.action,
            "deleteSubscription" | "resumeSubscriptions" | "restore"
        ) {
            subscriptions::clean(db);
        }
        Ok(operation.response(result))
    }

    pub fn snapshot(&self, path: &str) -> Result<(), String> {
        let db = self.0.lock().map_err(|_| "profile database unavailable")?;
        db.execute("VACUUM INTO ?1", [path])
            .map_err(|_| "cannot snapshot profile database")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn call(store: &Store, request: Value) -> Value {
        serde_json::from_str(&store.request(&request.to_string()).unwrap()).unwrap()
    }

    #[test]
    fn subscription_lifecycle_checks_references_and_retries_interrupted_cleanup() {
        use std::fs;
        let root = std::env::temp_dir().join(format!(
            "fc-clean-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let profiles = root.join("profiles");
        let cache = profiles.join("providers/1");
        fs::create_dir_all(&cache).unwrap();
        let path = root.join("database.sqlite");
        let store = Store::open(path.to_str().unwrap()).unwrap();
        let profile = |id, kind, name| json!({"id":id,"type":kind,"label":name,"url":"","extendType":"standard","autoUpdateDurationMillis":0,"autoUpdate":false,"selectedMap":{},"unfoldSet":[]});
        call(
            &store,
            json!({"op":"saveProfiles","rows":[profile(1,"url","sub"),profile(2,"custom","custom"),profile(3,"file","last")]}),
        );
        call(
            &store,
            json!({"op":"saveProxyGroups","rows":[{"id":1,"profileId":2,"name":"G","type":"select","use":["sub"]}]}),
        );
        let delete = |id| json!({"op":"deleteSubscription","id":id});
        let active = call(&store, json!({"op":"activateSubscription","id":1}));
        assert_eq!(active["result"]["active"], 1);
        assert!(store.request(&delete(1).to_string()).is_err());
        assert_eq!(call(&store, delete(2))["result"]["active"], 1);
        let file = profiles.join("1.yaml");
        fs::create_dir(&file).unwrap();
        assert_eq!(
            call(&store, delete(1))["result"],
            json!({"active":3,"stop":false})
        );
        drop(store);
        fs::remove_dir(&file).unwrap();
        fs::write(&file, b"orphan").unwrap();
        let store = Store::open(path.to_str().unwrap()).unwrap();
        assert!(file.exists());
        let resume = json!({"op":"resumeSubscriptions","active":1});
        assert_eq!(call(&store, resume.clone())["result"]["active"], 3);
        assert!(!file.exists() && !cache.exists());
        assert_eq!(
            call(&store, delete(3))["result"],
            json!({"active":null,"stop":true})
        );
        store
            .0
            .lock()
            .unwrap()
            .execute("INSERT INTO pending_cleanup VALUES(1)", [])
            .unwrap();
        fs::write(&file, b"new data").unwrap();
        call(
            &store,
            json!({"op":"saveProfiles","rows":[profile(1,"url","reused")]}),
        );
        call(&store, resume);
        assert_eq!(fs::read(&file).unwrap(), b"new data");
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn overwrite_releases_removed_subscriptions_for_import_and_keeps_external_files() {
        use std::fs;
        let home = std::env::temp_dir().join(format!("fc-overwrite-{}", rand::random::<u64>()));
        let stage = home.join("staging");
        let path = home.join("database.sqlite");
        fs::create_dir_all(stage.join("profiles")).unwrap();
        fs::create_dir_all(home.join("profiles/providers/1")).unwrap();
        for id in [1, 3] {
            let name = format!("profiles/{id}.yaml");
            fs::write(stage.join(&name), "backup").unwrap();
            fs::write(home.join(name), "original").unwrap();
        }
        let profile = |id| json!({"id":id,"label":format!("item {id}"),"type":"url",
            "url":format!("https://example.org/{id}"),"extendType":"standard",
            "autoUpdateDurationMillis":86400000,"autoUpdate":true,"selectedMap":{},"unfoldSet":[]});
        let open = || Store::open(path.to_str().unwrap()).unwrap();
        let store = open();
        call(&store, json!({"op":"saveProfiles","rows":[profile(1)]}));
        let restore = |id| json!({"op":"restore","home":home,"staging":stage,"overwrite":true,
            "Profiles":[profile(id)],"Scripts":[],"Rules":[],"DisabledRules":[],"ProxyGroups":[],
            "RuleProviders":[],"CustomProxies":[],"ProxyDialers":[],"IconSets":null});
        assert!(store.request(&restore(3).to_string()).is_err());
        assert_eq!(fs::read(home.join("profiles/1.yaml")).unwrap(), b"original");
        call(&store, restore(2));
        drop(store);
        let store = open();
        assert!(!home.join("profiles/providers/1").exists());
        let plan = call(&store, json!({"op":"preview","subscriptions":true,
            "profiles":[profile(1),profile(3)],"home":home,"staging":stage}));
        assert_eq!(plan["added"], json!([1]));
        assert_eq!(plan["conflicts"], json!([2]));
        call(&store, json!({"op":"import","rows":plan["rows"],"staging":stage,"home":home}));
        assert_eq!(fs::read(home.join("profiles/1.yaml")).unwrap(), b"backup");
        assert_eq!(fs::read(home.join("profiles/3.yaml")).unwrap(), b"original");
        drop(store);
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn remote_edits_and_archives_reject_changed_files() {
        use std::fs;
        let home = std::env::temp_dir().join(format!("fc-draft-{}", std::process::id()));
        fs::create_dir_all(home.join("profiles")).unwrap();
        let store = Store::open(home.join("database.sqlite").to_str().unwrap()).unwrap();
        let profile = json!({"id":1,"type":"url","label":"sub","url":"https://old.example",
            "extendType":"standard","autoUpdateDurationMillis":86400000,"autoUpdate":false,
            "selectedMap":{},"unfoldSet":[]});
        call(&store, json!({"op":"saveProfiles","rows":[profile]}));
        let file = home.join("profiles/1.yaml");
        fs::write(&file, "first").unwrap();
        let settings = json!({"autoUpdate":false,"airportUrl":"","intervalMinutes":1440});
        let mut request = json!({"op":"draftSubscription","method":"panel.editSubscription",
            "data":{"id":"1","label":"sub","url":"https://new.example","settings":settings,"expected":settings}});
        request["data"]["expected"]["label"] = json!("sub");
        let draft = call(&store, request.clone());
        assert!(draft["fileRevision"].is_string());
        request["data"]["expected"]["fileRevision"] = draft["fileRevision"].clone();
        fs::write(&file, "external").unwrap();
        let staged = home.join("download");
        fs::write(&staged, "new").unwrap();
        let mut save = json!({"op":"saveSubscription","home":home,"staged":staged,
            "profile":draft["profile"],"previous":draft["previous"]});
        assert!(call(&store, save.clone())["result"].is_null());
        save["fileRevision"] = call(&store, request)["fileRevision"].clone();
        assert!(call(&store, save.clone())["result"].is_null());
        assert_eq!(fs::read_to_string(&file).unwrap(), "external");
        let snapshot = home.join("snapshot");
        store.snapshot(snapshot.to_str().unwrap()).unwrap();
        save["fileRevision"] = call(&store, json!({"op":"draftFile","id":1}))["revision"].clone();
        assert_eq!(call(&store, save)["result"]["reload"], true);
        let archive_path = home.join("test.zip");
        let backup = json!({"op":"write","home":home,"snapshot":snapshot,
            "archive":archive_path,"config":{"version":1}}).to_string();
        assert_ne!(archive(&backup), "null");
        assert!(!archive_path.exists());
        fs::remove_file(&snapshot).unwrap();
        store.snapshot(snapshot.to_str().unwrap()).unwrap();
        assert_eq!(archive(&backup), "null");
        drop(store);
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn atomic_changes_reject_stale_revisions_and_arbitrary_sql() {
        let store = Store::open(":memory:").unwrap();
        let revision = call(&store, json!({"op":"revision"}));
        let row = json!({"id":1,"label":"x","lastUpdateTime":123});
        call(&store, json!({"op":"saveScripts","rows":[row]}));
        let stale = json!({"op":"removeScripts","revision":revision,"ids":[1]});
        assert!(store.request(&stale.to_string()).is_err());
        let invalid = json!({"op":"replaceScripts","rows":[{"id":2}]});
        assert!(store.request(&invalid.to_string()).is_err());
        assert!(store
            .request(r#"{"op":"query","table":"scripts;DELETE FROM scripts"}"#)
            .is_err());
        assert_eq!(call(&store, json!({"op":"listScripts"}))[0]["label"], "x");
    }

    #[test]
    fn commands_own_cascades_and_reject_direct_table_access() {
        let store = Store::open(":memory:").unwrap();
        for request in [
            json!({"op":"query","table":"profiles"}),
            json!({"write":{"op":"remove","table":"profiles","ids":[]}}),
            json!({"op":"listScripts","table":"profiles"}),
            json!({"op":"listSecrets"}),
        ] {
            assert!(store.request(&request.to_string()).is_err());
        }
        let event = call(&store, json!({"op":"removeProfiles","ids":[1]}));
        assert_eq!(
            event["changes"],
            json!([
                "Profiles",
                "Rules",
                "DisabledRules",
                "ProxyGroups",
                "ProxyDialers"
            ])
        );
        let event = call(&store, json!({"op":"enableRule","owner":1,"id":1}));
        assert_eq!(event["changes"], json!(["Rules", "DisabledRules"]));
    }

    #[test]
    fn provider_edits_follow_the_committed_label_and_roll_back_together() {
        let store = Store::open(":memory:").unwrap();
        let profile = json!({"id":1,"type":"custom","label":"custom","url":"","extendType":"standard","autoUpdateDurationMillis":0,"autoUpdate":false,"selectedMap":{},"unfoldSet":[]});
        call(&store, json!({"op":"saveProfiles","rows":[profile]}));
        let rule = json!({"id":2,"profileId":1,"ruleAction":"RULE_SET","ruleProvider":"ads","ruleTarget":"REJECT","noResolve":false,"src":false});
        call(&store, json!({"op":"saveRules","rows":[rule]}));
        let edit = |name: &str, url: Value| json!({"op":"editRuleProviders","rows":[{"id":3,"label":name,"url":url}]});
        let current = || call(&store, json!({"op":"listRules"}))[0]["ruleProvider"].clone();
        call(&store, edit("ads", json!("")));
        call(&store, edit("block", json!("")));
        assert_eq!(current(), "block");
        assert!(store
            .request(&edit("bad", Value::Null).to_string())
            .is_err());
        assert_eq!(current(), "block");
        call(&store, edit("new", json!("")));
        assert_eq!(current(), "new");
    }

    #[test]
    fn renamed_nodes_update_only_explicit_members_and_related_picks() {
        let store = Store::open(":memory:").unwrap();
        let profile = json!({"id":1,"type":"custom","label":"mine","url":"","extendType":"standard","autoUpdateDurationMillis":3600000,"autoUpdate":false,"selectedMap":{"one":"a","two":"a"},"unfoldSet":[]});
        call(&store, json!({"op":"saveProfiles","rows":[profile]}));
        let group = json!({"id":22,"name":"one","profileId":1,"type":"select","proxies":["a"],"default-selected":"a","hidden":true});
        call(&store, json!({"op":"saveProxyGroups","rows":[group]}));
        call(
            &store,
            json!({"op":"saveCustomProxies","rows":[{"id":3,"definition":{"name":"a"}}]}),
        );
        call(
            &store,
            json!({"op":"editCustomProxies","rows":[{"id":3,"definition":{"name":"b"}}]}),
        );
        let groups = call(&store, json!({"op":"listProxyGroups"}));
        assert_eq!(groups[0]["default-selected"], "b");
        assert_eq!(groups[0]["hidden"], true);
        assert_eq!(
            call(&store, json!({"op":"listProfiles"}))[0]["selectedMap"],
            json!({"one":"b","two":"a"})
        );
    }
}
