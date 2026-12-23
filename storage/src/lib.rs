mod archive;
pub use archive::archive;
use rusqlite::Connection;
use std::sync::Mutex;

mod commands;
mod dav;
pub use dav::DavRequest;
mod legacy;
mod migration;
mod recovery;
mod references;
mod rows;
mod subscriptions;

pub struct Store(Mutex<Connection>);

impl Store {
    pub fn open(path: &str) -> Result<Self, String> {
        let mut db = Connection::open(path).map_err(|_| "cannot open profile database")?;
        migration::migrate(&mut db).map_err(|_| "cannot upgrade profile database")?;
        Ok(Self(Mutex::new(db)))
    }

    pub fn request(&self, request: &str) -> Result<String, String> {
        let input: serde_json::Value =
            serde_json::from_str(request).map_err(|_| "invalid storage request")?;
        let mut db = self.0.lock().map_err(|_| "profile database unavailable")?;
        let result = if let Some(command) = input.get("write") {
            let tx = db
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(|_| "profile database busy")?;
            if let Some(expected) = command["revision"].as_str() {
                if commands::revision(&tx).map_err(|_| "cannot check local data")? != expected {
                    return Err("local data changed".into());
                }
            }
            let result = commands::write(&tx, command).map_err(|_| "cannot save local data")?;
            let mut files = recovery::Replacements::default();
            if matches!(command["op"].as_str(), Some("restore" | "import")) {
                files
                    .apply(command)
                    .map_err(|_| "cannot install backup files")?;
            }
            if command["op"] == "saveSubscription" && !command["staged"].is_null() {
                files
                    .install_subscription(command)
                    .map_err(|_| "cannot install subscription")?;
            }
            tx.commit().map_err(|_| "cannot commit local data")?;
            files.commit();
            result
        } else {
            commands::read(&db, &input).map_err(|_| "cannot read local data")?
        };
        Ok(result.to_string())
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
    fn atomic_changes_reject_stale_revisions_and_arbitrary_sql() {
        let store = Store::open(":memory:").unwrap();
        let revision = call(&store, json!({"op":"revision"}));
        let row = json!({"id":1,"label":"x","lastUpdateTime":123});
        call(
            &store,
            json!({"write":{"op":"save","table":"scripts","rows":[row]}}),
        );
        let stale =
            json!({"write":{"op":"remove","revision":revision,"table":"scripts","ids":[1]}});
        assert!(store.request(&stale.to_string()).is_err());
        let invalid = json!({"write":{"op":"replace","table":"scripts","rows":[{"id":2}]}});
        assert!(store.request(&invalid.to_string()).is_err());
        assert!(store
            .request(r#"{"op":"query","table":"scripts;DELETE FROM scripts"}"#)
            .is_err());
        assert_eq!(
            call(&store, json!({"op":"query","table":"scripts"}))[0]["label"],
            "x"
        );
    }

    #[test]
    fn provider_edits_follow_the_committed_label_and_roll_back_together() {
        let store = Store::open(":memory:").unwrap();
        let profile = json!({"id":1,"type":"custom","label":"custom","url":"","extendType":"standard","autoUpdateDurationMillis":0,"autoUpdate":false,"selectedMap":{},"unfoldSet":[]});
        call(
            &store,
            json!({"write":{"op":"save","table":"profiles","rows":[profile]}}),
        );
        let rule = json!({"id":2,"profileId":1,"ruleAction":"RULE_SET","ruleProvider":"ads","ruleTarget":"REJECT","noResolve":false,"src":false});
        call(
            &store,
            json!({"write":{"op":"save","table":"rules","rows":[rule]}}),
        );
        let edit = |name: &str, url: Value| {
            json!({"write":{"op":"save","table":"clash_providers",
            "followReferences":true,"rows":[{"id":3,"label":name,"url":url}]}})
        };
        let current =
            || call(&store, json!({"op":"query","table":"rules"}))[0]["ruleProvider"].clone();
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
        call(
            &store,
            json!({"write":{"op":"save","table":"profiles","rows":[profile]}}),
        );
        let group = json!({"id":22,"name":"one","profileId":1,"type":"select","proxies":["a"],"default-selected":"a","hidden":true});
        call(
            &store,
            json!({"write":{"op":"save","table":"proxy_groups","rows":[group]}}),
        );
        call(
            &store,
            json!({"write":{"op":"save","table":"custom_proxies","rows":[{"id":3,"definition":{"name":"a"}}]}}),
        );
        call(
            &store,
            json!({"write":{"op":"save","table":"custom_proxies","followReferences":true,"rows":[{"id":3,"definition":{"name":"b"}}]}}),
        );
        let groups = call(&store, json!({"op":"query","table":"proxy_groups"}));
        assert_eq!(groups[0]["default-selected"], "b");
        assert_eq!(groups[0]["hidden"], true);
        assert_eq!(
            call(&store, json!({"op":"query","table":"profiles"}))[0]["selectedMap"],
            json!({"one":"b","two":"a"})
        );
    }
}
