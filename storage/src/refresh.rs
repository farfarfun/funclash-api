use crate::{recovery::Replacements, rows};
use rusqlite::{params, Connection, Error, Result, TransactionBehavior};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, VecDeque},
    fs::{self, File},
    io::{Read, Write},
    path::Path,
};

const MAX_SNAPSHOT: u64 = 2 << 20;
const HISTORY: usize = 8;

#[derive(Default)]
pub struct Refreshes {
    sequence: u64,
    pending: HashMap<i64, (u64, Value)>,
    validators: HashMap<i64, (Value, String)>,
    history: VecDeque<Snapshot>,
}

struct Snapshot {
    id: i64,
    revision: Value,
    bytes: Vec<u8>,
    updated: Value,
    quota: Value,
}

fn revision(row: &Value, file: &Path) -> Result<Value> {
    let stamp = match fs::symlink_metadata(file) {
        Ok(meta) if meta.is_file() => {
            let modified = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .ok_or(Error::InvalidQuery)?;
            json!([meta.len(), modified.as_secs(), modified.subsec_nanos()])
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Value::Null,
        _ => return Err(Error::InvalidQuery),
    };
    Ok(json!([
        row["url"],
        row["ageSecretKey"],
        row["lastUpdateDate"],
        stamp
    ]))
}

fn snapshot(path: &Path) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    match File::open(path) {
        Ok(file) => {
            file.take(MAX_SNAPSHOT + 1)
                .read_to_end(&mut bytes)
                .map_err(|_| Error::InvalidQuery)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        _ => return Err(Error::InvalidQuery),
    }
    if bytes.len() as u64 > MAX_SNAPSHOT {
        bytes.clear();
    }
    Ok(bytes)
}

fn identical(file: &Path, staged: &Path, length: u64, snapshot_bytes: &[u8]) -> Result<bool> {
    if length <= MAX_SNAPSHOT {
        return Ok(length == snapshot_bytes.len() as u64 && snapshot(staged)? == snapshot_bytes);
    }
    if !snapshot_bytes.is_empty() || !file.try_exists().map_err(|_| Error::InvalidQuery)? {
        return Ok(false);
    }
    let mut original = File::open(file).map_err(|_| Error::InvalidQuery)?;
    if original.metadata().map_err(|_| Error::InvalidQuery)?.len() != length {
        return Ok(false);
    }
    let mut candidate = File::open(staged).map_err(|_| Error::InvalidQuery)?;
    let (mut a, mut b) = ([0; 16384], [0; 16384]);
    let mut left = length;
    while left > 0 {
        let n = left.min(a.len() as u64) as usize;
        original.read_exact(&mut a[..n]).map_err(|_| Error::InvalidQuery)?;
        candidate.read_exact(&mut b[..n]).map_err(|_| Error::InvalidQuery)?;
        if a[..n] != b[..n] {
            return Ok(false);
        }
        left -= n as u64;
    }
    Ok(true)
}

impl Refreshes {
    pub fn invalidate(&mut self, id: Option<i64>) {
        self.validators
            .retain(|key, _| id.is_some_and(|id| id != *key));
        self.pending
            .retain(|key, _| id.is_some_and(|id| id != *key));
        self.history
            .retain(|item| id.is_some_and(|id| id != item.id));
    }

    pub fn execute(&mut self, db: &mut Connection, args: &Value) -> Result<Value> {
        let id = args["id"].as_i64().ok_or(Error::InvalidQuery)?;
        let op = args["op"].as_str().ok_or(Error::InvalidQuery)?;
        let ticket = args["ticket"].as_u64();
        let matches = self
            .pending
            .get(&id)
            .is_some_and(|(token, _)| Some(*token) == ticket);
        if op == "endRefresh" {
            if matches {
                self.pending.remove(&id);
            }
            return Ok(Value::Null);
        }
        if op == "commitRefresh" && !matches {
            return Ok(Value::Null);
        }
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut row = rows::query(&tx, "profiles", "id", &json!(id))?
            .pop()
            .ok_or(Error::InvalidQuery)?;
        if row["type"] != "url" {
            return Err(Error::InvalidQuery);
        }
        let home = Path::new(tx.path().ok_or(Error::InvalidQuery)?)
            .parent()
            .ok_or(Error::InvalidQuery)?
            .to_owned();
        let file = home.join(format!("profiles/{id}.yaml"));
        let current = revision(&row, &file)?;
        if op == "beginRefresh" {
            if row["url"] != args["url"]
                || row["ageSecretKey"].as_str().unwrap_or_default() != args["key"]
            {
                return Err(Error::InvalidQuery);
            }
            self.sequence = self.sequence.wrapping_add(1).max(1);
            let tag = self
                .validators
                .get(&id)
                .filter(|(rev, _)| *rev == current)
                .map(|(_, tag)| tag.as_str());
            self.pending.insert(id, (self.sequence, current));
            return Ok(if args["conditional"] == true {
                json!({"ticket":self.sequence,"etag":tag})
            } else {
                json!(self.sequence)
            });
        }
        let rollback = matches!(op, "stageRollback" | "commitRollback");
        let cached = !rollback && args["notModified"] == true;
        let staged = if cached {
            if self
                .validators
                .get(&id)
                .is_none_or(|(rev, tag)| *rev != current || args["etag"] != *tag)
            {
                return Ok(Value::Null);
            }
            file.as_path()
        } else {
            crate::archive::path(args, "staged").map_err(|_| Error::InvalidQuery)?
        };
        let (updated, quota, bytes) = if rollback {
            let old = self
                .history
                .iter()
                .find(|s| s.id == id && s.revision == current)
                .ok_or(Error::InvalidQuery)?;
            if self.pending.contains_key(&id) || row["lastUpdateDate"] != args["expected"] {
                return Err(Error::InvalidQuery);
            }
            if op == "stageRollback" {
                let mut file = File::create_new(staged).map_err(|_| Error::InvalidQuery)?;
                file.write_all(&old.bytes)
                    .and_then(|_| file.sync_all())
                    .map_err(|_| Error::InvalidQuery)?;
                return Ok(Value::Null);
            }
            if snapshot(staged)? != old.bytes {
                return Err(Error::InvalidQuery);
            }
            (old.updated.clone(), old.quota.clone(), vec![])
        } else {
            if self.pending.get(&id).map(|r| &r.1) != Some(&current) {
                return Ok(Value::Null);
            }
            let now = args["updated"].as_i64().ok_or(Error::InvalidQuery)?;
            let previous = row["lastUpdateDate"].as_i64().unwrap_or_default();
            let updated = now.max(previous.saturating_add(1));
            let mut quota = args["quota"].clone();
            if cached && quota.is_null() {
                quota = row["subscriptionInfo"].clone();
            } else {
                funclash_profile::updates::observe_quota(
                    &mut quota,
                    &row["subscriptionInfo"],
                    previous.max(0) as u64,
                    updated.max(0) as u64,
                );
            }
            (
                json!(updated),
                quota,
                if cached { vec![] } else { snapshot(&file)? },
            )
        };
        let length = fs::metadata(staged).map_err(|_| Error::InvalidQuery)?.len();
        if length == 0 {
            return Err(Error::InvalidQuery);
        }
        let unchanged = cached || (!rollback && identical(&file, staged, length, &bytes)?);
        tx.execute(
            "UPDATE profiles SET last_update_date=?,subscription_info=? WHERE id=?",
            params![
                updated.as_i64(),
                quota.as_object().map(|_| quota.to_string()),
                id
            ],
        )?;
        let mut files = Replacements::default();
        if !unchanged {
            files = Replacements::begin(&tx)?;
            files
                .install_subscription(
                    &json!({"profile":{"id":id},"home":home,"staged":staged,"previous":true}),
                )
                .map_err(|_| Error::InvalidQuery)?;
        }
        files.publish().map_err(|_| Error::InvalidQuery)?;
        let old_updated = row["lastUpdateDate"].take();
        let old_quota = row["subscriptionInfo"].take();
        row["lastUpdateDate"] = updated;
        row["subscriptionInfo"] = quota;
        let saved = revision(&row, &file)?;
        let active = super::subscriptions::active(&tx)?.unwrap_or_else(|| args["active"].as_i64());
        let apply =
            funclash_profile::updates::apply(id, active, !unchanged && args["apply"] == true);
        tx.commit()?;
        files.commit();
        if unchanged {
            self.validators.remove(&id);
            self.pending.remove(&id);
            if let Some(snapshot) = self
                .history
                .iter_mut()
                .find(|s| s.id == id && s.revision == current)
            {
                snapshot.revision = saved.clone();
            }
        } else {
            self.invalidate(Some(id));
        }
        if let Some(tag) = args["etag"].as_str().filter(|v| {
            if rollback {
                return false;
            }
            let body = v.strip_prefix("W/").unwrap_or(v);
            v.len() <= 1024
                && body.len() >= 2
                && body.starts_with('"')
                && body.ends_with('"')
                && body.bytes().all(|c| c.is_ascii_graphic())
                && !body[1..body.len() - 1].contains('"')
        }) {
            if self.validators.len() >= 128 {
                self.validators.clear();
            }
            self.validators.insert(id, (saved.clone(), tag.to_owned()));
        }
        if !unchanged && !bytes.is_empty() {
            if self.history.len() >= HISTORY {
                self.history.pop_front();
            }
            self.history.push_back(Snapshot {
                id,
                revision: saved,
                bytes,
                updated: old_updated,
                quota: old_quota,
            });
        }
        let history: Vec<_> = self.history.iter().map(|s| s.id).collect();
        Ok(json!({"profile":row,"apply":apply,"history":history}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;

    #[test]
    fn stale_refresh_and_failed_commits_preserve_the_file_and_rollback() {
        let root = std::env::temp_dir().join(format!(
            "fc-refresh-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = root.join("profiles/4.yaml");
        let temp = root.join("temp");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "old").unwrap();
        fs::write(&temp, "new").unwrap();
        let store = Store::open(root.join("database.sqlite").to_str().unwrap()).unwrap();
        let call = |v: Value| -> Value {
            serde_json::from_str(&store.request(&v.to_string()).unwrap()).unwrap()
        };
        call(
            json!({"op":"saveProfiles","rows":[{"id":4,"type":"url","label":"x","url":"https://x","extendType":"standard","autoUpdateDurationMillis":0,"autoUpdate":true,"selectedMap":{},"unfoldSet":[]}]}),
        );
        let begin = json!({"op":"beginRefresh","id":4,"url":"https://x","key":""});
        let mut refresh = json!({"op":"commitRefresh","id":4,"staged":temp,"updated":123,"ticket":call(begin.clone()),"active":4,"apply":true});
        refresh["quota"] = json!({"upload":50,"download":150,"total":1000,"expire":90000});
        let ticket = call(begin);
        assert_eq!(call(refresh.clone())["changes"], json!([]));
        refresh["ticket"] = ticket;
        let sql = |sql: &str| store.0.lock().unwrap().execute_batch(sql).unwrap();
        sql("CREATE TABLE fail_on_commit(id INTEGER REFERENCES profiles(id) DEFERRABLE INITIALLY DEFERRED);
            CREATE TRIGGER fail_refresh AFTER UPDATE ON profiles BEGIN INSERT INTO fail_on_commit VALUES(999); END;");
        assert!(store.request(&refresh.to_string()).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"old");
        assert!(call(json!({"op":"listProfiles"}))[0]["lastUpdateDate"].is_null());
        sql("DROP TRIGGER fail_refresh");
        fs::rename(&temp, root.join("missing")).unwrap();
        assert!(store.request(&refresh.to_string()).is_err());
        fs::rename(root.join("missing"), &temp).unwrap();
        refresh["etag"] = json!("\"cache-v1\"");
        let saved = call(refresh);
        assert_eq!(saved["result"]["apply"], "reload");
        assert_eq!(
            saved["result"]["profile"]["subscriptionInfo"]["sample"]["at"],
            123
        );
        assert_eq!(fs::read(&path).unwrap(), b"new");
        let identical = call(json!({"op":"commitRefresh","id":4,"ticket":call(json!({
            "op":"beginRefresh","id":4,"url":"https://x","key":""})),
            "staged":temp,"updated":124,"etag":"\"cache-v1\"","apply":true,
            "quota":saved["result"]["profile"]["subscriptionInfo"]}));
        assert_eq!(identical["result"]["apply"], "skip");
        fs::remove_file(&temp).unwrap();
        let start =
            json!({"op":"beginRefresh","id":4,"url":"https://x","key":"","conditional":true});
        let cache = call(start.clone());
        assert_eq!(cache["etag"], "\"cache-v1\"");
        let unchanged = call(json!({"op":"commitRefresh","id":4,"ticket":cache["ticket"],
            "etag":cache["etag"],"notModified":true, "updated":125,"apply":true}));
        assert_eq!(unchanged["result"]["apply"], "skip");
        assert_eq!(
            unchanged["result"]["profile"]["subscriptionInfo"],
            identical["result"]["profile"]["subscriptionInfo"]
        );
        assert_eq!(fs::read(&path).unwrap(), b"new");
        let mut rollback =
            json!({"op":"stageRollback","id":4,"staged":temp,"expected":125,"apply":true});
        call(rollback.clone());
        assert_eq!(fs::read(&temp).unwrap(), b"old");
        rollback["op"] = json!("commitRollback");
        fs::write(&temp, "tampered").unwrap();
        assert!(store.request(&rollback.to_string()).is_err());
        fs::write(&temp, "old").unwrap();
        let result = call(rollback.clone());
        assert!(result["result"]["profile"]["lastUpdateDate"].is_null());
        assert_eq!(fs::read(&path).unwrap(), b"old");
        assert!(store.request(&rollback.to_string()).is_err());
        assert!(call(start.clone())["etag"].is_null());
        fs::write(&temp, vec![b'x'; MAX_SNAPSHOT as usize + 1]).unwrap();
        for (time, apply) in [(126, "reload"), (127, "skip")] {
            let result = call(json!({"op":"commitRefresh","id":4,"staged":temp,"updated":time,
                "ticket":call(start.clone())["ticket"],"active":4,"apply":true}));
            assert_eq!(result["result"]["apply"], apply);
            assert_eq!(result["result"]["history"], json!([4]));
        }
        let previous = call(json!({"op":"listProfiles"}))[0].clone();
        let mut edited = previous.clone();
        edited["label"] = json!("renamed");
        call(json!({"op":"saveSubscription","profile":edited,"previous":previous}));
        fs::remove_file(&temp).unwrap();
        call(json!({"op":"stageRollback","id":4,"staged":temp,"expected":127}));
        assert_eq!(fs::read(&temp).unwrap(), b"old");
        let draft = call(json!({"op":"draftFile","id":4,"text":false}));
        fs::write(&path, "external").unwrap();
        let previous = call(json!({"op":"listProfiles"}))[0].clone();
        let result = call(json!({"op":"saveSubscription","profile":previous,"previous":previous,
            "home":root,"staged":temp,"fileRevision":draft["revision"]}));
        assert!(result["result"].is_null());
        assert_eq!(fs::read(&path).unwrap(), b"external");
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }
}
