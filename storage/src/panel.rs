use crate::{rows, subscriptions};
use funclash_profile::{
    panel::{dns_edit, rule_edit},
    profile::checked_rule,
};
use rusqlite::{params, Connection, Error, Result};
use serde_json::{json, Value};

fn revision(value: &Value) -> Result<u64> {
    let digest = funclash_profile::digest(value.to_string().as_bytes());
    u64::from_str_radix(&digest[..13], 16).map_err(|_| Error::InvalidQuery)
}

pub fn policy(db: &Connection, input: &Value, write: bool) -> Result<Value> {
    let args = &input["data"];
    let key = if write { &args["profileId"] } else { args };
    let key = key.as_str().ok_or(Error::InvalidQuery)?;
    let id = key.parse::<i64>().map_err(|_| Error::InvalidQuery)?;
    let profile = rows::query(db, "profiles", "id", &json!(id))?
        .pop()
        .ok_or(Error::InvalidQuery)?;
    if id.to_string() != key || profile["type"] != "url" || profile["extendType"] != "standard" {
        return Err(Error::InvalidQuery);
    }
    match (input["method"].as_str(), write) {
        (Some("panel.getDnsOverrides"), false) | (Some("panel.setDnsOverrides"), true) => {
            let mut overrides = profile["overrides"].clone();
            let mut dns = serde_json::Map::new();
            for name in overrides["dns-override-keys"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                let value = &overrides["dns"][name];
                if !value.is_null()
                    && dns_edit(&json!({"revision":0,"dns":{(name):value}}), 0).is_ok()
                {
                    dns.insert(name.into(), value.clone());
                }
            }
            let rev = revision(&json!([id, profile["lastUpdateDate"], dns]))?;
            if !write {
                return Ok(json!({"revision":rev,"dns":dns}));
            }
            let next = dns_edit(args, rev).map_err(|_| Error::InvalidQuery)?;
            let mut keys = overrides["dns-override-keys"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            keys.retain(|v| {
                !v.as_str()
                    .is_some_and(|k| dns.contains_key(k) || next.contains_key(k))
            });
            keys.extend(next.keys().cloned().map(Value::String));
            let mut fields = overrides["dns"].as_object().cloned().unwrap_or_default();
            fields.retain(|key, _| !dns.contains_key(key));
            fields.extend(next.clone());
            overrides["dns"] = Value::Object(fields);
            overrides["dns-override-keys"] = Value::Array(keys);
            db.execute(
                "UPDATE profiles SET overrides=? WHERE id=?",
                params![overrides.to_string(), id],
            )?;
        }
        (Some("panel.getAddedRules"), false) | (Some("panel.setAddedRules"), true) => {
            let previous = rows::query(db, "rules", "owner", &json!(id))?;
            let rev = revision(&json!([id, profile["lastUpdateDate"], previous]))?;
            if !write {
                let result = funclash_profile::process_request(
                    &json!({"op":"rules","action":"render","rules":previous}).to_string(),
                )
                .ok_or(Error::InvalidQuery)?;
                let rules: Value =
                    serde_json::from_str(&result).map_err(|_| Error::InvalidQuery)?;
                return Ok(json!({"revision":rev,"rules":rules}));
            }
            let lines = rule_edit(args, rev).map_err(|_| Error::InvalidQuery)?;
            let mut items = vec![];
            for line in lines {
                let mut rule = checked_rule(&line).ok_or(Error::InvalidQuery)?;
                let key = db.query_row("SELECT 1 + (random() & 4503599627370495)", [], |r| {
                    r.get::<_, i64>(0)
                })?;
                rule["id"] = json!(key);
                for flag in ["noResolve", "src"] {
                    if rule[flag].is_null() {
                        rule[flag] = Value::Bool(false);
                    }
                }
                items.push(rule);
            }
            db.execute("DELETE FROM rules WHERE profile_id=?", [id])?;
            rows::put(db, "rules", &items, true, Some(id), true)?;
        }
        _ => return Err(Error::InvalidQuery),
    }
    Ok(json!({"reload":subscriptions::active(db)?.flatten()==Some(id)}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;
    #[test]
    fn simultaneous_editors_cannot_change_other_subscriptions_or_global_rules() {
        let store = Store::open(":memory:").unwrap();
        let call = |cmd: Value| -> Value {
            serde_json::from_str(&store.request(&cmd.to_string()).unwrap()).unwrap()
        };
        let row = |id: i64| json!({"id":id,"type":"url","label":"sub","url":"https://example.org","extendType":"standard","autoUpdateDurationMillis":1,"autoUpdate":true,"selectedMap":{},"unfoldSet":[]});
        call(json!({"op":"saveProfiles","rows":[row(1),row(2)]}));
        call(
            json!({"op":"saveRules","rows":[{"id":7,"ruleAction":"MATCH","ruleTarget":"DIRECT","noResolve":false,"src":false}]}),
        );
        let read = |method: &str, id: &str| {
            call(json!({"op":"readSubscriptionPolicy","method":method,"data":id}))
        };
        let fixture: Value = serde_json::from_str(include_str!(
            "../../profile/tests/fixtures/panel-policy.json"
        ))
        .unwrap();
        let dns = read("panel.getDnsOverrides", "1");
        let mut change = json!({"op":"editSubscriptionPolicy","method":"panel.setDnsOverrides","data":{"profileId":"1","revision":dns["revision"],"dns":fixture["invalidDns"]}});
        assert!(store.request(&change.to_string()).is_err());
        change["data"]["dns"] = fixture["dns"].clone();
        assert_eq!(call(change.clone())["changes"], json!(["*"]));
        assert!(store.request(&change.to_string()).is_err());
        assert_eq!(
            read("panel.getDnsOverrides", "1")["dns"],
            change["data"]["dns"]
        );
        assert_eq!(read("panel.getDnsOverrides", "2")["dns"], json!({}));
        let rules = read("panel.getAddedRules", "1");
        assert_eq!(rules["rules"], json!([]));
        let mut edit = json!({"op":"editSubscriptionPolicy","method":"panel.setAddedRules","data":{"profileId":"1","revision":rules["revision"],"rules":fixture["invalidRules"]}});
        assert!(store.request(&edit.to_string()).is_err());
        edit["data"]["rules"] = fixture["rules"].clone();
        assert_eq!(call(edit.clone())["changes"], json!(["*"]));
        assert!(store.request(&edit.to_string()).is_err());
        assert_eq!(
            read("panel.getAddedRules", "1")["rules"],
            edit["data"]["rules"]
        );
        assert_eq!(read("panel.getAddedRules", "2")["rules"], json!([]));
        assert_eq!(call(json!({"op":"listRules"})).as_array().unwrap().len(), 2);
    }
}
