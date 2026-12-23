use crate::archive::{invalid, path, valid_id};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    fs::{self, File},
    io::{self, Write},
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

fn next_id() -> u64 {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let base = millis.saturating_sub(1704067200000) << 12;
    let prev = COUNTER
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
            Some(base.max(v + 1))
        })
        .unwrap();
    let value = base.max(prev + 1);
    ((value >> 12) << 22) | (2 << 12) | (value & 4095)
}

fn rules(items: &Value, owner: Option<u64>, out: &mut Vec<Value>) -> HashMap<String, u64> {
    let mut ids = HashMap::new();
    for item in items.as_array().into_iter().flatten() {
        let Some(id) = item["id"].as_str() else {
            continue;
        };
        let mut rule =
            funclash_profile::profile::stored_rule(item["value"].as_str().unwrap_or_default());
        rule["id"] = json!(*ids.entry(id.to_string()).or_insert_with(next_id));
        rule["profileId"] = json!(owner);
        out.push(rule);
    }
    ids
}

fn output(root: &Path, name: &str) -> io::Result<File> {
    let dest = root.join(name);
    let parent = dest.parent().ok_or_else(invalid)?;
    fs::create_dir_all(parent)?;
    if !parent.canonicalize()?.starts_with(root.canonicalize()?) {
        return Err(invalid());
    }
    File::create_new(dest)
}

pub fn migrate(input: &Value) -> io::Result<Value> {
    let source = path(input, "source")?;
    let target = path(input, "target")?;
    let mut config = input["config"].clone();
    if !config.is_object() {
        return Err(invalid());
    }
    if config["vpnProps"].is_object() {
        if config["accessControl"].is_object() {
            config["accessControl"]["enable"] = config["isAccessControl"].clone();
            config["vpnProps"]["accessControl"] = config["accessControl"].clone();
        }
        config["vpnProps"]["accessControlProps"] = config["vpnProps"]["accessControl"].clone();
    }
    config["davProps"] = config["dav"].clone();
    config["proxiesStyleProps"] = config["proxiesStyle"].clone();
    let mut settings = config["appSetting"].clone();
    if !settings.is_null() && !settings.is_object() {
        return Err(invalid());
    }
    settings["restoreStrategy"] = settings["recoveryStrategy"].clone();
    config["appSettingProps"] = settings;
    let scripts = if config["scripts"]
        .as_array()
        .is_some_and(|list| !list.is_empty())
    {
        &config["scripts"]
    } else {
        &config["scriptProps"]["scripts"]
    };
    let mut script_ids = HashMap::new();
    let mut saved = vec![];
    for script in scripts.as_array().into_iter().flatten() {
        let (Some(id), Some(label), Some(content)) = (
            script["id"].as_str(),
            script["label"].as_str(),
            script["content"].as_str(),
        ) else {
            continue;
        };
        let new = next_id();
        if script_ids.insert(id.to_string(), new).is_some() {
            return Err(invalid());
        }
        output(target, &format!("scripts/{new}.js"))?.write_all(content.as_bytes())?;
        saved.push(json!({"id":new,"label":label}));
    }
    let mut all_rules = Vec::new();
    let global = rules(&config["rules"], None, &mut all_rules);
    let mut disabled = Vec::new();
    let mut profiles = Vec::new();
    let mut ids = HashMap::new();
    for item in config["profiles"].as_array().into_iter().flatten() {
        let Some(id) = item["id"].as_str() else {
            continue;
        };
        if !valid_id(id) {
            return Err(invalid());
        }
        let new = next_id();
        if ids.insert(id.to_string(), new).is_some() {
            return Err(invalid());
        }
        let mut profile = item.clone();
        profile["id"] = new.into();
        let ext = &item["overwrite"];
        if ext.is_object() {
            let standard = &ext["standardOverwrite"];
            let local = rules(&standard["addedRules"], Some(new), &mut all_rules);
            for key in standard["disabledRuleIds"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                if let Some(rule) = local.get(key).or_else(|| global.get(key)) {
                    disabled.push(json!({"profileId":new,"ruleId":rule}));
                }
            }
            if ext["scriptOverwrite"].is_object() {
                profile["scriptId"] = json!(ext["scriptOverwrite"]["scriptId"]
                    .as_str()
                    .and_then(|s| script_ids.get(s)));
            }
            profile["extendType"] = if ext["type"] == "script" {
                "script"
            } else {
                "standard"
            }
            .into();
        }
        profile["type"] = if item["url"].as_str().is_some_and(|url| !url.is_empty()) {
            "url"
        } else {
            "file"
        }
        .into();
        let file = source.join(format!("profiles/{id}.yaml"));
        if file.try_exists()? {
            if !fs::symlink_metadata(&file)?.is_file()
                || !file.canonicalize()?.starts_with(source.canonicalize()?)
            {
                return Err(invalid());
            }
            io::copy(
                &mut File::open(file)?,
                &mut output(target, &format!("profiles/{new}.yaml"))?,
            )?;
        }
        profiles.push(profile);
    }
    config["currentProfileId"] =
        json!(config["currentProfileId"].as_str().and_then(|s| ids.get(s)));
    Ok(
        json!({"config":config,"profiles":profiles,"scripts":saved,"rules":all_rules,"disabledRules":disabled}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ids_do_not_cross_profile_rule_and_script_scopes() {
        let input = json!({"source":"unused","target":"unused","config":{"profiles":[{"id":"same","overwrite":{"standardOverwrite":{"addedRules":[{"id":"same","value":"DOMAIN,a,DIRECT"}],"disabledRuleIds":["same"]}}}],"rules":[{"id":"same","value":"MATCH,DIRECT"}],"currentProfileId":"same"}});
        let result = migrate(&input).unwrap();
        assert_eq!(
            result["profiles"][0]["id"],
            result["config"]["currentProfileId"]
        );
        assert_ne!(result["rules"][0]["id"], result["rules"][1]["id"]);
        assert_eq!(
            result["rules"][1]["id"],
            result["disabledRules"][0]["ruleId"]
        );
        let input = json!({"source":"unused","target":"unused","config":{"profiles":[{"id":"../../another"}]}});
        assert!(migrate(&input).is_err());
    }
}
