use serde_json::{json, Value};

const RESOURCES: &[(&str, &str)] = &[
    ("Profiles", "profiles"),
    ("Scripts", "scripts"),
    ("DisabledRules", "disabled_rules"),
    ("Rules", "rules"),
    ("ProxyGroups", "proxy_groups"),
    ("RuleProviders", "clash_providers"),
    ("CustomProxies", "custom_proxies"),
    ("ProxyDialers", "proxy_dialers"),
    ("IconSets", "icon_sets"),
    ("IconHistory", "icon_records"),
];

pub struct Command {
    pub action: &'static str,
    pub table: &'static str,
    topic: &'static str,
}

impl Command {
    pub fn resolve(input: &mut Value) -> Option<Self> {
        if ["table", "write", "followReferences", "rename"]
            .iter()
            .any(|key| input.get(key).is_some())
        {
            return None;
        }
        let name = input["op"].as_str()?;
        let (action, topic) = match name {
            "previewCustom" | "importCustom" => ("custom", "*"),
            "webDavSummary" | "webDavStart" | "webDavPlan" | "webDavSave" | "webDavResult" => {
                ("webdav", "")
            }
            "validateSettings" | "loadSettings" | "saveSettings" => ("settings", ""),
            "revision" => ("revision", ""),
            "preview" => ("preview", ""),
            "beginRefresh" | "endRefresh" | "stageRollback" | "commitRefresh"
            | "commitRollback" => ("refresh", "Profiles"),
            "readSubscriptionPolicy" => ("readSubscriptionPolicy", ""),
            "editSubscriptionPolicy" => ("editSubscriptionPolicy", "*"),
            "draftFile" => ("draftFile", ""),
            "draftSubscription" => ("draftSubscription", ""),
            "activateSubscription" => ("activateSubscription", "CurrentProfile"),
            "deleteSubscription" => ("deleteSubscription", "*"),
            "resumeSubscriptions" => ("resumeSubscriptions", "CurrentProfile"),
            "saveSubscription" => ("saveSubscription", "Profiles"),
            "confirmSelection" => ("confirmSelection", "Profiles"),
            "import" => ("import", "Profiles"),
            "restore" => ("restore", "*"),
            "renameReferences" => ("renameReferences", "*"),
            "orderRule" => ("order", "Rules"),
            "enableRule" => ("enable", "DisabledRules"),
            "clearDialer" => ("clearDialer", "ProxyDialers"),
            "forgetIcon" => ("forget", "IconHistory"),
            "recordIcon" => ("icon", "IconHistory"),
            "providerFiles" => ("providerFiles", "RuleProviders"),
            "groupNames" => ("names", "ProxyGroups"),
            "providerUsers" => ("using", "Profiles"),
            _ => {
                let (topic, _) = RESOURCES.iter().find(|(key, _)| {
                    name.strip_suffix(*key).is_some_and(|prefix| {
                        prefix.bytes().all(|c| c.is_ascii_lowercase()) || prefix == "renameTarget"
                    })
                })?;
                let action = match name.strip_suffix(*topic)? {
                    "list" => "query",
                    "ids" => "ids",
                    "count" => "count",
                    "targets" => "targets",
                    "save" => "save",
                    "edit" => "edit",
                    "replace" => "replace",
                    "remove" => "remove",
                    "renameTarget" => "renameTarget",
                    _ => return None,
                };
                (action, *topic)
            }
        };
        let table = RESOURCES
            .iter()
            .find(|(t, _)| *t == topic)
            .map_or("", |(_, s)| *s);
        if action == "restore" {
            let map = input.as_object_mut()?;
            for &(key, table) in RESOURCES {
                if table == "icon_records" {
                    continue;
                }
                let value = map.remove(key)?;
                map.insert(table.into(), value);
            }
        }
        Some(Self {
            action,
            topic,
            table,
        })
    }

    pub fn query(&self) -> bool {
        matches!(
            self.action,
            "revision"
                | "readSubscriptionPolicy"
                | "preview"
                | "draftFile"
                | "draftSubscription"
                | "query"
                | "ids"
                | "count"
                | "targets"
                | "providerFiles"
                | "names"
                | "using"
        )
    }

    pub fn response(&self, result: Value) -> Value {
        let changes = match (self.topic, self.action) {
            ("*", _) | (_, "saveSubscription") => vec!["*"],
            (_, "import") if result.get("active").is_some() => vec!["Profiles", "CurrentProfile"],
            _ if result.get("profiles").is_some_and(|v| !v.is_null()) => vec!["*"],
            ("Profiles", "remove" | "replace") => vec![
                "Profiles",
                "Rules",
                "DisabledRules",
                "ProxyGroups",
                "ProxyDialers",
            ],
            ("Rules" | "DisabledRules", _) => vec!["Rules", "DisabledRules"],
            ("CustomProxies", "remove" | "replace") => vec!["CustomProxies", "ProxyDialers"],
            _ => vec![self.topic],
        };
        json!({"changes":changes,"result":result})
    }
}
