use serde_json::{json, Value};

pub const PANEL_VERSION: u8 = 2;

pub(crate) fn plan(input: &Value) -> Option<Value> {
    Some(match input["action"].as_str()? {
        "hello" => {
            if !input["protocol"].is_number() {
                json!("malformed")
            } else if input["protocol"] != PANEL_VERSION {
                json!("protocolMismatch")
            } else if input["authenticated"] != true {
                json!("badToken")
            } else {
                Value::Null
            }
        }
        "mode" => match input["mode"].as_str()? {
            "global" | "direct" | "rule" => input["mode"].clone(),
            _ => Value::Null,
        },
        "bridge" => {
            if input["upgrade"] != true {
                json!(400)
            } else if input["pending"].as_u64()? >= 8 {
                json!(503)
            } else if !input["origin"].is_null() && input["origin"] != input["host"] {
                json!(403)
            } else {
                Value::Null
            }
        }
        "add" => {
            let remote = input["local"] != true;
            let replacing = input["existingLocal"] != true && remote && input["restored"] != true;
            if (input["existingLocal"] == true && remote)
                || (input["busy"] == true && (!replacing || input["same"] == true))
            {
                json!("keep")
            } else if replacing {
                json!("verify")
            } else {
                json!("replace")
            }
        }
        "session" => {
            let online = input["online"] == true;
            let stop = online
                || input["local"] == true
                || input["mismatch"] == true
                || matches!(
                    input["refusal"].as_str(),
                    Some("badToken" | "protocolMismatch")
                );
            let attempt = input["attempt"].as_u64()?.min(5);
            json!({
                "owner":online && input["owner"] == true,
                "attempt":if online {0} else if stop {attempt} else {(attempt+1).min(5)},
                "retry":(!stop).then_some(1u64 << attempt),
                "save":online && input["local"] != true && input["restored"] != true,
                "restoreFocus":online && input["restored"] == true
            })
        }
        _ => return None,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PanelPermission {
    OwnerRead,
    OwnerWrite,
    Read,
    Write,
}

fn shared(method: &str) -> Option<PanelPermission> {
    use PanelPermission::*;
    Some(match method {
        "panel.getDnsOverrides"
        | "panel.getAddedRules"
        | "panel.activity"
        | "panel.delays"
        | "panel.getStartTime"
        | "getProxies"
        | "getTraffic"
        | "getTotalTraffic"
        | "getTrafficSnapshot" => Read,
        "panel.setWebDav"
        | "panel.setWebDavAuto"
        | "panel.backupSubscriptions"
        | "panel.restoreSubscriptions"
        | "panel.setAddedRules"
        | "panel.setDnsOverrides"
        | "panel.activateProfile"
        | "panel.selectProxy"
        | "panel.setRunning"
        | "panel.applyProfile"
        | "panel.getSubscriptionRevision"
        | "panel.editSubscription"
        | "panel.importSubscription"
        | "panel.updateSubscription"
        | "panel.rollbackSubscription"
        | "panel.deleteSubscription"
        | "panel.setMode"
        | "panel.restartCore" => Write,
        _ => return None,
    })
}

pub fn permission(method: &str) -> Option<PanelPermission> {
    use PanelPermission::*;
    Some(match method {
        "panel.audit" | "panel.devices" | "panel.trafficReport" => OwnerRead,
        "panel.pair" | "panel.revoke" | "panel.trafficSettings" => OwnerWrite,
        "panel.getProviders" => Read,
        "panel.updateProvider" => Write,
        _ => return shared(method),
    })
}

pub fn desktop_allows(method: &str) -> bool {
    method == "panel.retryTunAuthorization" || shared(method).is_some()
}

pub fn accepts_target(method: &str, id: &str, active: Option<&str>, profiles: &[String]) -> bool {
    match method {
        "panel.selectProxy" => Some(id) == active,
        "panel.activateProfile" => profiles.iter().any(|profile| profile == id),
        _ => false,
    }
}

pub fn dns_edit(
    args: &Value,
    revision: u64,
) -> Result<&serde_json::Map<String, Value>, &'static str> {
    if args["revision"].as_u64() != Some(revision) {
        return Err("stale DNS settings");
    }
    let dns = args["dns"].as_object().ok_or("invalid DNS settings")?;
    if args["dns"].to_string().len() > 128 << 10 {
        return Err("DNS settings too large");
    }
    for (key, value) in dns {
        let valid = match key.as_str() {
            "enable" | "ipv6" => value.is_boolean(),
            "enhanced-mode" => matches!(
                value.as_str(),
                Some("fake-ip" | "redir-host" | "normal" | "hosts")
            ),
            "fake-ip-filter-mode" => {
                matches!(value.as_str(), Some("blacklist" | "whitelist" | "rule"))
            }
            "fake-ip-filter"
            | "default-nameserver"
            | "nameserver"
            | "proxy-server-nameserver"
            | "direct-nameserver" => value
                .as_array()
                .is_some_and(|items| items.iter().all(Value::is_string)),
            _ => false,
        };
        if !valid {
            return Err("invalid DNS override");
        }
    }
    Ok(dns)
}

pub fn rule_edit(args: &Value, revision: u64) -> Result<Vec<String>, &'static str> {
    if args["revision"].as_u64() != Some(revision) {
        return Err("stale rules");
    }
    let rules = args["rules"].as_array().ok_or("invalid rule")?;
    if rules.len() > 1024 {
        return Err("too many added rules");
    }
    let mut bytes = 0;
    rules
        .iter()
        .map(|value| {
            let line = value.as_str().ok_or("invalid rule")?;
            bytes += line.len();
            if bytes > 128 << 10 || line.trim().is_empty() || line.contains(['\n', '\r']) {
                return Err("invalid rule");
            }
            Ok(line.to_owned())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_share_only_the_common_commands() {
        assert!(desktop_allows("panel.retryTunAuthorization"));
        assert!(permission("panel.retryTunAuthorization").is_none());
        for name in [
            "getTrafficSnapshot",
            "panel.selectProxy",
            "panel.applyProfile",
            "panel.setMode",
            "panel.importSubscription",
            "panel.activity",
            "panel.setWebDav",
            "panel.restoreSubscriptions",
        ] {
            assert!(desktop_allows(name) && permission(name).is_some());
        }
        for name in [
            "getConfig",
            "validateConfig",
            "decryptConfig",
            "panel.nextProfileId",
            "probe",
            "compileRuleSet",
            "dumpRuleSet",
            "sideLoadExternalProvider",
            "updateGeoData",
            "clearEffect",
            "getExternalProvider",
            "getExternalProviders",
            "getConnections",
            "readPathAsBytes",
            "safeDeletePath",
            "writeConfig",
        ] {
            assert!(!desktop_allows(name) && permission(name).is_none());
        }
        for name in ["panel.devices", "panel.pair", "panel.revoke"] {
            assert!(!desktop_allows(name) && permission(name).is_some());
        }
        for name in [
            "panel.shutdown",
            "shutdown",
            "resetTraffic",
            "changeProxy",
            "setupConfig",
            "crash",
        ] {
            assert!(!desktop_allows(name) && permission(name).is_none());
        }
    }

    #[test]
    fn active_and_available_profiles_are_distinct_and_ids_are_exact() {
        let ids = [
            "369053277628665856".to_owned(),
            "369053277628665857".to_owned(),
        ];
        let active = Some(ids[0].as_str());
        assert!(accepts_target(
            "panel.activateProfile",
            &ids[1],
            active,
            &ids
        ));
        assert!(!accepts_target("panel.selectProxy", &ids[1], active, &ids));
        assert!(accepts_target("panel.selectProxy", &ids[0], active, &ids));
        assert!(!accepts_target(
            "panel.activateProfile",
            "missing",
            active,
            &ids
        ));
        assert!(!accepts_target("panel.selectProxy", "", None, &ids));
    }
}

#[cfg(test)]
mod session_tests {
    use super::*;

    #[test]
    fn denied_or_replaced_sessions_never_retry_or_retain_authority() {
        let mut input = json!({"action":"session","owner":true,"attempt":0,"online":false});
        for expected in [1, 2, 4, 8, 16, 32, 32] {
            let result = plan(&input).unwrap();
            assert_eq!(result["retry"], expected);
            assert_eq!(result["owner"], false);
            input["attempt"] = result["attempt"].clone();
        }
        for reason in ["protocolMismatch", "badToken"] {
            input["refusal"] = reason.into();
            assert!(plan(&input).unwrap()["retry"].is_null());
        }
        input["refusal"] = Value::Null;
        input["mismatch"] = true.into();
        assert!(plan(&input).unwrap()["retry"].is_null());
        input["mismatch"] = false.into();
        input["online"] = true.into();
        let up = plan(&input).unwrap();
        assert_eq!(up["attempt"], 0);
        assert_eq!(up["owner"], true);
        assert_eq!(up["save"], true);
        assert!(
            plan(&json!({"action":"hello","authenticated":true,"protocol":2}))
                .unwrap()
                .is_null()
        );
        assert_eq!(
            plan(&json!({"action":"hello","authenticated":false,"protocol":2})).unwrap(),
            "badToken"
        );
    }
}
