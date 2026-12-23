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
        "panel.getStartTime" | "getProxies" | "getTraffic" | "getTotalTraffic"
        | "getTrafficSnapshot" => Read,
        "panel.activateProfile"
        | "panel.selectProxy"
        | "panel.setRunning"
        | "panel.applyProfile"
        | "panel.restartCore" => Write,
        _ => return None,
    })
}

pub fn permission(method: &str) -> Option<PanelPermission> {
    use PanelPermission::*;
    Some(match method {
        "panel.audit" | "panel.devices" => OwnerRead,
        "panel.pair" | "panel.revoke" => OwnerWrite,
        "panel.activity"
        | "panel.getProviders"
        | "panel.getDnsOverrides"
        | "panel.getAddedRules"
        | "panel.delays" => Read,
        "panel.setWebDav"
        | "panel.setWebDavAuto"
        | "panel.backupSubscriptions"
        | "panel.restoreSubscriptions"
        | "panel.updateProvider"
        | "panel.editSubscription"
        | "panel.importSubscription"
        | "panel.updateSubscription"
        | "panel.rollbackSubscription"
        | "panel.deleteSubscription"
        | "panel.setDnsOverrides"
        | "panel.setAddedRules"
        | "panel.setMode" => Write,
        _ => return shared(method),
    })
}

pub fn desktop_allows(method: &str) -> bool {
    shared(method).is_some()
        || matches!(
            method,
            "panel.nextProfileId"
                | "getIsInit"
                | "forceGc"
                | "validateConfig"
                | "decryptConfig"
                | "validateProxies"
                | "validateFilters"
                | "convertProxies"
                | "encodeShareLinks"
                | "decodeShareLinks"
                | "getConfig"
                | "dumpRuleSet"
                | "compileRuleSet"
                | "asyncTestDelay"
                | "probe"
                | "outboundIp"
                | "serviceCheck"
                | "getConnections"
                | "getConnectionCount"
                | "closeConnections"
                | "closeConnection"
                | "getExternalProviders"
                | "getExternalProvider"
                | "updateGeoData"
                | "updateExternalProvider"
                | "sideLoadExternalProvider"
                | "getMemoryStats"
                | "clearEffect"
                | "watchRoute"
        )
}

pub fn accepts_target(method: &str, id: &str, active: Option<&str>, profiles: &[String]) -> bool {
    match method {
        "panel.selectProxy" => Some(id) == active,
        "panel.activateProfile" => profiles.iter().any(|profile| profile == id),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_share_only_the_common_commands() {
        for name in [
            "getTrafficSnapshot",
            "panel.selectProxy",
            "panel.applyProfile",
        ] {
            assert!(desktop_allows(name) && permission(name).is_some());
        }
        for name in ["getConfig", "decryptConfig", "panel.nextProfileId", "probe"] {
            assert!(desktop_allows(name) && permission(name).is_none());
        }
        for name in [
            "panel.devices",
            "panel.pair",
            "panel.revoke",
            "panel.setWebDav",
        ] {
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
