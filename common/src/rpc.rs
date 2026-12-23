use anyhow::{Context, Result};
use serde_json::{Value, json};

pub use funclash_profile::panel::PANEL_VERSION;

pub fn string(value: &Value) -> Result<&str> {
    value.as_str().context("invalid_arguments")
}

pub use funclash_profile::panel::{PanelPermission, permission};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    Native,
    Panel,
}

fn error_code(channel: Channel, message: &str) -> &'static str {
    match message {
        "invalid_arguments" => "invalid_arguments",
        "not_implemented" => "not_implemented",
        "rule_set_mixed" => "rule_set_mixed",
        "rule_set_empty" => "rule_set_empty",
        "rule_set_invalid" => "rule_set_invalid",
        "unsupported activity version" => "unsupported_version",
        "invalid cursor" | "invalid snapshot" | "invalid view" | "invalid activity view" | "query too long" => "invalid_arguments",
        "stale probe" | "stale connection snapshot" => "stale_state",
        _ if channel == Channel::Native => "core_error",
        "invalid mode" | "invalid label" | "missing label" | "missing device" => {
            "invalid_arguments"
        }
        "owner required" | "revoked device" => "permission_denied",
        "stale DNS settings"
        | "stale rules"
        | "stale provider"
        | "stale edit"
        | "stale update"
        | "inactive profile"
        | "stale subscription"
        | "stale profile" => "stale_state",
        _ => "core_error",
    }
}

impl Channel {
    pub fn event(self, name: &str, data: Value) -> Value {
        match self {
            Self::Native => json!({"method":"message","arguments":[{"type":name,"data":data}]}),
            Self::Panel => json!({(name):data}),
        }
    }

    pub fn reply(self, id: &Value, method: &str, result: Result<Value>) -> Value {
        let mut reply = match result {
            Ok(value) => json!({"result":value}),
            Err(error) => {
                let message = format!("{error:#}");
                let code = error_code(self, &message);
                if self == Self::Native
                    && code == "core_error"
                    && matches!(
                        method,
                        "setupConfig"
                            | "updateConfig"
                            | "validateConfig"
                            | "clearEffect"
                            | "updateGeoData"
                            | "updateExternalProvider"
                            | "sideLoadExternalProvider"
                    )
                {
                    json!({"result": message})
                } else {
                    let message = match self {
                        Self::Native => message,
                        Self::Panel if permission(method).is_some() => format!("{method} failed"),
                        Self::Panel => "unknown panel command".to_owned(),
                    };
                    json!({"result":null,"error":{"code":code,"message":message,"details":null}})
                }
            }
        };
        if !id.is_null() {
            reply["id"] = id.clone();
        }
        reply
    }

    pub fn internal_error(self, id: &Value) -> Value {
        let mut reply = json!({"result":null,"error":{"code":"internal_error","message":"Core handler failed","details":null}});
        if !id.is_null() {
            reply["id"] = id.clone();
        }
        reply
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::anyhow;

    #[test]
    fn events_keep_the_existing_wire_shapes_without_a_request_id() {
        assert_eq!(
            Channel::Native.event("routeChanged", json!({"picks":{}})),
            json!({"method":"message","arguments":[{"type":"routeChanged","data":{"picks":{}}}]})
        );
        assert_eq!(
            Channel::Panel.event("traffic", json!({"rate":{}})),
            json!({"traffic":{"rate":{}}})
        );
    }

    #[test]
    fn compatible_response_envelopes_keep_native_message_methods_and_redact_panel_errors() {
        let id = json!("42");
        for channel in [Channel::Native, Channel::Panel] {
            assert_eq!(
                channel.reply(&id, "getProxies", Ok(json!([]))),
                json!({"id":"42","result":[]})
            );
            let failure = channel.reply(&id, "getTraffic", Err(anyhow!("invalid_arguments")));
            assert_eq!(failure["id"], id);
            assert_eq!(failure["error"]["code"], "invalid_arguments");
            assert!(failure["result"].is_null());
            assert_eq!(
                channel.internal_error(&id)["error"]["code"],
                "internal_error"
            );
        }
        let local = Channel::Native.reply(
            &Value::Null,
            "setupConfig",
            Err(anyhow!("address already in use")),
        );
        assert_eq!(local, json!({"result":"address already in use"}));
        for method in ["panel.updateSubscription", "sensitive"] {
            let remote = Channel::Panel.reply(&id, method, Err(anyhow!("sensitive")));
            assert!(!remote.to_string().contains("sensitive"));
        }
        assert_eq!(
            Channel::Panel.reply(&id, "panel.revoke", Err(anyhow!("owner required")))["error"]["code"],
            "permission_denied"
        );
        assert_eq!(
            Channel::Panel.reply(&id, "panel.setAddedRules", Err(anyhow!("stale rules")))["error"]
                ["code"],
            "stale_state"
        );
    }

    #[test]
    fn only_known_remote_commands_can_reach_the_host() {
        assert_eq!(permission("panel.pair"), Some(PanelPermission::OwnerWrite));
        assert_eq!(permission("panel.audit"), Some(PanelPermission::OwnerRead));
        assert_eq!(permission("getProxies"), Some(PanelPermission::Read));
        assert_eq!(permission("panel.setRunning"), Some(PanelPermission::Write));
        for name in [
            "decryptConfig",
            "getConfig",
            "initClash",
            "crash",
            "shutdown",
            "panel.unknown",
        ] {
            assert_eq!(permission(name), None);
        }
    }
}
