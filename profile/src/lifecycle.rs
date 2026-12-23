use serde_json::{json, Value};

#[derive(Default)]
pub struct Intents {
    revision: u32,
    running: bool,
    force: bool,
    restart: bool,
}

impl Intents {
    pub fn step(&mut self, request: &str) -> Result<String, String> {
        let data: Value = serde_json::from_str(request).map_err(|_| "invalid lifecycle input")?;
        self.transition(&data)
            .map(|v| v.to_string())
            .ok_or_else(|| "invalid lifecycle operation".into())
    }

    fn transition(&mut self, input: &Value) -> Option<Value> {
        let current = input["ticket"] == self.revision;
        Some(match input["action"].as_str()? {
            "request" => {
                let running = input["running"].as_bool()?;
                let initialize = running && input["initialize"] == true;
                if running && !initialize && input["ready"] != true {
                    return Some(Value::Null);
                }
                self.revision = self.revision.wrapping_add(1);
                self.running = running;
                if !running {
                    self.force = false;
                }
                json!({"ticket":self.revision,"initialize":initialize})
            }
            "current" => current.into(),
            "listener" => {
                let sync = input["sync"] == true;
                let suspended = input["suspended"] == true;
                if input["safe"] == true {
                    Value::Null
                } else if sync {
                    if input["started"] == true {
                        (!suspended).into()
                    } else {
                        Value::Null
                    }
                } else if !current || (self.running && suspended) {
                    Value::Null
                } else {
                    self.running.into()
                }
            }
            "finish" => {
                if !current {
                    json!("skip")
                } else if input["failed"] == true {
                    if input["initialize"] == true {
                        json!("stop")
                    } else {
                        json!("rollback")
                    }
                } else if self.running {
                    json!("apply")
                } else {
                    json!("reset")
                }
            }
            "debounce" => {
                self.force |= input["force"] == true;
                Value::Null
            }
            "consume" => std::mem::take(&mut self.force).into(),
            "restart" => {
                self.restart = true;
                Value::Null
            }
            "next" => {
                if !std::mem::take(&mut self.restart) {
                    Value::Null
                } else if input["running"] == true {
                    json!("start")
                } else {
                    json!("apply")
                }
            }
            _ => return None,
        })
    }
}

const LIVE: &[&str] = &[
    "tun",
    "mixed-port",
    "allow-lan",
    "find-process-mode",
    "mode",
    "log-level",
    "ipv6",
    "tcp-concurrent",
    "external-controller",
    "secret",
    "unified-delay",
    "geo-auto-update",
    "geo-update-interval",
    "geox-url",
];

fn project(input: &Value, live: bool) -> Option<Value> {
    let mut config = input["config"].as_object()?.clone();
    config.retain(|key, _| LIVE.contains(&key.as_str()) == live);
    if live {
        for field in ["authentication", "skip-cert-verify"] {
            config.insert(field.to_owned(), input[field].clone());
        }
        config.insert("tun".into(), input["tun"].clone());
    }
    Some(Value::Object(config))
}

fn tunnel(input: &Value) -> Option<Value> {
    let mut excluded = vec![];
    if input["bypass"].as_bool()? {
        excluded.extend(
            [
                "0.0.0.0/8",
                "10.0.0.0/8",
                "100.64.0.0/10",
                "127.0.0.0/8",
                "169.254.0.0/16",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "224.0.0.0/4",
                "255.255.255.255/32",
                "fc00::/7",
                "fe80::/10",
                "ff00::/8",
            ]
            .map(Value::from),
        );
    }
    Some(json!({"auto-route":true,"append":excluded}))
}

fn vpn(input: &Value) -> Option<Value> {
    let mut options = input["options"].clone();
    if !options.is_object() {
        return None;
    }
    if options["enable"] != true {
        return Some(
            json!({"enable":false,"port":0,"ipv6":false,"dnsHijacking":false,"accessControlProps":{},
            "allowBypass":false,"systemProxy":false,"bypassDomain":[],"stack":""}),
        );
    }
    if options["systemProxy"] != true {
        options["port"] = 0.into();
        options["bypassDomain"] = json!([]);
    }
    let access = &options["accessControlProps"];
    options["accessControlProps"] = if access["enable"] == true {
        let list = if access["mode"] == "acceptSelected" {
            "acceptList"
        } else {
            "rejectList"
        };
        json!({"enable":true,"mode":access["mode"],(list):access[list]})
    } else {
        json!({})
    };
    Some(options)
}

pub(crate) fn plan(input: &Value) -> Option<Value> {
    Some(match input["action"].as_str()? {
        "initial" => (input["running"] == true || input["auto"] == true).into(),
        "authorize" => {
            (input["tun"] == true && input["safe"] != true && input["state"] == "none").into()
        }
        "effective" => json!({
            "tun": input["safe"]!=true && input["tun"]==true && input["authorized"]==true,
            "controller": input["safe"]!=true && input["hasSecret"]==true
        }),
        "apply" => {
            let staged = !input["profile"].is_null() && input["profile"] == input["applied"];
            if input["failed"] == true && staged {
                json!("reject")
            } else if input["failed"] != true
                && input["digest"] == input["previous"]
                && input["force"] != true
            {
                json!("skip")
            } else if staged {
                json!("stage")
            } else {
                json!("write")
            }
        }
        "live" => return project(input, true),
        "setup" => return project(input, false),
        "tun" => return tunnel(input),
        "vpn" => return vpn(input),
        "vpnFlags" => {
            let safe = input["safe"].as_bool()?;
            json!({
                "enable": !safe && input["enable"].as_bool()?,
                "systemProxy": !safe && input["systemProxy"].as_bool()? && !input["authenticated"].as_bool()?
            })
        }
        "inputs" => {
            let custom = input["type"] == "custom";
            let normal = !custom && input["extension"] == "standard";
            json!({"custom":custom,"rules":normal,"script":!custom && input["extension"]=="script"})
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tunnel_options_gate_exclusions_and_protect_authenticated_listeners() {
        let result = plan(&json!({"action":"tun","bypass":true})).unwrap();
        assert_eq!(result["append"].as_array().unwrap().len(), 12);
        assert_eq!(
            plan(&json!({"action":"tun","bypass":false})).unwrap()["append"],
            json!([])
        );
        assert_eq!(result["auto-route"], true);
        let mut flags = json!({"action":"vpnFlags","safe":false,"enable":true,"systemProxy":true,"authenticated":true});
        assert_eq!(
            plan(&flags).unwrap(),
            json!({"enable":true,"systemProxy":false})
        );
        flags["authenticated"] = false.into();
        assert_eq!(plan(&flags).unwrap()["systemProxy"], true);
        flags["safe"] = true.into();
        assert_eq!(
            plan(&flags).unwrap(),
            json!({"enable":false,"systemProxy":false})
        );
    }

    #[test]
    fn newer_intents_fence_failures_and_cleanup_after_awaits() {
        let mut state = Intents::default();
        let mut apply = |input: Value| state.transition(&input).unwrap();
        assert!(apply(json!({"action":"request","running":true})).is_null());
        assert_eq!(
            apply(json!({"action":"request","running":true,"initialize":true}))["ticket"],
            1
        );
        apply(json!({"action":"debounce","force":true}));
        apply(json!({"action":"request","running":false}));
        assert_eq!(apply(json!({"action":"consume"})), false);
        assert_eq!(
            apply(json!({"action":"finish","ticket":1,"failed":true,"initialize":true})),
            "skip"
        );
        assert_eq!(
            apply(json!({"action":"listener","ticket":2,"suspended":true})),
            false
        );
        apply(json!({"action":"request","running":true,"ready":true}));
        assert!(apply(json!({"action":"listener","ticket":2})).is_null());
        assert_eq!(apply(json!({"action":"finish","ticket":2})), "skip");
        assert!(apply(json!({"action":"listener","ticket":3,"suspended":true})).is_null());
        assert!(apply(json!({"action":"listener","ticket":3,"safe":true})).is_null());
        assert_eq!(apply(json!({"action":"listener","ticket":3})), true);
    }

    #[test]
    fn invalid_reloads_preserve_the_running_profile() {
        let mut input = json!({"action":"apply","profile":2,"applied":2,"failed":true});
        assert_eq!(plan(&input).unwrap(), "reject");
        input["failed"] = false.into();
        input["digest"] = "a".into();
        assert_eq!(plan(&input).unwrap(), "stage");
        input["previous"] = "a".into();
        assert_eq!(plan(&input).unwrap(), "skip");
        input["force"] = true.into();
        assert_eq!(plan(&input).unwrap(), "stage");
        input["profile"] = 3.into();
        assert_eq!(plan(&input).unwrap(), "write");
    }
}
