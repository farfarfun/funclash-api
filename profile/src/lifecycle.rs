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

fn boot(input: &Value) -> Option<Value> {
    let record = &input["record"];
    if record["stage"] != "starting" {
        return Some(json!({"recovery":"none","count":0}));
    }
    let started = record["startedAt"].as_i64()?;
    let handled = record["handledExitAt"].as_i64()?;
    let matched = input["timestamp"]
        .as_i64()
        .is_some_and(|t| t >= started && t > handled);
    if matched && input["external"] == true {
        return Some(json!({"recovery":"none","count":0,"matched":true}));
    }
    let count = record["failureCount"].as_i64()?.saturating_add(1);
    let profile = &record["profileId"];
    Some(json!({
        "recovery": if count >= 2 && !profile.is_null() {"clearProfile"} else {"skipAutoSetup"},
        "count":count,"profile":profile,"matched":matched,
        "confirmed":(matched && input["crash"]==true) || input["reported"]==true,
    }))
}

fn port_error(port: i64, others: &[Value]) -> Value {
    if !(1024..=49151).contains(&port) {
        json!("range")
    } else if others.iter().any(|other| *other == port) {
        json!("conflict")
    } else {
        Value::Null
    }
}

pub fn valid_core(config: &Value) -> bool {
    if !matches!(config["mode"].as_str(), Some("rule" | "global" | "direct")) {
        return false;
    }
    let mut ports = Vec::new();
    for field in [
        "mixed-port",
        "port",
        "socks-port",
        "redir-port",
        "tproxy-port",
    ] {
        let Some(port) = config[field].as_i64() else {
            return false;
        };
        if port == 0 && field != "mixed-port" {
            continue;
        }
        if !port_error(port, &ports).is_null() {
            return false;
        }
        ports.push(port.into());
    }
    match config["external-controller"].as_str() {
        Some("") | None => true,
        Some("127.0.0.1:9090") => {
            config["secret"].as_str().is_some_and(|s| !s.is_empty())
                && !ports.contains(&json!(9090))
        }
        _ => false,
    }
}

fn setting_change(input: &Value) -> Option<Value> {
    let before = &input["before"];
    let after = &input["after"];
    let patch = &after["patchClashConfig"];
    if !valid_core(patch) {
        return Some(json!("reject"));
    }
    let mut live = before["checkCertificate"] != after["checkCertificate"];
    let old = &before["networkProps"];
    let new = &after["networkProps"];
    if old["appendSystemDns"] != new["appendSystemDns"] {
        return Some(json!("apply"));
    }
    live |= old["authentication"] != new["authentication"]
        || old["bypassPrivateRoute"] != new["bypassPrivateRoute"];
    for (key, value) in patch.as_object()? {
        if before["patchClashConfig"][key] != *value {
            if !LIVE.contains(&key.as_str()) {
                return Some(json!("apply"));
            }
            live = true;
        }
    }
    Some(json!(if live { "update" } else { "none" }))
}

fn switch_port(input: &Value) -> Option<Value> {
    let port = input["port"].as_i64()?;
    let ports = input["ports"].as_array()?;
    if !port_error(port, &[]).is_null() || !port_error(port + 1, ports).is_null() {
        return Some(Value::Null);
    }
    let mut matches = ports
        .iter()
        .enumerate()
        .filter_map(|(index, p)| (*p == port).then_some(index));
    let index = matches.next();
    Some(if matches.next().is_none() {
        json!(index)
    } else {
        Value::Null
    })
}

pub(crate) fn plan(input: &Value) -> Option<Value> {
    Some(match input["action"].as_str()? {
        "boot" => return boot(input),
        "port" => {
            let port = input["port"].as_i64()?;
            if port == 0 && input["disabled"] == true {
                Value::Null
            } else {
                port_error(port, input["others"].as_array()?)
            }
        }
        "switchPort" => return switch_port(input),
        "initial" => (input["running"] == true || input["auto"] == true).into(),
        "authorize" => {
            (input["tun"] == true && input["safe"] != true && input["state"] == "none").into()
        }
        "effective" => json!({
            "tun": input["safe"]!=true && input["tun"]==true && input["authorized"]==true,
            "controller": input["safe"]!=true && input["hasSecret"]==true
        }),
        "apply" => {
            if input["failed"] == true || input["profile"].is_null() {
                json!("reject")
            } else if input["profile"] == input["applied"]
                && input["digest"] == input["previous"]
                && input["force"] != true
            {
                json!("skip")
            } else {
                json!("stage")
            }
        }
        "live" => return project(input, true),
        "setup" => return project(input, false),
        "tun" => return tunnel(input),
        "profileDns" => {
            let mut settings = input["global"].clone();
            let local = crate::runtime::selected(&input["local"], "dns", true);
            let mut keys = settings["dns-override-keys"].as_array()?.clone();
            for name in local.keys() {
                if !keys.iter().any(|v| v == name) {
                    keys.push(json!(name));
                }
            }
            settings["dns-override-keys"] = Value::Array(keys);
            crate::merge_dns(settings["dns"].as_object_mut()?, local);
            settings
        }
        "settings" => return setting_change(input),
        "restartVpn" => json!(
            !input["running"].is_null()
                && !input["next"].is_null()
                && input["next"] != input["running"]
                && input["next"] != input["previous"]
        ),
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
    fn validates_runtime_settings_and_selects_only_one_apply_path() {
        let core = json!({"mixed-port":7890,"port":0,"socks-port":0,"redir-port":0,"tproxy-port":0,"mode":"rule"});
        let before = json!({"patchClashConfig":core});
        let mut request = json!({"action":"settings","before":before,"after":before});
        assert_eq!(plan(&request).unwrap(), "none");
        request["after"]["patchClashConfig"]["mode"] = json!("global");
        assert_eq!(plan(&request).unwrap(), "update");
        request["after"]["patchClashConfig"]["hosts"] = json!({"example":"0.0.0.0"});
        assert_eq!(plan(&request).unwrap(), "apply");
        request["after"]["patchClashConfig"]["socks-port"] = json!(7890);
        assert_eq!(plan(&request).unwrap(), "reject");
        let mut vpn = json!({"action":"restartVpn","running":null,"next":{"enable":true}});
        assert_eq!(plan(&vpn).unwrap(), false);
        vpn["running"] = json!({"enable":false});
        assert_eq!(plan(&vpn).unwrap(), true);
    }

    #[test]
    fn exit_evidence_cannot_create_a_failed_boot_or_override_a_user_stop() {
        let mut input = json!({"action":"boot","record":{"stage":"running","profileId":3,"startedAt":1,
            "handledExitAt":4,"failureCount":1},"reported":true,"timestamp":5,"external":true});
        assert_eq!(plan(&input).unwrap()["recovery"], "none");
        input["record"]["stage"] = "starting".into();
        assert_eq!(plan(&input).unwrap()["count"], 0);
        input["timestamp"] = 4.into();
        assert_eq!(plan(&input).unwrap()["recovery"], "clearProfile");
    }

    #[test]
    fn switching_listener_requires_one_match_and_a_free_successor() {
        for (ports, index) in [
            (json!([8000, 7890]), json!(1)),
            (json!([7890, 7891]), Value::Null),
            (json!([7890, 7890]), Value::Null),
            (json!([8000]), Value::Null),
        ] {
            assert_eq!(
                switch_port(&json!({"port":7890,"ports":ports})),
                Some(index)
            );
        }
        assert_eq!(
            switch_port(&json!({"port":49151,"ports":[49151]})),
            Some(Value::Null)
        );
    }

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
        assert_eq!(plan(&json!({"action":"apply","force":true})).unwrap(), "reject");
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
        assert_eq!(plan(&input).unwrap(), "stage");
        input["failed"] = true.into();
        assert_eq!(plan(&input).unwrap(), "reject");
        input["applied"] = Value::Null;
        assert_eq!(plan(&input).unwrap(), "reject");
    }
}
