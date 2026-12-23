use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
struct Stamp {
    core: u64,
    host: u64,
    version: u64,
    proxied: bool,
}

impl Stamp {
    fn moved(&self, other: &Self) -> bool {
        self.core != other.core || self.host != other.host || self.proxied != other.proxied
    }
}

#[derive(Deserialize)]
struct Route {
    #[serde(flatten)]
    current: Stamp,
    synced: bool,
    #[serde(default)]
    resumes: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Probe {
    route: Route,
    stamp: Option<Stamp>,
    previous: Option<Route>,
    #[serde(default)]
    chains: Vec<String>,
    #[serde(default)]
    picks: Vec<Option<String>>,
    #[serde(default)]
    watched: bool,
    #[serde(default)]
    in_flight: bool,
    #[serde(default)]
    failed: bool,
    #[serde(default)]
    repeated: bool,
    #[serde(default)]
    reply: bool,
}

impl Probe {
    fn fresh(&self) -> bool {
        let Some(stamp) = &self.stamp else {
            return false;
        };
        if !self.route.synced || self.route.current.moved(stamp) {
            return false;
        }
        if self.chains.is_empty() {
            return self.route.current.version == stamp.version;
        }
        self.chains.len() == self.picks.len()
            && self
                .chains
                .iter()
                .zip(self.picks.iter().skip(1))
                .all(|(hop, pick)| pick.as_ref().is_none_or(|name| name == hop))
    }

    fn action(&self, fresh: bool) -> &'static str {
        if self.reply {
            if fresh {
                return if self.failed { "failed" } else { "fresh" };
            }
            if self.repeated {
                return if self.watched { "failed" } else { "forget" };
            }
        } else if self.in_flight {
            if !self
                .previous
                .as_ref()
                .is_some_and(|p| self.route.current.moved(&p.current))
            {
                return "keep";
            }
        } else if self.stamp.is_none() {
            return "keep";
        } else if fresh {
            let resumed = self
                .previous
                .as_ref()
                .is_some_and(|p| self.route.resumes != p.resumes);
            return if resumed && self.failed && self.watched {
                "retry"
            } else {
                "keep"
            };
        }
        if self.watched {
            "restart"
        } else {
            "forget"
        }
    }
}

pub fn decide(request: &str) -> Option<String> {
    let input: Value = serde_json::from_str(request).ok()?;
    if let Some(failures) = input["failures"].as_u64() {
        return Some([1, 2, 5, 10, 30][failures.min(4) as usize].to_string());
    }
    let probe: Probe = serde_json::from_value(input).ok()?;
    let fresh = probe.fresh();
    let route = &probe.route.current;
    let behind = probe
        .stamp
        .as_ref()
        .is_some_and(|s| s.core > route.core || s.version > route.version);
    Some(json!({"fresh":fresh, "behind":behind, "action":probe.action(fresh)}).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keep_unaffected_paths_and_limit_stale_retries() {
        let mut input = json!({
            "route":{"core":5,"host":1,"version":4,"proxied":true,"synced":true},
            "stamp":{"core":5,"host":1,"version":3,"proxied":true},
            "chains":["node","nested","main"],"picks":[null,"node","nested"],
            "reply":true, "watched":true,
        });
        let run = |input: &Value| {
            serde_json::from_str::<Value>(&decide(&input.to_string()).unwrap()).unwrap()
        };
        assert_eq!(run(&input)["action"], "fresh");
        input["picks"][1] = json!("new");
        assert_eq!(run(&input)["action"], "restart");
        input["repeated"] = json!(true);
        assert_eq!(run(&input)["action"], "failed");
        input["watched"] = json!(false);
        assert_eq!(run(&input)["action"], "forget");
        input["stamp"]["version"] = json!(7);
        assert_eq!(run(&input)["behind"], true);
        assert_eq!(decide(r#"{"failures":99}"#).as_deref(), Some("30"));
    }
}
