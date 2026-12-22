use super::*;

const ROUTING_KEYS: &[&str] = &[
    "proxy-groups",
    "rules",
    "sub-rules",
    "dns",
    "hosts",
    "proxy-providers",
    "rule-providers",
];

fn trim_field(text: &str) -> &str {
    text.trim_matches(|ch: char| ch.is_whitespace() || ch == '\u{feff}')
}

fn match_target(line: &str) -> Option<&str> {
    let (kind, rest) = line.split_once(',')?;
    let name = trim_field(rest.split(',').next()?);
    (trim_field(kind).eq_ignore_ascii_case("MATCH") && !name.is_empty()).then_some(name)
}

fn placeholder(line: &str) -> Option<std::ops::Range<usize>> {
    let (kind, rest) = line.split_once(',')?;
    let policy = match trim_field(kind).to_ascii_uppercase().as_str() {
        "SUB-RULE" => return None,
        "MATCH" => rest,
        "AND" | "OR" | "NOT" | "DOMAIN-REGEX" | "PROCESS-NAME-REGEX" | "PROCESS-PATH-REGEX" => {
            rest.rsplit_once(',')?.1
        }
        _ => rest.split_once(',')?.1,
    };
    let field = policy.split(',').next()?;
    if !trim_field(field).eq_ignore_ascii_case("MATCH") {
        return None;
    }
    let start = line.len() - policy.len();
    Some(start..start + field.len())
}

impl Profile {
    pub fn dns_overrides(&self) -> Value {
        json!({"revision": self.dns_revision, "dns": self.dns})
    }

    pub fn set_dns(&mut self, args: &Value) -> Result<()> {
        ensure!(
            args["revision"].as_u64() == Some(self.dns_revision),
            "stale DNS settings"
        );
        let dns = args["dns"].as_object().context("invalid DNS settings")?;
        ensure!(
            serde_json::to_vec(dns)?.len() <= 128 << 10,
            "DNS settings too large"
        );
        for (key, value) in dns {
            let valid = match key.as_str() {
                "enable" | "ipv6" => value.is_boolean(),
                "enhanced-mode" | "fake-ip-filter-mode" => value.is_string(),
                "fake-ip-filter"
                | "default-nameserver"
                | "nameserver"
                | "proxy-server-nameserver"
                | "direct-nameserver" => value
                    .as_array()
                    .is_some_and(|values| values.iter().all(Value::is_string)),
                _ => false,
            };
            ensure!(valid, "invalid DNS override");
        }
        self.dns_revision = self
            .dns_revision
            .checked_add(1)
            .context("revision overflow")?;
        self.dns = Arc::new(dns.clone());
        Ok(())
    }

    pub fn rules(&self) -> Value {
        json!({"revision": self.rule_revision, "rules": self.added_rules})
    }

    pub fn set_rules(&mut self, args: &Value) -> Result<()> {
        ensure!(
            args["revision"].as_u64() == Some(self.rule_revision),
            "stale rules"
        );
        let rules: Vec<String> = serde_json::from_value(args["rules"].clone())?;
        ensure!(
            rules.len() <= 1024 && rules.iter().map(String::len).sum::<usize>() <= 128 << 10,
            "too many added rules"
        );
        ensure!(
            rules
                .iter()
                .all(|r| !r.trim().is_empty() && !r.contains(['\n', '\r'])),
            "invalid rule"
        );
        self.rule_revision = self
            .rule_revision
            .checked_add(1)
            .context("revision overflow")?;
        self.added_rules = Arc::new(rules);
        Ok(())
    }

    pub(super) fn decode(text: &str) -> Result<(Value, Value)> {
        let (nodes, mut config) = funclash_common::subscription::decode(text, Engine::subscription)?;
        config.as_object_mut().context("expected mapping")?
            .retain(|key, _| ROUTING_KEYS.contains(&key.as_str()));
        Ok((nodes, config))
    }

    pub(super) fn validate(nodes: &Value, config: &mut Value) -> Result<()> {
        if let Some(dns) = config.get_mut("dns").and_then(Value::as_object_mut) {
            dns.remove("listen");
            dns.remove("listen-routing-mark");
        }
        let mut count = nodes.as_array().context("invalid proxies")?.len();
        for key in ["proxy-providers", "rule-providers"] {
            if !config[key].is_null() {
                let providers = config[key].as_object().context("invalid providers")?;
                for provider in providers.values() {
                    ensure!(
                        provider["type"] == "inline"
                            && provider.get("path").is_none()
                            && provider.get("url").is_none(),
                        "invalid or unresolved provider"
                    );
                    if key == "proxy-providers" {
                        count += provider["payload"].as_array().map_or(0, Vec::len);
                    }
                }
            }
        }
        ensure!((1..=10000).contains(&count), "invalid node count");
        for key in ["proxy-groups", "rules"] {
            ensure!(
                config[key].is_null() || config[key].is_array(),
                "invalid {key}"
            );
        }
        Ok(())
    }

    fn selector_name(&self) -> String {
        let names = self.nodes.as_array().into_iter().flatten()
            .chain(self.routing["proxy-providers"].as_object().into_iter()
                .flat_map(|providers| providers.values())
                .flat_map(|provider| provider["payload"].as_array().into_iter().flatten()))
            .filter_map(|node| node["name"].as_str())
            .collect::<std::collections::HashSet<_>>();
        let mut name = String::from("Proxy");
        let mut index = 1;
        while names.contains(name.as_str()) {
            index += 1;
            name = format!("Proxy-{index}");
        }
        name
    }

    pub(super) fn config(&self, mode: &str, port: u16) -> Result<Value> {
        let mut config = json!({
            "mixed-port": port, "bind-address": "127.0.0.1", "allow-lan": false,
            "mode": mode, "proxies": self.nodes,
        });
        for &key in ROUTING_KEYS {
            if let Some(value) = self.routing.get(key) {
                config[key] = value.clone();
            }
        }
        if !self.dns.is_empty() {
            if config["dns"].is_null() {
                config["dns"] = json!({});
            }
            config["dns"]
                .as_object_mut()
                .context("invalid DNS")?
                .extend(self.dns.as_ref().clone());
        }
        Self::validate(&self.nodes, &mut config)?;
        if config["proxy-groups"].as_array().is_none_or(Vec::is_empty) {
            let nodes = self.nodes.as_array().context("invalid proxies")?;
            let names: Vec<_> = nodes.iter().map(|p| &p["name"]).collect();
            let providers: Vec<_> = config["proxy-providers"]
                .as_object()
                .into_iter()
                .flat_map(|map| map.keys())
                .collect();
            config["proxy-groups"] =
                json!([{"type":"select","name":self.selector_name(),"proxies":names,"use":providers}]);
        }
        if config["rules"].as_array().is_none_or(Vec::is_empty) {
            let first = string(&config["proxy-groups"][0]["name"])?;
            config["rules"] = json!([format!("MATCH,{first}")]);
        }
        if !self.added_rules.is_empty() {
            let rules = config["rules"].as_array_mut().context("invalid rules")?;
            let mut originals = rules.iter().rev().filter_map(Value::as_str);
            let mut target = None;
            let mut added = Vec::with_capacity(self.added_rules.len());
            for rule in self.added_rules.iter() {
                let mut line = rule.clone();
                if let Some(range) = placeholder(rule) {
                    target = target.or_else(|| originals.find_map(match_target));
                    line.replace_range(range, target.context("no MATCH rule")?);
                }
                added.push(Value::String(line));
            }
            rules.splice(..0, added);
        }
        routing::normalize(&mut config)?;
        Ok(config)
    }

    pub fn proxies(&self, engine: &Engine) -> Value {
        if self.routing["proxy-groups"]
            .as_array()
            .is_some_and(|g| !g.is_empty())
        {
            routing::proxies(engine.proxies(), &self.routing)
        } else {
            routing::proxies(engine.proxies(), &json!({"proxy-groups":[{"name":self.selector_name()}]}))
        }
    }

    pub(super) async fn engine(&self, mode: &str, port: u16, vpn: bool) -> Result<Engine> {
        let profile = self.clone();
        let mode = mode.to_owned();
        tokio::task::spawn_blocking(move || {
            let mut config = profile.config(&mode, port)?;
            if cfg!(target_os = "android") {
                config["tun"] = json!({"enable":true,"stack":"mips","auto-route":true,"mtu":1400});
            } else if vpn {
                config["tun"] = json!({"enable":true,"stack":"mips","mtu":1400,
                    "auto-route":false,"auto-detect-interface":false,
                    "dns-hijack":["0.0.0.0:53","[::]:53"]});
                config["ipv6"] = json!(true);
                if config["dns"].is_null() {
                    config["dns"] = json!({});
                }
                let dns = config["dns"].as_object_mut().context("invalid DNS")?;
                dns.insert("enable".into(), json!(true));
                dns.entry("fake-ip-range").or_insert(json!("198.18.0.1/16"));
            }
            let engine = Engine::from_yaml(&serde_json::to_string(&config)?)?;
            routing::restore(&profile.picks, |group, member| engine.select(group, member));
            Ok(engine)
        })
        .await?
    }
}
