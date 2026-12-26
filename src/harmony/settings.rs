use super::*;
use anyhow::bail;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::{Ipv4Addr, TcpListener};

const SELF: &str = "com.farfarfun.funclash";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    mode: String,
    allow: String,
    bypass: String,
}

fn bundles(text: &str, limit: usize) -> Result<Vec<&str>> {
    let mut seen = HashSet::new();
    let mut names = Vec::new();
    for name in text.lines().map(str::trim).filter(|s| !s.is_empty()) {
        ensure!(
            name != SELF
                && name.len() <= 128
                && name.contains('.')
                && name.as_bytes()[0].is_ascii_alphabetic()
                && name
                    .split('.')
                    .all(|p| !p.is_empty()
                        && p.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')),
            "invalid_bundle"
        );
        if seen.insert(name) {
            names.push(name);
            ensure!(names.len() <= limit, "too_many_apps");
        }
    }
    Ok(names)
}

impl Policy {
    fn load(dir: &Path, limit: usize) -> Result<Self> {
        let path = dir.join("vpn-apps");
        let mut policy = Self {
            mode: "all".into(),
            allow: String::new(),
            bypass: String::new(),
        };
        if path.try_exists()? {
            ensure!(path.metadata()?.len() <= 160_000, "invalid_policy");
            let text = fs::read_to_string(path)?;
            if text.starts_with('{') {
                policy = serde_json::from_str(&text)?;
            } else {
                let (mode, names) = text.split_once('\n').context("invalid_policy")?;
                policy.mode = mode.into();
                match mode {
                    "only" => policy.allow = names.into(),
                    "bypass" => policy.bypass = names.into(),
                    _ => bail!("invalid_policy"),
                }
            }
        }
        policy.normalize(limit)?;
        Ok(policy)
    }

    fn normalize(&mut self, limit: usize) -> Result<()> {
        ensure!(
            matches!(self.mode.as_str(), "all" | "only" | "bypass"),
            "invalid_policy"
        );
        self.allow = bundles(&self.allow, limit)?.join("\n");
        self.bypass = bundles(&self.bypass, limit - 1)?.join("\n");
        ensure!(self.mode != "only" || !self.allow.is_empty(), "empty_allow");
        Ok(())
    }

    fn plan(&self, network: Network) -> Value {
        let pair = network.addresses;
        let mut servers = vec![pair.dns4.to_string()];
        let mut addresses =
            vec![json!({"address":{"address":pair.ipv4,"family":1},"prefixLength":30})];
        let route = |ip: &str, family: u8| {
            let addr = json!({"address":ip,"family":family});
            json!({"interface":"vpn-tun","destination":{"address":addr,"prefixLength":0},
                "gateway":addr,"hasGateway":false,"isDefaultRoute":true})
        };
        let mut routes = vec![route("0.0.0.0", 1)];
        if network.ipv6 {
            addresses.push(
                json!({"address":{"address":pair.ipv6,"family":2},"prefixLength":126}),
            );
            servers.push(pair.dns6.to_string());
            routes.push(route("::", 2));
        }
        let mut vpn = json!({"addresses":addresses,"routes":routes,"dnsAddresses":servers,
            "mtu":network.mtu,"isIPv4Accepted":true,"isIPv6Accepted":network.ipv6,"isBlocking":false});
        if self.mode == "only" {
            vpn["trustedApplications"] = json!(self.allow.lines().collect::<Vec<_>>());
        } else {
            let mut blocked = vec![SELF];
            if self.mode == "bypass" {
                blocked.extend(self.bypass.lines());
            }
            vpn["blockedApplications"] = json!(blocked);
        }
        json!({"network":network,"vpn":vpn})
    }
}

fn save(dir: &Path, file: &str, data: impl Serialize) -> Result<()> {
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer(&mut tmp, &data)?;
    tmp.as_file().sync_all()?;
    tmp.persist(dir.join(file))?;
    Ok(())
}

fn network(dir: &Path) -> Result<Network> {
    let path = dir.join("vpn-network.json");
    if !path.try_exists()? {
        return Ok(Network::default());
    }
    let config: Network = serde_json::from_reader(fs::File::open(path)?)?;
    config.validate()?;
    Ok(config)
}

fn available(port: u16) -> bool {
    TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok()
}

fn own_listener(dir: &Path, port: u16) -> bool {
    control::request(&dir.join("service"), &json!({"action":"summary"}))
        .is_ok_and(|summary| summary["port"] == port)
}

pub(super) fn command(dir: &Path, api: i32, args: Value) -> Result<Value> {
    let limit = if api >= 23 { 256 } else { 64 };
    match args["action"].as_str().unwrap_or_default() {
        "read" => {
            let policy = Policy::load(dir, limit)?;
            Ok(
                json!({"mode":policy.mode,"allow":policy.allow.lines().collect::<Vec<_>>(),
                "bypass":policy.bypass.lines().collect::<Vec<_>>(),"limit":limit,"bypassLimit":limit-1}),
            )
        }
        "select" => {
            let mode = args["mode"].as_str().context("invalid_policy")?;
            ensure!(matches!(mode, "only" | "bypass"), "invalid_policy");
            let max = if mode == "only" { limit } else { limit - 1 };
            let selected = args["selected"].as_str().context("invalid_bundle")?;
            let input = args["input"].as_str().context("invalid_bundle")?;
            let add = args["add"].as_bool().context("invalid_policy")?;
            let ids = bundles(input, if add { max } else { 1024 })?;
            ensure!(!ids.is_empty(), "invalid_bundle");
            let names = if add {
                bundles(&format!("{selected}\n{input}"), max)?.join("\n")
            } else {
                let remove: HashSet<_> = ids.into_iter().collect();
                bundles(selected, max)?
                    .into_iter()
                    .filter(|id| !remove.contains(id))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            Ok(json!({"names":names.lines().collect::<Vec<_>>()}))
        }
        "savePolicy" => {
            let mut policy: Policy = serde_json::from_value(args["policy"].clone())?;
            policy.normalize(limit)?;
            save(dir, "vpn-apps", policy)?;
            Ok(json!({}))
        }
        "summary" | "logs" | "connections" | "diagnose" | "close" | "closeAll" => {
            control::request(&dir.join("service"), &args)
        }
        "preflight" => {
            let _ = Policy::load(dir, limit)?;
            ensure!(available(network(dir)?.port), "port_in_use");
            let attempt = json!({"session":rand::random::<u128>().to_string()});
            save(dir, "vpn-attempt.json", &attempt)?;
            Ok(attempt)
        }
        "currentAttempt" => {
            let session = args["session"].as_str().context("missing session")?;
            session.parse::<u128>()?;
            let latest: Value = serde_json::from_reader(fs::File::open(dir.join("vpn-attempt.json"))?)?;
            Ok(json!(latest["session"] == session))
        }
        "reportFailure" | "failure" => {
            let session = args["session"].as_str().context("missing session")?;
            session.parse::<u128>()?;
            let file = "vpn-failure.json";
            if args["action"] == "reportFailure" {
                let reason = match args["reason"].as_str() {
                    Some("tunnel") => "tunnel",
                    Some("key") => "key",
                    Some("core") if !available(network(dir)?.port) => "port_in_use",
                    Some("core") => "core",
                    _ => bail!("invalid failure"),
                };
                save(dir, file, json!({"session":session,"reason":reason}))?;
            } else if dir.join(file).try_exists()? {
                let last: Value = serde_json::from_reader(fs::File::open(dir.join(file))?)?;
                if last["session"] == session {
                    return Ok(json!({"reason":last["reason"]}));
                }
            }
            Ok(json!({}))
        }
        "plan" => Ok(Policy::load(dir, limit)?.plan(network(dir)?)),
        "network" => Ok(json!(network(dir)?)),
        "defaultAddresses" => Ok(json!(Network::default().addresses)),
        "checkPort" | "nextPort" => {
            let port: u16 = serde_json::from_value(args["port"].clone()).context("invalid_port")?;
            ensure!(port >= 1024, "invalid_port");
            if args["action"] == "checkPort" {
                let free = available(port);
                let own = !free && own_listener(dir, port);
                return Ok(json!({"port":port,"available":free || own, "own":own}));
            }
            let next = (port..=port.saturating_add(100))
                .skip(1)
                .find(|p| available(*p))
                .context("no_port")?;
            Ok(json!({"port":next,"available":true}))
        }
        "saveNetwork" => {
            if let Some(addresses) = args["network"].get("addresses") {
                serde_json::from_value::<funclash_common::vpn::Addresses>(addresses.clone())
                    .context("invalid_vpn_address")?;
            }
            let config: Network =
                serde_json::from_value(args["network"].clone()).context("invalid_network")?;
            config.validate()?;
            if network(dir)?.port != config.port {
                ensure!(available(config.port) || own_listener(dir, config.port), "port_in_use");
            }
            save(dir, "vpn-network.json", config)?;
            Ok(json!(config))
        }
        _ => bail!("invalid_action"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_roundtrip_and_limits() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        let plan = || command(dir, 22, json!({"action":"plan"}));
        assert_eq!(plan()?["vpn"]["blockedApplications"], json!([SELF]));
        fs::write(dir.join("vpn-apps"), "only\norg.chat\n org.chat ")?;
        let vpn = &plan()?["vpn"];
        assert_eq!(vpn["trustedApplications"], json!(["org.chat"]));
        assert!(vpn.get("blockedApplications").is_none());
        for invalid in ["", SELF, "org..app", "org.*", "0.org"] {
            assert!(command(dir,22,json!({"action":"savePolicy","policy":{"mode":"only","allow":invalid,"bypass":""}})).is_err());
        }
        assert_eq!(plan()?["vpn"], *vpn);
        let names = (0..64)
            .map(|i| format!("org.x{i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let save = json!({"action":"savePolicy","policy":{"mode":"bypass","allow":"org.chat","bypass":names}});
        assert!(command(dir, 22, save.clone()).is_err());
        command(dir, 23, save)?;
        assert_eq!(
            command(dir, 23, json!({"action":"plan"}))?["vpn"]["blockedApplications"]
                .as_array()
                .unwrap()
                .len(),
            65
        );
        let filtered = command(
            dir,
            23,
            json!({"action":"select","mode":"only","selected":"org.a\norg.b","input":"org.b","add":false}),
        )?;
        assert_eq!(filtered["names"], json!(["org.a"]));
        Ok(())
    }

    #[test]
    fn superseded_attempt_cannot_stop_the_next_vpn() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        let current = |id: &str| command(dir, 23, json!({"action":"currentAttempt","session":id}));
        assert!(current("123").is_err());
        save(dir, "vpn-attempt.json", json!({"session":"123"}))?;
        assert_eq!(current("123")?, true);
        save(dir, "vpn-attempt.json", json!({"session":"456"}))?;
        assert_eq!(current("123")?, false);
        assert_eq!(current("456")?, true);
        assert!(current("").is_err());
        Ok(())
    }

    #[test]
    fn only_matching_attempt_can_read_a_failure() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let send = |request| command(tmp.path(), 23, request);
        let mut request = json!({"action":"reportFailure","session":"123","reason":"key"});
        send(request.clone())?;
        request["reason"] = json!("private detail");
        assert!(send(request).is_err());
        assert_eq!(
            send(json!({"action":"failure","session":"123"}))?,
            json!({"reason":"key"})
        );
        assert_eq!(
            send(json!({"action":"failure","session":"456"}))?,
            json!({})
        );
        Ok(())
    }

    #[test]
    fn network_plan_is_atomic() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        let mut net = Network {
            mtu: 1300,
            ipv6: false,
            dns_hijack: false,
            ..Default::default()
        };
        let set = |n: Network| command(dir, 23, json!({"action":"saveNetwork","network":n}));
        net.addresses.ipv4 = "10.233.0.1".parse()?;
        net.addresses.dns4 = "10.233.0.2".parse()?;
        set(net)?;
        net.addresses.dns4 = "10.233.1.2".parse()?;
        assert!(set(net).is_err());
        net.addresses.dns4 = "10.233.0.2".parse()?;
        net.mtu = 64;
        assert!(set(net).is_err());
        let plan = command(dir, 23, json!({"action":"plan"}))?;
        assert_eq!(plan["vpn"]["addresses"][0]["address"]["address"], "10.233.0.1");
        assert_eq!(plan["vpn"]["dnsAddresses"], json!(["10.233.0.2"]));
        assert_eq!(plan["vpn"]["mtu"], 1300);
        assert_eq!(plan["network"]["mtu"], plan["vpn"]["mtu"]);
        assert_eq!(plan["vpn"]["routes"].as_array().unwrap().len(), 1);
        let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = socket.local_addr()?.port();
        assert_eq!(
            command(dir, 23, json!({"action":"checkPort","port":port}))?["available"],
            false
        );
        net.port = port;
        assert!(set(net).is_err());
        assert!(command(dir, 23, json!({"action":"nextPort","port":65535})).is_err());
        Ok(())
    }
}
