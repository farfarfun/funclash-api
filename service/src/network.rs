use super::*;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Network {
    pub port: u16,
    pub mtu: u16,
    pub ipv6: bool,
    pub dns_hijack: bool,
    #[serde(default)]
    pub addresses: funclash_profile::vpn::Addresses,
}

impl Default for Network {
    fn default() -> Self {
        Self {
            port: 7890,
            mtu: 1400,
            ipv6: true,
            dns_hijack: true,
            addresses: Default::default(),
        }
    }
}

impl Network {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.port >= 1024, "invalid_port");
        ensure!((1280..=9000).contains(&self.mtu), "invalid_mtu");
        self.addresses
            .validate(self.ipv6, &Value::Null, &Value::Null)
            .map_err(anyhow::Error::msg)
    }

    pub(crate) fn apply(&self, config: &mut Value) -> Result<()> {
        self.addresses
            .validate(
                self.ipv6,
                &config["dns"],
                &config["tun"]["route-exclude-address"],
            )
            .map_err(anyhow::Error::msg)?;
        let targets = match (self.dns_hijack, self.ipv6) {
            (false, _) => self.addresses.targets(self.ipv6),
            (true, false) => vec!["0.0.0.0:53".into()],
            (true, true) => vec!["0.0.0.0:53".into(), "[::]:53".into()],
        };
        config["tun"] = json!({"enable":true,"stack":"mips","mtu":self.mtu,
            "auto-route":false,"auto-detect-interface":false,"dns-hijack":targets});
        config["ipv6"] = json!(self.ipv6);
        if config["dns"].is_null() {
            config["dns"] = json!({});
        }
        let dns = config["dns"].as_object_mut().context("invalid DNS")?;
        dns.insert("enable".into(), json!(true));
        if !self.ipv6 {
            dns.insert("ipv6".into(), json!(false));
        }
        dns.entry("fake-ip-range").or_insert(json!("198.18.0.1/16"));
        Ok(())
    }
}

#[test]
fn vpn_dns_scope_tracks_interface() -> Result<()> {
    for ipv6 in [true, false] {
        for dns_hijack in [true, false] {
            let network = Network {
                ipv6,
                dns_hijack,
                mtu: 1380,
                ..Default::default()
            };
            let mut config = json!({});
            network.apply(&mut config)?;
            assert_eq!(config["tun"]["mtu"], 1380);
            assert_eq!(config["ipv6"], ipv6);
            let dns = &config["tun"]["dns-hijack"];
            assert_eq!(
                dns[0],
                if dns_hijack {
                    "0.0.0.0:53"
                } else {
                    "198.18.0.2:53"
                }
            );
            assert_eq!(!dns[1].is_null(), ipv6);
            Engine::from_yaml(&config.to_string())?;
        }
    }
    Ok(())
}
