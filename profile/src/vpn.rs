use crate::cidr::parse;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Addresses {
    pub ipv4: Ipv4Addr,
    pub dns4: Ipv4Addr,
    pub ipv6: Ipv6Addr,
    pub dns6: Ipv6Addr,
}

impl Default for Addresses {
    fn default() -> Self {
        Self {
            ipv4: Ipv4Addr::new(198, 18, 0, 1),
            dns4: Ipv4Addr::new(198, 18, 0, 2),
            ipv6: Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1),
            dns6: Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 2),
        }
    }
}

impl Addresses {
    pub fn validate(&self, dual: bool, dns: &Value, exclude: &Value) -> Result<(), &'static str> {
        self.check(dual, Some(dns), exclude)
    }

    pub fn validate_base(&self, dual: bool, exclude: &Value) -> Result<(), &'static str> {
        self.check(dual, None, exclude)
    }

    fn check(&self, dual: bool, dns: Option<&Value>, exclude: &Value) -> Result<(), &'static str> {
        let v4 = u128::from(u32::from(self.ipv4));
        let v6 = u128::from(self.ipv6);
        if !(self.ipv4.is_private() || matches!(self.ipv4.octets(), [198, 18 | 19, ..]))
            || !self.ipv6.is_unique_local()
            || !matches!(v4 & 3, 1 | 2)
            || v4 ^ u128::from(u32::from(self.dns4)) != 3
            || !matches!(v6 & 3, 1 | 2)
            || v6 ^ u128::from(self.dns6) != 3
        {
            return Err("invalid_vpn_address");
        }
        let overlaps = |cidr: &str| -> Result<bool, &'static str> {
            let (bits, (start, end)) = parse(cidr).ok_or("invalid_vpn_address")?;
            if bits == 128 && !dual {
                return Ok(false);
            }
            let addr = if bits == 32 { v4 } else { v6 };
            Ok(start <= (addr | 3) && end >= (addr & !3))
        };
        for cidr in exclude
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            if overlaps(cidr)? {
                return Err("vpn_route_overlap");
            }
        }
        let Some(dns) = dns else { return Ok(()) };
        if dns["enable"] == true
            && dns["enhanced-mode"].as_str().is_some_and(|s| s.eq_ignore_ascii_case("fake-ip"))
        {
            for range in [
                dns["fake-ip-range"].as_str().unwrap_or("198.18.0.1/16"),
                dns["fake-ip-range6"].as_str().filter(|_| dns["ipv6"] == true).unwrap_or(""),
            ] {
                if range.is_empty() {
                    continue;
                }
                let stock =
                    self.ipv4 == Self::default().ipv4 && parse(range) == parse("198.18.0.1/16");
                if !stock && overlaps(range)? {
                    return Err("vpn_fake_overlap");
                }
            }
        }
        Ok(())
    }

    pub fn targets(&self, dual: bool) -> Vec<String> {
        let mut dns = vec![format!("{}:53", self.dns4)];
        if dual {
            dns.push(format!("[{}]:53", self.dns6));
        }
        dns
    }
}

pub(crate) fn plan(input: &Value) -> Value {
    let dual = input["dual"].as_bool().unwrap_or(false);
    let validate = |a: &Addresses| a.check(dual, input.get("dns"), &input["exclude"]);
    let addresses: Result<Addresses, _> = serde_json::from_value(input["addresses"].clone());
    let error = match addresses {
        Ok(a) => match validate(&a) {
            Ok(()) => return json!({"addresses":a}),
            Err(error) => error,
        },
        Err(_) => "invalid_vpn_address",
    };
    let suggestion = [
        Addresses::default(),
        Addresses {
            ipv4: Ipv4Addr::new(10, 233, 0, 1),
            dns4: Ipv4Addr::new(10, 233, 0, 2),
            ipv6: Ipv6Addr::new(0xfdaf, 0x172, 0, 0, 0, 0, 0, 1),
            dns6: Ipv6Addr::new(0xfdaf, 0x172, 0, 0, 0, 0, 0, 2),
        },
    ]
    .into_iter()
    .find(|a| validate(a).is_ok());
    json!({"error":error,"suggestion":suggestion})
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn plan_checks_both_families_and_the_default_exception() {
        let mut input = json!({"addresses":{},"dual":true,"dns":{"enable":true,"enhanced-mode":"FAKE-IP","fake-ip-range":"198.18.0.0/16"}});
        assert_eq!(plan(&input)["addresses"]["dns4"], "198.18.0.2");
        input["addresses"] = json!({"ipv4":"198.18.1.1","dns4":"198.18.1.2"});
        assert_eq!(plan(&input)["error"], "vpn_fake_overlap");
        assert!(plan(&json!({"addresses":input["addresses"]}))["error"].is_null());
        assert!(plan(&json!({"addresses":input["addresses"],"dns":{"enhanced-mode":"redir-host"}}))["error"].is_null());
        for dns in [json!({"enable":true}), json!({"enable":false,"enhanced-mode":"fake-ip"})] {
            assert!(plan(&json!({"addresses":input["addresses"],"dns":dns}))["error"].is_null());
        }
        input["addresses"] = plan(&input)["suggestion"].clone();
        input["exclude"] = json!(["198.18.0.0/15"]);
        assert_eq!(plan(&input)["error"], "vpn_route_overlap");
        input["exclude"] = json!(["fdfe:dcba:9876::/64"]);
        assert_eq!(plan(&input)["error"], "vpn_route_overlap");
        input["dual"] = false.into();
        assert!(plan(&input)["error"].is_null());
        for ip in ["127.0.0.1", "0.0.0.0", "224.0.0.1", "10.0.0.0", "bad"] {
            input["addresses"] = json!({"ipv4":ip,"dns4":"10.0.0.3"});
            assert_eq!(plan(&input)["error"], "invalid_vpn_address");
        }
    }
}
