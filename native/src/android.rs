use super::*;
use std::os::fd::OwnedFd;

pub struct Vpn {
    pub(super) fd: OwnedFd,
    config: Value,
    addresses: funclash_common::vpn::Addresses,
    ipv6: bool,
}

pub fn configure(config: &mut Value, vpn: Option<&Vpn>) -> Result<()> {
    if let Some(vpn) = vpn {
        vpn.addresses
            .validate(vpn.ipv6, &config["dns"], &Value::Null)
            .map_err(anyhow::Error::msg)?;
    }
    config["tun"] = vpn.map_or_else(|| json!({"enable":false}), |v| v.config.clone());
    Ok(())
}

impl Core {
    pub async fn start_tun(
        &self,
        fd: OwnedFd,
        mtu: i32,
        ipv6: bool,
        hijack: bool,
        data: &[u8],
    ) -> bool {
        let Ok(mut settings) = serde_json::from_slice::<Value>(data) else { return false };
        if settings["stack"] != "mips"
            || !matches!(settings["congestion-controller"].as_str(), Some("cubic" | "reno"))
        {
            return false;
        }
        let Ok(addresses) = serde_json::from_value::<funclash_common::vpn::Addresses>(settings["addresses"].take()) else {
            return false;
        };
        let dns = if hijack {
            vec!["any:53".to_string()]
        } else {
            addresses.targets(ipv6)
        };
        let config = json!({"enable":true,"mtu":mtu,"dns-hijack":dns,"auto-route":false,
            "stack":settings["stack"], "congestion-controller":settings["congestion-controller"]});
        let mut state = self.state.lock().await;
        if state.engine.is_none()
            || addresses
                .validate(ipv6, &state.config["dns"], &Value::Null)
                .is_err()
        {
            return false;
        }
        let raw = state.config.clone();
        let picks = state.picks.clone();
        state.stop_sampling();
        state.start_pending = true;
        state.vpn = Some(Vpn {
            fd,
            config,
            addresses,
            ipv6,
        });
        if self.apply(&mut state, raw, &picks, None).await.is_err() {
            state.vpn = None;
            state.start_pending = false;
            return false;
        }
        true
    }

    pub async fn stop_tun(&self) {
        let mut state = self.state.lock().await;
        if state.vpn.take().is_some() {
            state.stop_sampling();
            state.start_pending = false;
            if let Some(engine) = &state.engine {
                engine.close_connections();
            }
        }
    }
}
