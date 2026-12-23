use super::*;
use std::os::fd::OwnedFd;

pub struct Vpn {
    pub(super) fd: OwnedFd,
    config: Value,
}

pub fn configure(config: &mut Value, vpn: Option<&Vpn>) {
    config["tun"] = vpn.map_or_else(|| json!({"enable":false}), |v| v.config.clone());
}

impl Core {
    pub async fn start_tun(&self, fd: OwnedFd, mtu: i32, ipv6: bool, hijack: bool) -> bool {
        let mut dns = if hijack {
            vec!["any:53"]
        } else {
            vec!["198.18.0.2:53"]
        };
        if ipv6 && !hijack {
            dns.push("[fdfe:dcba:9876::2]:53");
        }
        let config = json!({"enable":true,"mtu":mtu,"dns-hijack":dns,"auto-route":false});
        let mut state = self.state.lock().await;
        if state.engine.is_none() {
            return false;
        }
        let raw = state.config.clone();
        let picks = state.picks.clone();
        state.running = None;
        state.start_pending = true;
        state.vpn = Some(Vpn { fd, config });
        if self.apply(&mut state, raw, &picks, false).await.is_err() {
            state.vpn = None;
            state.start_pending = false;
            return false;
        }
        true
    }

    pub async fn stop_tun(&self) {
        let mut state = self.state.lock().await;
        if state.vpn.take().is_some() {
            state.running = None;
            state.start_pending = false;
            if let Some(engine) = &state.engine {
                engine.close_connections();
            }
        }
    }
}
