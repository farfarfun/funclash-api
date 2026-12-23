#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PanelPermission {
    OwnerRead,
    OwnerWrite,
    Read,
    Write,
}

fn shared(method: &str) -> Option<PanelPermission> {
    use PanelPermission::*;
    Some(match method {
        "panel.getStartTime" | "getProxies" | "getTraffic" | "getTotalTraffic"
        | "getTrafficSnapshot" => Read,
        "panel.activateProfile"
        | "panel.selectProxy"
        | "panel.setRunning"
        | "panel.applyProfile"
        | "panel.restartCore" => Write,
        _ => return None,
    })
}

pub fn permission(method: &str) -> Option<PanelPermission> {
    use PanelPermission::*;
    Some(match method {
        "panel.audit" | "panel.devices" => OwnerRead,
        "panel.pair" | "panel.revoke" => OwnerWrite,
        "panel.activity"
        | "panel.getProviders"
        | "panel.getDnsOverrides"
        | "panel.getAddedRules"
        | "panel.delays" => Read,
        "panel.setWebDav"
        | "panel.setWebDavAuto"
        | "panel.backupSubscriptions"
        | "panel.restoreSubscriptions"
        | "panel.updateProvider"
        | "panel.editSubscription"
        | "panel.importSubscription"
        | "panel.updateSubscription"
        | "panel.rollbackSubscription"
        | "panel.deleteSubscription"
        | "panel.setDnsOverrides"
        | "panel.setAddedRules"
        | "panel.setMode" => Write,
        _ => return shared(method),
    })
}

pub fn desktop_allows(method: &str) -> bool {
    shared(method).is_some()
        || matches!(
            method,
            "panel.nextProfileId"
                | "getIsInit"
                | "forceGc"
                | "validateConfig"
                | "decryptConfig"
                | "validateProxies"
                | "validateFilters"
                | "convertProxies"
                | "encodeShareLinks"
                | "decodeShareLinks"
                | "getConfig"
                | "dumpRuleSet"
                | "compileRuleSet"
                | "asyncTestDelay"
                | "probe"
                | "outboundIp"
                | "serviceCheck"
                | "getConnections"
                | "getConnectionCount"
                | "closeConnections"
                | "closeConnection"
                | "getExternalProviders"
                | "getExternalProvider"
                | "updateGeoData"
                | "updateExternalProvider"
                | "sideLoadExternalProvider"
                | "getMemoryStats"
                | "clearEffect"
                | "watchRoute"
        )
}

pub fn accepts_target(method: &str, id: &str, active: Option<&str>, profiles: &[String]) -> bool {
    match method {
        "panel.selectProxy" => Some(id) == active,
        "panel.activateProfile" => profiles.iter().any(|profile| profile == id),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_share_only_the_common_commands() {
        for name in [
            "getTrafficSnapshot",
            "panel.selectProxy",
            "panel.applyProfile",
        ] {
            assert!(desktop_allows(name) && permission(name).is_some());
        }
        for name in ["getConfig", "decryptConfig", "panel.nextProfileId", "probe"] {
            assert!(desktop_allows(name) && permission(name).is_none());
        }
        for name in [
            "panel.devices",
            "panel.pair",
            "panel.revoke",
            "panel.setWebDav",
        ] {
            assert!(!desktop_allows(name) && permission(name).is_some());
        }
        for name in [
            "panel.shutdown",
            "shutdown",
            "resetTraffic",
            "changeProxy",
            "setupConfig",
            "crash",
        ] {
            assert!(!desktop_allows(name) && permission(name).is_none());
        }
    }

    #[test]
    fn active_and_available_profiles_are_distinct_and_ids_are_exact() {
        let ids = [
            "369053277628665856".to_owned(),
            "369053277628665857".to_owned(),
        ];
        let active = Some(ids[0].as_str());
        assert!(accepts_target(
            "panel.activateProfile",
            &ids[1],
            active,
            &ids
        ));
        assert!(!accepts_target("panel.selectProxy", &ids[1], active, &ids));
        assert!(accepts_target("panel.selectProxy", &ids[0], active, &ids));
        assert!(!accepts_target(
            "panel.activateProfile",
            "missing",
            active,
            &ids
        ));
        assert!(!accepts_target("panel.selectProxy", "", None, &ids));
    }
}
