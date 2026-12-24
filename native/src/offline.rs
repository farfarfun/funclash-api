use super::*;
use funroute::{Destination, Network};
use std::net::IpAddr;

pub async fn compare(current: Value, picks: Value, request: &Value) -> Result<Value> {
    let port = u16::try_from(request["port"].as_u64().context("invalid_arguments")?)?;
    let ip = request["ip"].as_str().filter(|s| !s.is_empty());
    let host = request["host"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or(ip)
        .context("invalid_arguments")?;
    let target = Destination::new(host, port)?;
    let address = ip.map(str::parse::<IpAddr>).transpose()?;
    let network = match string(&request["network"])? {
        "tcp" => Network::Tcp,
        "udp" => Network::Udp,
        _ => bail!("invalid_arguments"),
    };
    let yaml = string(&request["candidate"])?;
    ensure!(yaml.len() <= 64 * 1024 * 1024, "invalid_arguments");
    let candidate = routing::read_mapping(yaml)?;
    let mut result = json!({});
    for (id, mut config, selected) in [
        ("current", current, &picks),
        ("candidate", candidate, &request["picks"]),
    ] {
        result[id] = evaluate(&mut config, selected, &target, address, network)
            .await
            .unwrap_or(Value::Null);
    }
    Ok(result)
}

async fn evaluate(
    config: &mut Value,
    picks: &Value,
    target: &Destination,
    ip: Option<IpAddr>,
    network: Network,
) -> Result<Value> {
    routing::normalize(config)?;
    for key in ["rule-providers", "proxy-providers"] {
        if let Some(providers) = config[key].as_object() {
            ensure!(
                providers.values().all(|v| v["type"] == "inline"),
                "provider data required"
            );
        }
    }
    config["profile"] = json!({"store-selected":false,"store-fake-ip":false});
    let engine = Engine::from_yaml(&config.to_string())?;
    routing::restore(picks, |group, member| engine.select(group, member));
    let route = engine.offline_route(target, ip, network).await?;
    let rules = if route.special_rules.is_empty() {
        &config["rules"]
    } else {
        &config["sub-rules"][&route.special_rules]
    };
    let rule = route
        .rule_index
        .and_then(|i| rules.get(i))
        .and_then(Value::as_str);
    Ok(json!({"index":route.rule_index.map(|i|i+1), "rule":rule,
        "group":route.target, "outbound":route.outbound}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn trial_compares_real_matches_and_declines_to_guess_missing_context() -> Result<()> {
        let mut req = json!({"host":"example.org.", "network":"tcp", "port":443,
            "candidate":r#"rules: ["AND,((NETWORK,TCP),(DST-PORT,443)),REJECT","MATCH,DIRECT"]"#});
        let current = json!({"rules":["DOMAIN-SUFFIX,example.org,Office","MATCH,REJECT"],
            "proxy-groups":[{"type":"select","name":"Office","proxies":["REJECT","DIRECT"]}]});
        let result = compare(current.clone(), json!({"Office":"DIRECT"}), &req).await?;
        assert_eq!(result["current"]["outbound"], "DIRECT");
        assert_eq!(result["current"]["group"], "Office");
        assert_eq!(result["candidate"]["outbound"], "REJECT");
        req["candidate"] = json!(r#"rules: ["IP-CIDR,192.0.2.0/24,REJECT","MATCH,DIRECT"]"#);
        assert!(compare(current.clone(), Value::Null, &req).await?["candidate"].is_null());
        req["ip"] = json!("192.0.2.12");
        let result = compare(current, Value::Null, &req).await?;
        assert_eq!(result["candidate"]["index"], 1);
        assert_eq!(result["current"]["group"], "Office");
        req["candidate"] = json!(r#"rules: ["PROCESS-NAME,foo,DIRECT","MATCH,REJECT"]"#);
        assert!(compare(Value::Null, Value::Null, &req).await?["candidate"].is_null());
        Ok(())
    }
}
