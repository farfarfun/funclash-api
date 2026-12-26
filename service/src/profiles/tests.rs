use super::*;

#[test]
fn update_interval_accepts_the_native_ten_digit_range() {
    for minutes in [0_i64, 525_601, 9_999_999_999, 10_000_000_000] {
        let settings: Settings = serde_json::from_value(json!({"intervalMinutes":minutes})).unwrap();
        assert_eq!(settings.validate("https://example.org").is_ok(), matches!(minutes, 525_601 | 9_999_999_999));
    }
}

const YAML: &str = r#"
mixed-port: 1
allow-lan: true
external-controller: 0.0.0.0:9999
tun: {enable: true}
dns: {enable: true, listen: '0.0.0.0:53', nameserver: ['1.1.1.1']}
proxies:
  - {name: Tokyo, type: socks5, server: 127.0.0.1, port: 9020}
  - {name: Paris, type: socks5, server: 127.0.0.1, port: 9021}
proxy-groups:
  - {name: Work, type: select, proxies: [Tokyo, Paris]}
  - {name: Auto, type: url-test, proxies: [Paris, Tokyo]}
  - {name: Backup, type: fallback, proxies: [Work, Auto]}
rules: ['DOMAIN,例子.com,Work', 'MATCH,Backup']
"#;

fn profile(text: &str) -> Result<Profile> {
    let (nodes, mut routing) = Profile::decode(text)?;
    Profile::validate(&nodes, &mut routing)?;
    Ok(serde_json::from_value(json!({
        "id": "1", "label": "Test", "updated": 1, "url": "https://example.org/private",
        "nodes": nodes, "routing": routing, "picks": {}
    }))?)
}

#[test]
fn routing_preserves_rules_without_opening_ports() -> Result<()> {
    let profile = profile(YAML)?;
    let config = profile.config("rule", 7890)?;
    assert_eq!(config["mixed-port"], 7890);
    assert_eq!(config["allow-lan"], false);
    assert_eq!(config["bind-address"], "127.0.0.1");
    assert!(config.get("tun").is_none());
    assert!(config.get("external-controller").is_none());
    assert!(config["dns"].get("listen").is_none());
    assert_eq!(config["dns"]["nameserver"], json!(["1.1.1.1"]));
    assert_eq!(
        config["rules"],
        json!(["DOMAIN,xn--fsqu00a.com,Work", "MATCH,Backup"])
    );
    assert!(profile.summary().get("routing").is_none());
    assert!(
        self::profile(&format!(
            "{YAML}\nrule-providers: {{local: {{type: file, path: secret}}}}"
        ))
        .is_err()
    );
    Ok(())
}

#[test]
fn default_group_avoids_node_names_and_matches_the_generated_rule() -> Result<()> {
    let profile = profile("proxies: [{name: Proxy, type: socks5, server: 127.0.0.1, port: 9020}]")?;
    let config = profile.config("rule", 7890)?;
    assert_eq!(config["rules"][0], "MATCH,Proxy-2");
    let engine = Engine::from_yaml(&config.to_string())?;
    assert_eq!(
        profile.proxies(&engine)["all"],
        json!(["GLOBAL", "Proxy-2"])
    );
    assert_eq!(engine.selected("Proxy-2").as_deref(), Some("Proxy"));
    Ok(())
}

#[test]
fn legacy_and_link_subscriptions_keep_the_default_selector() -> Result<()> {
    let mut old = serde_json::to_value(profile("socks5://127.0.0.1:9020#Local")?)?;
    old.as_object_mut().unwrap().remove("routing");
    let legacy: Profile = serde_json::from_value(old)?;
    let config = legacy.config("global", 7890)?;
    let engine = Engine::from_yaml(&config.to_string())?;
    assert_eq!(legacy.proxies(&engine)["all"], json!(["GLOBAL", "Proxy"]));
    assert_eq!(config["rules"], json!(["MATCH,Proxy"]));
    assert_eq!(engine.selected("Proxy").as_deref(), Some("Local"));
    Ok(())
}

#[tokio::test]
async fn validate_inactive_profiles_and_remove_stale_choices() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut current = Profiles::load(root.path(), [1; 32]).await?;
    current.insert(profile(YAML)?)?;
    let mut batch = current.clone();
    for name in ["valid", "invalid"] {
        let mut item = profile(YAML)?;
        item.url = format!("https://example.org/{name}");
        batch.insert(item)?;
    }
    let last = batch.profiles.last_mut().unwrap();
    Arc::make_mut(&mut last.routing)["rules"] = json!(["MATCH,Missing"]);
    assert!(batch.prepare(&current, 7890, false).await.is_err());
    let mut refreshed = current.clone();
    refreshed.profiles[0].picks = json!({"Work":"Missing","Auto":"Tokyo","Removed":"Paris"});
    let engine = refreshed.prepare(&current, 7890, true).await?.unwrap();
    assert_eq!(refreshed.profiles[0].picks, json!({"Auto":"Tokyo"}));
    assert_eq!(engine.selected("Work").as_deref(), Some("Tokyo"));
    Ok(())
}

#[tokio::test]
async fn inline_providers_supply_groups_and_rules() -> Result<()> {
    let profile = profile(
        r#"
proxy-providers:
  nodes:
    type: inline
    payload:
      - {name: Office, type: socks5, server: 127.0.0.1, port: 9020}
proxy-groups:
  - {name: Team, type: select, use: [nodes]}
rule-providers:
  domains: {type: inline, behavior: domain, payload: [example.org]}
rules: ['RULE-SET,domains,Team', 'MATCH,DIRECT']
"#,
    )?;
    let engine = profile.engine("rule", 7890, None).await?;
    assert_eq!(engine.selected("Team").as_deref(), Some("Office"));
    Ok(())
}

async fn respond(mut socket: tokio::net::TcpStream, body: &str) -> std::io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut request = [0; 4096];
    assert!(socket.read(&mut request).await? > 0);
    let response = format!(
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    socket.write_all(response.as_bytes()).await
}

async fn serve<const N: usize>(
    responses: impl FnOnce(&str) -> [String; N],
) -> Result<(String, tokio::task::JoinHandle<std::io::Result<()>>)> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/sub", listener.local_addr()?);
    let bodies = responses(&url);
    let server = tokio::spawn(async move {
        for body in bodies {
            respond(listener.accept().await?.0, &body).await?;
        }
        Ok::<_, std::io::Error>(())
    });
    Ok((url, server))
}

#[tokio::test]
async fn picks_survive_restart_and_invalid_refresh() -> Result<()> {
    let root = tempfile::tempdir()?;
    let open = || {
        Service::open(
            root.path().to_owned(),
            7890,
            [7; 32],
            #[cfg(unix)]
            None,
        )
    };
    let (url, server) = serve(|_| {
        [
            YAML.to_owned(),
            YAML.to_owned(),
            YAML.replace("9020", "9030"),
            YAML.replace("MATCH,Backup", "MATCH,Missing"),
        ]
    })
    .await?;
    let service = open().await?;
    service
        .call("panel.importSubscription", &json!({"url":url}))
        .await?;
    let id = service.updates.borrow()["active"].clone();
    let mut probes = json!({"profileId":id, "nodes":["absent", "absent"]});
    assert_eq!(
        service.call("panel.delays", &probes).await?,
        json!({"absent":null})
    );
    probes["details"] = json!(true);
    assert_eq!(
        service.call("panel.delays", &probes).await?,
        json!({"absent":-2})
    );
    probes["nodes"] = json!(["a", "b", "c", "d", "e", "f", "g"]);
    assert!(service.call("panel.delays", &probes).await.is_err());
    let history = service
        .call("getTotalTraffic", &json!({"history":false}))
        .await?;
    assert_eq!(history, json!([]));
    assert_eq!(
        service.call("getTotalTraffic", &json!({"history":true})).await?,
        json!([])
    );
    assert!(service.call("getTotalTraffic", &json!({"history":1})).await.is_err());
    for proxy in [true, false] {
        let args = json!(proxy);
        let sample = service.call("getTrafficSnapshot", &args).await?;
        assert_eq!(sample["rate"], service.call("getTraffic", &args).await?);
        assert_eq!(sample["total"], service.call("getTotalTraffic", &args).await?);
    }
    let groups = service.call("getProxies", &Value::Null).await?;
    assert_eq!(groups["all"], json!(["GLOBAL", "Work", "Auto", "Backup"]));
    let automatic = json!({"profileId":id,"group":"Auto","proxy":"Tokyo"});
    service.call("panel.selectProxy", &automatic).await?;
    assert_eq!(service.updates.borrow()["profiles"][0]["picks"]["Auto"], "Tokyo");
    for (group, proxy) in [("Work", ""), ("Auto", "missing")] {
        let invalid = json!({"profileId":id,"group":group,"proxy":proxy});
        assert!(service.call("panel.selectProxy", &invalid).await.is_err());
    }
    let clear = json!({"profileId":id,"group":"Auto","proxy":""});
    service.call("panel.selectProxy", &clear).await?;
    assert_eq!(service.updates.borrow()["profiles"][0]["picks"], json!({}));
    service
        .call(
            "panel.selectProxy",
            &json!({"profileId":id,"group":"Work","proxy":"Paris"}),
        )
        .await?;
    let fixture:Value=serde_json::from_str(include_str!("../../../profile/tests/fixtures/panel-policy.json"))?;
    let mut changed=service.updates.subscribe();
    let edit = json!({"profileId":id, "revision":0, "rules":fixture["rules"]});
    let bad = json!({"profileId":id,"revision":0,"rules":fixture["invalidRules"]});
    assert!(service.call("panel.setAddedRules",&bad).await.is_err());
    assert!(!changed.has_changed()?);
    service.call("panel.setAddedRules", &edit).await?;
    assert!(service.call("panel.setAddedRules", &edit).await.is_err());
    let invalid = json!({"profileId":id, "revision":1, "rules":["DOMAIN,work.example,Missing"]});
    assert!(service.call("panel.setAddedRules", &invalid).await.is_err());
    assert!(changed.has_changed()?);
    changed.borrow_and_update();
    let bad = json!({"profileId":id,"revision":0,"dns":fixture["invalidDns"]});
    assert!(service.call("panel.setDnsOverrides",&bad).await.is_err());
    assert!(!changed.has_changed()?);
    let dns = json!({"profileId":id, "revision":0, "dns":fixture["dns"]});
    service.call("panel.setDnsOverrides", &dns).await?;
    assert!(changed.has_changed()?);
    changed.borrow_and_update();
    assert!(service.call("panel.setDnsOverrides", &dns).await.is_err());
    assert!(!changed.has_changed()?);
    service.call("panel.updateSubscription", &id).await?;
    assert_eq!(service.updates.borrow()["profiles"][0]["canRollback"], false);
    service.call("panel.updateSubscription", &id).await?;
    let before = fs::read(root.path().join("profiles.enc"))?;
    assert!(service.call("panel.updateSubscription", &id).await.is_err());
    server.await??;
    assert_eq!(
        service.call("getProxies", &Value::Null).await?["proxies"]["Work"]["now"],
        "Paris"
    );
    assert_eq!(fs::read(root.path().join("profiles.enc"))?, before);
    let summary = service.updates.borrow()["profiles"][0].clone();
    assert_eq!(summary["canRollback"], true);
    let stale = json!({"profileId":id, "updated":0});
    assert!(
        service
            .call("panel.rollbackSubscription", &stale)
            .await
            .is_err()
    );
    let restore = json!({"profileId":id, "updated":summary["updated"]});
    service.call("panel.rollbackSubscription", &restore).await?;
    assert_eq!(
        service.updates.borrow()["profiles"][0]["canRollback"],
        false
    );
    assert!(
        service
            .call("panel.rollbackSubscription", &restore)
            .await
            .is_err()
    );
    drop(service);
    let restored = open().await?;
    assert_eq!(restored.updates.borrow()["profiles"][0]["picks"], json!({"Work":"Paris"}));
    assert_eq!(
        restored.call("panel.getDnsOverrides", &id).await?,
        json!({"revision":1,"dns":dns["dns"]})
    );
    assert_eq!(
        restored.call("panel.getAddedRules", &id).await?,
        json!({"revision":1, "rules":fixture["rules"]})
    );
    assert_eq!(
        restored.call("getProxies", &Value::Null).await?["proxies"]["Work"]["now"],
        "Paris"
    );
    Ok(())
}

#[tokio::test]
async fn edits_are_ordered_versioned_and_survive_refresh() -> Result<()> {
    let mut first = profile(YAML)?;
    let edit = json!({"revision":0,"rules":["DOMAIN,local.test,DIRECT","IP-CIDR,192.0.2.0/24,MATCH,no-resolve"]});
    first.set_rules(&edit)?;
    assert!(first.set_rules(&edit).is_err());
    let mut refreshed = profile(&YAML.replace("MATCH,Backup", "MATCH,Work"))?;
    refreshed.retain_edits(&first);
    assert_eq!(refreshed.rules()["revision"], 1);
    let config = refreshed.config("rule", 7890)?;
    assert_eq!(config["rules"][0], "DOMAIN,local.test,DIRECT");
    assert_eq!(config["rules"][1], "IP-CIDR,192.0.2.0/24,Work,no-resolve");
    assert_eq!(config["rules"][3], "MATCH,Work");
    refreshed.engine("rule", 7890, None).await?;
    Ok(())
}

#[test]
fn overrides_only_replace_policy_targets_and_keep_the_original_rules() -> Result<()> {
    let mut profile = profile(YAML)?;
    Arc::make_mut(&mut profile.routing)["rules"] = json!([
        "MATCH,first",
        " match , Work ,extra",
        "MATCH, ",
        "DOMAIN,x,DIRECT"
    ]);
    let edit = json!({"revision":0,"rules":[
        "IP-CIDR,MATCH, match ,src,no-resolve",
        "SUB-RULE,(NETWORK,TCP),MATCH",
        "AND,((NETWORK,TCP),(DOMAIN,MATCH)),MATCH",
        "DOMAIN-REGEX,^a{1,3}$,MATCH",
        "DOMAIN,MATCH,DIRECT",
        "MATCH,MATCH"
    ]});
    profile.set_rules(&edit)?;
    let config = profile.config("rule", 7890)?;
    assert_eq!(config["rules"][0], "IP-CIDR,MATCH,Work,src,no-resolve");
    assert_eq!(config["rules"][1], "SUB-RULE,(NETWORK,TCP),MATCH");
    assert_eq!(
        config["rules"][2],
        "AND,((NETWORK,TCP),(DOMAIN,MATCH)),Work"
    );
    assert_eq!(config["rules"][3], "DOMAIN-REGEX,^a{1,3}$,Work");
    assert_eq!(config["rules"][4], "DOMAIN,MATCH,DIRECT");
    assert_eq!(config["rules"][5], "MATCH,Work");
    assert_eq!(config["rules"][6], "MATCH,first");
    assert_eq!(profile.rules()["rules"], edit["rules"]);
    Arc::make_mut(&mut profile.routing)["rules"] = json!(["DOMAIN,x,DIRECT"]);
    assert!(profile.config("rule", 7890).is_err());
    profile.set_rules(&json!({"revision":1,"rules":["DOMAIN,MATCH,DIRECT"]}))?;
    assert_eq!(
        profile.config("rule", 7890)?["rules"][0],
        "DOMAIN,MATCH,DIRECT"
    );
    Ok(())
}

#[test]
fn dns_overrides_merge_and_clear_without_exposing_subscription_dns() -> Result<()> {
    let mut profile = profile(YAML)?;
    assert_eq!(profile.dns_overrides(), json!({"revision":0,"dns":{}}));
    for dns in [
        json!({"listen":"0.0.0.0:53"}),
        json!({"listen-routing-mark":1}),
        json!({"nameserver":false}),
    ] {
        assert!(profile.set_dns(&json!({"revision":0,"dns":dns})).is_err());
    }
    profile.set_dns(&json!({"revision":0,"dns":{"ipv6":true}}))?;
    let config = profile.config("rule", 7890)?;
    assert_eq!(config["dns"]["enable"], true);
    assert_eq!(config["dns"]["ipv6"], true);
    assert_eq!(config["dns"]["nameserver"], json!(["1.1.1.1"]));
    profile.set_dns(&json!({"revision":1,"dns":{}}))?;
    assert!(profile.config("rule", 7890)?["dns"].get("ipv6").is_none());
    Ok(())
}

#[tokio::test]
async fn provider_snapshots_survive_failed_refresh_and_offline_restart() -> Result<()> {
    let root = tempfile::tempdir()?;
    let open = || {
        Service::open(
            root.path().to_owned(),
            7890,
            [9; 32],
            #[cfg(unix)]
            None,
        )
    };
    let (url, server) = serve(|url| {
        let sub = format!(
            r#"
proxy-providers:
  nodes:
    type: http
    url: {url}/nodes
    path: ../../ignored
    interval: 60
    override: {{additional-prefix: 'Test-'}}
rule-providers:
  list: {{type: http, url: {url}/rules, behavior: domain, format: text}}
rules: ['RULE-SET,list,Proxy', 'MATCH,DIRECT']
"#
        );
        let nodes = "socks5://127.0.0.1:9020#Office";
        let rules = "# comment\n// ignored\nexample.org\n";
        [
            sub.clone(),
            nodes.into(),
            rules.into(),
            sub.clone(),
            nodes.replace("Office", "Home"),
            rules.into(),
            sub,
            nodes.into(),
            "# empty".into(),
        ]
    })
    .await?;
    let service = open().await?;
    service
        .call("panel.importSubscription", &json!({"url":url}))
        .await?;
    let id = service.updates.borrow()["active"].clone();
    assert_eq!(
        service.call("getProxies", &Value::Null).await?["proxies"]["Proxy"]["now"],
        "Test-Office"
    );
    service.call("panel.updateSubscription", &id).await?;
    let before = fs::read(root.path().join("profiles.enc"))?;
    assert!(service.call("panel.updateSubscription", &id).await.is_err());
    server.await??;
    assert_eq!(before, fs::read(root.path().join("profiles.enc"))?);
    drop(service);
    let data = Profiles::load(root.path(), [9; 32]).await?;
    let routing = &data.profiles[0].routing;
    assert_eq!(
        routing["rule-providers"]["list"]["payload"],
        json!(["example.org"])
    );
    assert!(routing["proxy-providers"]["nodes"].get("path").is_none());
    assert!(routing["proxy-providers"]["nodes"].get("url").is_none());
    let restored = open().await?;
    assert_eq!(
        restored.call("getProxies", &Value::Null).await?["proxies"]["Proxy"]["now"],
        "Test-Home"
    );
    Ok(())
}

#[tokio::test]
async fn provider_download_respects_configured_limit() -> Result<()> {
    let (url, server) = serve(|_| ["socks5://127.0.0.1:9020#Office".into()]).await?;
    let mut config = json!({"proxy-providers":{"nodes":{"type":"http","url":url,"size-limit":10}}});
    let error = providers::resolve(&mut config, &Url::parse(&url)?, None)
        .await
        .unwrap_err();
    server.await??;
    assert_eq!(error.to_string(), "provider too large");
    Ok(())
}

#[tokio::test]
async fn disabling_updates_discards_queued_and_inflight_providers_but_allows_manual_refresh() -> Result<()> {
    let root = tempfile::tempdir()?;
    let service = Service::open(root.path().to_owned(), 7890, [4; 32], #[cfg(unix)] None).await?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/sub", listener.local_addr()?);
    let config = format!("proxy-providers:\n  work: {{type: http, url: {url}/nodes, interval: 1}}");
    let import = json!({"url":url});
    let accept = || async {
        let (socket, _) = timeout(Duration::from_secs(5), listener.accept()).await??;
        Ok::<_, anyhow::Error>(socket)
    };
    tokio::try_join!(service.call("panel.importSubscription", &import), async {
        respond(accept().await?, &config).await?;
        respond(accept().await?, "socks5://127.0.0.1:9020#Old").await?;
        Ok(())
    })?;
    let profile = service.state.lock().await.data.profiles[0].clone();
    let args = profile.due_providers(u64::MAX).pop().unwrap();
    let update = "panel.updateProvider";
    let scheduled = Some(profile.updated);
    assert_eq!(service.dispatch(update, &args, Some(0)).await?, false);
    let (result, before) = tokio::try_join!(service.dispatch(update, &args, scheduled), async {
        let pending = accept().await?;
        let edit = json!({"id":profile.id, "label":"Work", "settings":{"autoUpdate":false}});
        service.call("panel.editSubscription", &edit).await?;
        let before = fs::read(root.path().join("profiles.enc"))?;
        respond(pending, "socks5://127.0.0.1:9020#Late").await?;
        Ok(before)
    })?;
    assert_eq!(result, false);
    assert_eq!(service.dispatch(update, &args, scheduled).await?, false);
    assert_eq!(fs::read(root.path().join("profiles.enc"))?, before);
    let (manual, _) = tokio::try_join!(service.call(update, &args), async {
        respond(accept().await?, "socks5://127.0.0.1:9020#Manual").await?;
        Ok(())
    })?;
    assert_eq!(manual, true);
    assert_eq!(service.call("getProxies", &Value::Null).await?["proxies"]["Proxy"]["now"], "Manual");
    let edit = json!({"id":profile.id, "label":"Work", "settings":{"autoUpdate":true}});
    service.call("panel.editSubscription", &edit).await?;
    for remove in [false, true] {
        let current = service.state.lock().await.data.profiles[0].clone();
        let args = current.due_providers(u64::MAX).pop().unwrap();
        let (late, before) = tokio::join!(service.dispatch(update, &args, scheduled), async {
            let pending = accept().await?;
            if remove {
                service.call("panel.deleteSubscription", &json!(profile.id)).await?;
            } else {
                tokio::try_join!(service.call(update, &args), async {
                    respond(accept().await?, "socks5://127.0.0.1:9020#First").await?;
                    Ok(())
                })?;
            }
            let before = fs::read(root.path().join("profiles.enc"))?;
            respond(pending, "socks5://127.0.0.1:9020#Late").await?;
            Ok::<_, anyhow::Error>(before)
        });
        assert!(late.is_err());
        assert_eq!(fs::read(root.path().join("profiles.enc"))?, before?);
    }
    Ok(())
}

#[tokio::test]
async fn failed_refreshes_back_off_by_source_and_revision() -> Result<()> {
    let root = tempfile::tempdir()?;
    let service = Service::open(root.path().to_owned(), 7890, [4; 32], #[cfg(unix)] None).await?;
    let mut failures = RefreshFailures::new();
    let update = "panel.updateProvider";
    let job = |id: &str, kind: &str, version| {
        (version, json!({"profileId":id, "type":kind, "name":"work", "updated":1}))
    };
    let proxy = job("1", "Proxy", 1);
    let rule = job("1", "Rule", 1);
    let other = job("2", "Proxy", 1);
    let due = vec![proxy.clone(), rule.clone(), other.clone()];
    let start = now();
    service.refresh_due(update, due.clone(), &mut failures, start).await;
    assert_eq!(failures.len(), 3);
    let retry = failures[&proxy].1;
    assert!(retry >= start + 60_000);
    service.refresh_due(update, due, &mut failures, retry - 1).await;
    assert_eq!(failures[&proxy], (1, retry));
    service.refresh_due(update, vec![proxy.clone()], &mut failures, retry).await;
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[&proxy].0, 2);
    assert!(failures[&proxy].1 >= start + 120_000);
    failures.insert(proxy.clone(), (10, 0));
    let capped = now();
    service.refresh_due(update, vec![proxy.clone()], &mut failures, capped).await;
    assert!((capped + 960_000..=now() + 960_000).contains(&failures[&proxy].1));
    let replacement = job("1", "Proxy", 2);
    service.refresh_due(update, vec![replacement.clone()], &mut failures, start).await;
    assert_eq!(failures[&replacement].0, 1);
    service.refresh_due(update, vec![], &mut failures, start).await;
    assert!(failures.is_empty());
    Ok(())
}

#[tokio::test]
async fn conditional_refresh_reuses_cached_payload_without_reloading_or_leaking_tags() -> Result<()>
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/profile", listener.local_addr()?);
    let body = format!(
        "proxy-providers:\n  team: {{type: http, url: {url}/nodes}}\nrules: ['MATCH,Proxy']"
    );
    let server = tokio::spawn(async move {
        for (path, expected, tag, data) in [
            ("/profile", false, "root", body.as_str()),
            (
                "/profile/nodes",
                false,
                "nodes",
                "socks5://127.0.0.1:9020#Office",
            ),
            ("/profile", true, "root", ""),
            ("/profile/nodes", true, "nodes", ""),
            ("/profile/nodes", true, "nodes", ""),
            ("/profile", true, "root", ""),
            ("/profile/nodes", true, "nodes", "socks5://127.0.0.1:9030#New"),
            ("/profile", true, "root", body.as_str()),
            ("/profile/nodes", true, "nodes", ""),
            ("/different", false, "root", ""),
        ] {
            let (mut socket, _) = listener.accept().await?;
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") && request.len() < 8192 {
                request.push(socket.read_u8().await?);
            }
            let headers = std::str::from_utf8(&request)?.to_lowercase();
            assert!(headers.starts_with(&format!("get {path} ")));
            assert_eq!(headers.contains("if-none-match:"), expected);
            if expected {
                assert!(headers.contains(&format!("if-none-match: \"{tag}\"")));
            }
            let status = if data.is_empty() {
                "304 Not Modified"
            } else {
                "200 OK"
            };
            let quota = if expected { "" } else { "Subscription-Userinfo: upload=10; download=20; total=1000\r\n" };
            socket.write_all(format!("HTTP/1.1 {status}\r\n{quota}ETag: \"{tag}\"\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{data}",data.len()).as_bytes()).await?;
        }
        Ok::<_, anyhow::Error>(())
    });
    let client = Engine::from_yaml("rules: ['MATCH,DIRECT']")?;
    let old = Profile::download(&client, &url, "test").await?;
    let mut next = Profile::fetch(&client, &url, "test", Some(&old)).await?;
    assert_eq!(old.summary()["quota"]["sample"]["at"], old.updated / 1000);
    assert_eq!(next.quota, old.quota);
    let mut legacy = old.clone();
    legacy.quota.as_mut().unwrap().as_object_mut().unwrap().remove("sample");
    legacy.updated = next.updated.saturating_sub(3_600_000);
    let mut fresh = next.clone();
    fresh.quota.as_mut().unwrap()["download"] = json!(30);
    fresh.observe_quota(&legacy);
    assert_eq!(fresh.summary()["quota"]["sample"]["baseAt"], fresh.updated / 1000);
    assert!(old.same_config(&next));
    let args = next.providers()[0].clone();
    next.refresh_provider(&args).await?;
    assert!(old.same_config(&next));
    assert!(next.refresh_provider(&args).await.is_err());
    let changed = Profile::fetch(&client, &url, "test", Some(&next)).await?;
    assert!(!old.same_config(&changed));
    assert!(changed.routing.to_string().contains("New"));
    let full = Profile::fetch(&client, &url, "test", Some(&changed)).await?;
    assert!(changed.same_config(&full));
    assert!(!next.summary().to_string().contains("etag"));
    assert!(
        Profile::fetch(
            &client,
            &url.replace("/profile", "/different"),
            "test",
            Some(&old)
        )
        .await
        .is_err()
    );
    server.await??;
    Ok(())
}

#[tokio::test]
async fn refresh_one_provider_keeps_siblings_and_rejects_stale_requests() -> Result<()> {
    let root = tempfile::tempdir()?;
    let open = || {
        Service::open(
            root.path().to_owned(),
            7890,
            [4; 32],
            #[cfg(unix)]
            None,
        )
    };
    let (url,server) = serve(|url| [
        format!(r#"
proxy-providers:
  work: {{type: http, url: {url}/nodes?token=secret, interval: 120, header: {{Authorization: [private]}}}}
rule-providers:
  work: {{type: http, url: {url}/rules, behavior: domain, format: text}}
rules: ['RULE-SET,work,Proxy', 'MATCH,DIRECT']
"#),
        "socks5://127.0.0.1:9020#Office".into(),
        "example.org".into(),
        "socks5://127.0.0.1:9020#Home".into(),
        "socks5://127.0.0.1:9020#Home".into(),
        "# empty".into(),
        "# empty".into(),
        "socks5://127.0.0.1:9020#Second".into(),
        "updated.example.org".into(),
    ]).await?;
    let service = open().await?;
    service
        .call("panel.importSubscription", &json!({"url":url}))
        .await?;
    let snapshot = service.updates.borrow().clone();
    let id = &snapshot["active"];
    assert_eq!(snapshot["profiles"][0]["hasProviders"], true);
    let rows = service.call("panel.getProviders", id).await?;
    for data in [&snapshot, &rows] {
        assert!(!data.to_string().contains("secret"));
        assert!(!data.to_string().contains("private"));
    }
    let data = Profiles::load(root.path(), [4; 32]).await?;
    let profile = &data.profiles[0];
    let time = rows[0]["updated"].as_u64().unwrap();
    assert!(profile.due_providers(time + 119999).is_empty());
    let due = profile.due_providers(time + 120000);
    assert_eq!(due.len(), 1);
    drop(service);
    let service = open().await?;
    service.call("panel.updateProvider", &due[0]).await?;
    assert!(service.call("panel.updateProvider", &due[0]).await.is_err());
    let next = service.call("panel.getProviders", id).await?;
    assert_ne!(next[0]["updated"], rows[0]["updated"]);
    assert_eq!(next[1], rows[1]);
    assert_eq!(
        service.updates.borrow()["profiles"][0]["updated"],
        profile.updated
    );
    let original = service.state.lock().await.data.get(string(id)?)?.clone();
    let repeat = json!({"profileId":id,"type":"Proxy","name":"work","updated":next[0]["updated"]});
    service.call("panel.updateProvider", &repeat).await?;
    let refreshed = service.state.lock().await.data.get(string(id)?)?.clone();
    assert!(refreshed.same_config(&original));
    assert!(!refreshed.same_routing(&original));
    assert!(service.call("panel.updateProvider", &repeat).await.is_err());
    let before = fs::read(root.path().join("profiles.enc"))?;
    let rule = json!({"profileId":id,"type":"Rule","name":"work","updated":rows[1]["updated"]});
    assert!(service.call("panel.updateProvider", &rule).await.is_err());
    assert_eq!(before, fs::read(root.path().join("profiles.enc"))?);
    assert_eq!(
        service.call("getProxies", &Value::Null).await?["proxies"]["Proxy"]["now"],
        "Home"
    );
    let mut failures = RefreshFailures::new();
    let proxy = refreshed.due_providers(u64::MAX).pop().unwrap();
    let failed = (profile.updated, rule);
    let jobs = vec![failed.clone(), (profile.updated, proxy)];
    service.refresh_due("panel.updateProvider", jobs, &mut failures, now()).await;
    assert_eq!(failures.len(), 1);
    let retry = failures[&failed].1;
    assert_eq!(service.call("getProxies", &Value::Null).await?["proxies"]["Proxy"]["now"], "Second");
    service.refresh_due("panel.updateProvider", vec![failed], &mut failures, retry).await;
    assert!(failures.is_empty());
    server.await??;
    Ok(())
}

#[test]
fn automatic_refresh_rechecks_current_settings() -> Result<()> {
    let mut p = profile(YAML)?;
    p.settings.interval_minutes = 1;
    assert!(!p.due(p.updated + 59_999));
    assert!(p.due(p.updated + 60_000));
    p.settings.auto_update = false;
    assert!(!p.due(u64::MAX));
    Ok(())
}

#[test]
fn restore_conflicts_track_membership_and_source_changes_only() -> Result<()> {
    let mut p = profile(YAML)?;
    let baseline = webdav::sources(std::slice::from_ref(&p));
    p.label = "edited".into();
    assert_eq!(baseline, webdav::sources(std::slice::from_ref(&p)));
    p.url = "https://example.org/new".into();
    assert_ne!(baseline, webdav::sources(&[p]));
    assert_ne!(baseline, webdav::sources(&[]));
    Ok(())
}

#[tokio::test]
async fn refresh_probe_and_switch_release_subscribers_and_slots() -> Result<()> {
    let root = tempfile::tempdir()?;
    let service = Service::open(
        root.path().to_owned(),
        7890,
        [7; 32],
        #[cfg(unix)]
        None,
    )
    .await?;
    let (url, server) = serve(|_| [(); 18].map(|_| YAML.to_owned())).await?;
    for suffix in ["a", "b"] {
        service
            .call(
                "panel.importSubscription",
                &json!({"url":format!("{url}/{suffix}")}),
            )
            .await?;
    }
    let profiles = service.updates.borrow()["profiles"].clone();
    let slots = service.probe_slots.available_permits();
    {
        let held = service.probe_slots.acquire_many(slots as u32).await?;
        let active = service.updates.borrow()["active"].clone();
        let args = json!({"profileId":active,"nodes":["Tokyo"]});
        let waiting = service.call("panel.delays", &args);
        tokio::pin!(waiting);
        tokio::select! {
            biased;
            _ = &mut waiting => panic!("probe bypassed the queue"),
            _ = std::future::ready(()) => {}
        }
        service.call("panel.applyProfile", &Value::Null).await?;
        drop(held);
        assert_eq!(waiting.await.unwrap_err().to_string(), "stale probe");
        assert_eq!(service.probe_slots.available_permits(), slots);
    }
    for round in 0usize..16 {
        let active = service.updates.borrow()["active"].clone();
        let next = &profiles[(round + 1) % 2]["id"];
        assert_ne!(next, &active);
        let watchers: Vec<_> = (0..64)
            .map(|_| (service.updates(), service.traffic()))
            .collect();
        let args = json!({"profileId":active,"nodes":["Tokyo"],"details":true,"timeout":200});
        let (probe, refresh, switch) = tokio::join!(
            biased;
            service.call("panel.delays", &args),
            service.call("panel.updateSubscription", &active),
            service.call("panel.activateProfile", next),
        );
        match probe {
            Ok(result) => assert!(result["Tokyo"].is_number()),
            Err(error) => assert_eq!(error.to_string(), "stale probe"),
        }
        refresh?;
        switch?;
        assert_eq!(&service.updates.borrow()["active"], next);
        drop(watchers);
        assert_eq!(service.traffic.receiver_count(), 0);
        assert_eq!(service.updates.receiver_count(), 0);
        assert_eq!(service.probe_slots.available_permits(), slots);
    }
    server.await??;
    assert_eq!(Arc::strong_count(&service), 1);
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn vpn_fd_handles_dns_reload_and_stop() -> Result<()> {
    use std::os::unix::net::UnixDatagram;
    let dir = tempfile::tempdir()?;
    let root = dir.path().to_owned();
    let key = [9; 32];
    let mut data = Profiles::load(&root, key).await?;
    let (fd, peer) = UnixDatagram::pair()?;
    peer.set_nonblocking(true)?;
    let peer = tokio::net::UnixDatagram::from_std(peer)?;
    let tunnel: OpenTunnel = Arc::new(move |_| Ok(fd.try_clone()?.into()));
    assert!(
        Service::open(root.clone(), 0, key, Some(tunnel.clone()))
            .await
            .is_err()
    );
    data.insert(profile(&YAML.replace(
        "enable: true, listen:",
        "enable: true, enhanced-mode: fake-ip, listen:",
    ))?)?;
    data.stage(root.clone(), key)
        .await?
        .persist(root.join("profiles.enc"))?;
    let service = Service::open(root.clone(), 0, key, Some(tunnel)).await?;
    let query: &[u8] = b"\x00\x7b\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06sample\x07example\x00\x00\x01\x00\x01";
    let mut packet = vec![
        69, 0, 0, 60, 0, 0, 0, 0, 64, 17, 0, 0, 198, 18, 0, 1, 198, 18, 0, 2, 13, 128, 0, 53, 0,
        40, 0, 0,
    ];
    packet.extend_from_slice(query);
    assert_eq!(packet.len(), 60);
    let sum: u32 = packet[..20]
        .chunks_exact(2)
        .map(|p| u16::from_be_bytes([p[0], p[1]]) as u32)
        .sum();
    packet[10..12].copy_from_slice(&(!((sum >> 16) + (sum & 65535)) as u16).to_be_bytes());
    for reload in [false, true] {
        if reload {
            service.call("panel.setMode", &json!("global")).await?;
        }
        service.vpn_network_changed().await;
        peer.send(&packet).await?;
        let mut response = [0; 1400];
        let n = timeout(Duration::from_secs(3), peer.recv(&mut response)).await??;
        assert!(n > 40);
        assert_eq!(&response[12..20], &[198, 18, 0, 2, 198, 18, 0, 1]);
        assert_eq!(&response[28..30], &[0, 123]);
        assert_ne!(response[30] & 128, 0);
        let state = service.state.lock().await;
        let engine = state.engine.as_ref().unwrap();
        assert!(state.activity.as_ref().unwrap().subscribed(engine.subscribe_connections(),engine.subscribe_dns()));
    }
    assert_eq!(service.traffic.receiver_count(), 0);
    service.sample_once().await;
    for proxy in [false, true] {
        let rows = service.call("getTotalTraffic", &json!({"history":proxy})).await?;
        assert!(!rows.as_array().unwrap().is_empty());
    }
    service.call("panel.trafficSettings", &json!({"clear":true,"days":1,"details":false})).await?;
    let time = now() / 1000;
    let query = json!({"bounds":[time-900,time+900],"dimension":"domain"});
    assert_eq!(service.call("panel.trafficReport", &query).await?["rows"][0]["recorded"], false);
    service.call("panel.setRunning", &json!(false)).await?;
    assert_eq!(service.call("panel.trafficReport", &query).await?["rows"][0]["recorded"], true);
    service.vpn_network_changed().await;
    timeout(Duration::from_secs(1), service.vpn_ended()).await?;
    let restored = Profiles::load(&root, key).await?;
    assert!(!restored.running && restored.vpn.is_none());
    Ok(())
}

#[tokio::test]
async fn slow_storage_keeps_reads_available_and_serializes_switch_and_stop() -> Result<()> {
    use std::time::Instant;

    let temp = tempfile::tempdir()?;
    let root = temp.path().to_owned();
    let key = [2; 32];
    let mut data = Profiles::load(&root, key).await?;
    data.insert(profile(YAML)?)?;
    let id = data.active.clone().unwrap();
    let path = root.join("profiles.enc");
    data.stage(root.clone(), key).await?.persist(&path)?;
    let port = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
    let open = || Service::open(root.clone(), port, key, #[cfg(unix)] None);
    let service = open().await?;
    let mut next = data.clone();
    let start = Instant::now();
    let engine = next.prepare(&data, port, true).await?;
    let prepare = start.elapsed().as_micros();
    let start = Instant::now();
    drop(next.stage(root.clone(), key).await?);
    let stage = start.elapsed().as_micros();
    service.call("panel.setRunning", &json!(true)).await?;
    let start = Instant::now();
    service.state.lock().await.activate(engine, true).await?;
    let reload = start.elapsed().as_micros();
    println!("storage_us prepare={prepare} stage={stage} reload={reload}");
    let mut times = [vec![], vec![], vec![]];
    for round in 0..20 {
        if round > 0 {
            tokio::task::yield_now().await;
            service.call("panel.setRunning", &json!(true)).await?;
        }
        let choice = if round % 2 == 0 { "Paris" } else { "Tokyo" };
        let request = json!({"profileId":id,"group":"Work","proxy":choice});
        let hold = service.staging.lock().await;
        let start = Instant::now();
        let (switch, stop, read) = tokio::join!(
            biased;
            async {
                service.call("panel.selectProxy", &request).await?;
                Ok::<_, anyhow::Error>(start.elapsed().as_micros())
            },
            async {
                service.call("panel.setRunning", &json!(false)).await?;
                Ok::<_, anyhow::Error>(start.elapsed().as_micros())
            },
            async {
                assert!(service.writer.try_lock().is_err());
                assert!(service.state.try_lock().is_ok());
                let rows = timeout(Duration::from_secs(1), service.call("getProxies", &Value::Null)).await??;
                assert_ne!(rows["proxies"]["Work"]["now"], choice);
                let read = start.elapsed().as_micros();
                tokio::time::sleep(Duration::from_millis(25)).await;
                drop(hold);
                Ok::<_, anyhow::Error>(read)
            }
        );
        let (switch, stop, read) = (switch?, stop?, read?);
        assert!(read < switch && switch <= stop);
        assert!(service.state.lock().await.listener.is_none());
        times[0].push(read);
        times[1].push(switch);
        times[2].push(stop);
        assert_eq!(service.state.lock().await.data.get(&id)?.picks["Work"], choice);
    }
    for samples in &mut times {
        samples.sort_unstable();
    }
    let [read, switch, stop] = times.map(|v| v[18]);
    println!("storage_p95_us read={read} switch={switch} stop={stop}");

    let original = root.join("good.enc");
    fs::rename(&path, &original)?;
    fs::create_dir(&path)?;
    let mut changes = service.updates();
    changes.borrow_and_update();
    assert!(service.call("panel.setMode", &json!("global")).await.is_err());
    let failed = json!({"profileId":id,"group":"Work","proxy":"Paris"});
    assert!(service.call("panel.selectProxy", &failed).await.is_err());
    assert!(!changes.has_changed()?);
    assert_eq!(service.state.lock().await.data.mode, "rule");
    assert_eq!(service.call("getProxies", &Value::Null).await?["proxies"]["Work"]["now"], "Tokyo");
    fs::remove_dir(&path)?;
    fs::rename(original, &path)?;
    drop(service);
    let restored = open().await?;
    let state = restored.state.lock().await;
    assert_eq!(state.data.get(&id)?.picks["Work"], "Tokyo");
    assert!(!state.data.running);
    Ok(())
}
