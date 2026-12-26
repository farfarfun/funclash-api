use super::*;
use futures_util::stream::{self, StreamExt};
use std::time::{Instant, SystemTime};

async fn probe(engine: &Engine, args: &Value, url: &str, stamp: &Value, limit: usize) -> Value {
    let mut result = stamp.clone();
    result["url"] = json!(url);
    let proxy = args["proxy-name"].as_str().unwrap_or_default();
    let timeout = Duration::from_millis(args["timeout"].as_u64().unwrap_or(5000).clamp(1, 120000));
    let start = Instant::now();
    let request = async {
        let mut headers = http::HeaderMap::new();
        if let Some(map) = args["headers"].as_object() {
            for (name, value) in map {
                let key = http::HeaderName::from_bytes(name.as_bytes())?;
                ensure!(
                    key != http::header::HOST
                        && key != http::header::CONTENT_LENGTH
                        && key != http::header::TRANSFER_ENCODING,
                    "invalid header"
                );
                headers.insert(key, string(value)?.parse()?);
            }
        }
        engine.request(proxy, url, headers, limit).await
    };
    match tokio::time::timeout(timeout, request).await {
        Ok(Ok((status, _, body, route))) => {
            result["status-code"] = json!(status.as_u16());
            result["body"] = json!(String::from_utf8_lossy(&body));
            result["delay"] = json!(start.elapsed().as_millis().max(1));
            result
                .as_object_mut()
                .unwrap()
                .extend(route.as_object().unwrap().clone());
        }
        Ok(Err(error)) => {
            result["error"] = json!("failed");
            result["message"] = json!(error.to_string());
        }
        Err(_) => result["error"] = json!("timeout"),
    }
    result
}

const SERVICES: [(&str, &str); 13] = [
    ("google", "https://www.google.com/generate_204"),
    ("github", "https://github.com/"),
    ("youtube", "https://www.youtube.com/premium?hl=en"),
    ("chatgpt", "https://chatgpt.com/cdn-cgi/trace"),
    ("claude", "https://claude.ai/cdn-cgi/trace"),
    ("gemini", "https://gemini.google.com"),
    ("netflix", "https://www.netflix.com/title/81280792"),
    ("disney-plus", "https://www.disneyplus.com/"),
    ("prime-video", "https://www.primevideo.com/"),
    (
        "spotify",
        "https://www.spotify.com/api/content/v1/country-selector?platform=web&format=json",
    ),
    ("tiktok", "https://www.tiktok.com/"),
    (
        "discord",
        "https://discord.com/api/v9/auth/location-metadata",
    ),
    (
        "bilibili",
        "https://api.bilibili.com/pgc/player/web/playurl?avid=82846771&ep_id=307247",
    ),
];

fn service_result<'a>(name: &str, result: &'a Value) -> (&'static str, &'a str) {
    let Some(code) = result["status-code"].as_u64() else {
        return (
            if result["error"] == "timeout" {
                "timeout"
            } else {
                "failed"
            },
            "",
        );
    };
    let body = result["body"].as_str().unwrap_or_default();
    let field = |key: &str| {
        body.split_once(key)?
            .1
            .trim_start()
            .strip_prefix(':')?
            .trim_start()
            .strip_prefix('"')?
            .split_once('"')
            .map(|v| v.0)
    };
    let region = match name {
        "claude" | "chatgpt" => body.lines().find_map(|l| l.strip_prefix("loc=")),
        "youtube" => field("\"GL\"").or_else(|| field("\"countryCode\"")),
        "discord" => field("\"country_code\""),
        "spotify" => field("\"countryCode\""),
        "prime-video" => field("\"currentTerritory\""),
        "tiktok" => field("\"region\""),
        "gemini" => body.split_once(",2,1,200,\"").and_then(|v| v.1.get(..3)),
        _ => None,
    }
    .filter(|v| (2..=3).contains(&v.len()) && v.bytes().all(|c| c.is_ascii_alphabetic()))
    .unwrap_or("");
    let status = match (name, code) {
        ("spotify" | "tiktok" | "netflix", 403 | 451) => "unsupported-region",
        (_, 401 | 403 | 429 | 451) => "restricted",
        ("netflix", 301) => "available",
        (_, code) if !(200..300).contains(&code) => "unavailable",
        ("bilibili", _) => match serde_json::from_str::<Value>(body)
            .ok()
            .and_then(|v| v["code"].as_i64())
        {
            Some(0) => return ("available", "CN"),
            Some(-10403) => "unsupported-region",
            _ => "failed",
        },
        ("prime-video", _) if body.contains("isServiceRestricted") => "unsupported-region",
        ("claude" | "gemini" | "prime-video", _) if region.is_empty() => "failed",
        ("claude", _)
            if ["CN", "RU", "HK", "IR", "MO", "KP", "CU", "BY", "AF", "SY"].contains(&region) =>
        {
            "unsupported-region"
        }
        ("gemini", _)
            if [
                "CHN", "RUS", "BLR", "CUB", "IRN", "PRK", "SYR", "HKG", "MAC",
            ]
            .contains(&region) =>
        {
            "unsupported-region"
        }
        ("youtube" | "spotify" | "tiktok", _) => {
            let text = body.to_ascii_lowercase();
            if [
                "not available in your country",
                "not available in your region",
                "tiktok is not available",
                "access denied",
            ]
            .iter()
            .any(|pattern| text.contains(pattern))
            {
                "unsupported-region"
            } else {
                "available"
            }
        }
        _ => "available",
    };
    (status, region)
}

const OUTBOUND_SOURCES: [&str; 9] = [
    "https://www.cloudflare.com/cdn-cgi/trace",
    "https://api.ip.sb/geoip",
    "https://ipinfo.io/json",
    "https://ipwho.is",
    "http://ip-api.com/json",
    "https://get.geojs.io/v1/ip/geo.json",
    "https://api.country.is",
    "https://api.ipquery.io/?format=json",
    "https://ident.me/json",
];

fn outbound_info(body: &str, built_in: bool) -> Option<Value> {
    let data = serde_json::from_str::<Value>(body).ok();
    let (ip, code) = if let Some(data) = &data {
        let ip = data.get("ip").or_else(|| data.get("query"))?.as_str()?;
        let code = [
            &data["country_code"],
            &data["countryCode"],
            &data["cc"],
            &data["location"]["country_code"],
            &data["country"],
        ]
        .into_iter()
        .find_map(|v| {
            v.as_str()
                .filter(|c| !c.is_empty() && (!built_in || c.len() == 2))
        })?;
        (ip, code)
    } else {
        let get = |key| body.lines().find_map(|line| line.strip_prefix(key));
        (get("ip=")?, get("loc=")?)
    };
    if !funclash_common::address::public(ip.parse().ok()?)
        || code.is_empty()
        || (built_in && (code.len() != 2 || !code.bytes().all(|b| b.is_ascii_alphabetic())))
    {
        return None;
    }
    Some(json!({"ip":ip, "countryCode":code.to_ascii_uppercase()}))
}

fn diagnostic(result: &Value) -> Value {
    if result["status-code"]
        .as_u64()
        .is_some_and(|code| (100..=599).contains(&code))
    {
        json!({"status-code":result["status-code"],"delay":result["delay"].as_u64().unwrap_or_default()})
    } else if result["error"] == "timeout" {
        json!({"error":"timeout"})
    } else {
        json!({"error":"failed"})
    }
}

fn dns_loop(dns: &Value) -> bool {
    use std::net::{IpAddr, SocketAddr};
    if dns["enable"] == false {
        return false;
    }
    let Some(listen) = dns["listen"]
        .as_str()
        .and_then(|v| v.parse::<SocketAddr>().ok())
    else {
        return false;
    };
    let servers = [
        "nameserver",
        "default-nameserver",
        "fallback",
        "direct-nameserver",
        "proxy-server-nameserver",
    ]
    .map(|key| &dns[key]);
    let policies = ["nameserver-policy", "proxy-server-nameserver-policy"]
        .into_iter()
        .filter_map(|key| dns[key].as_object())
        .flat_map(|map| map.values());
    servers
        .into_iter()
        .chain(policies)
        .flat_map(|v| v.as_array().map_or(std::slice::from_ref(v), Vec::as_slice))
        .filter_map(Value::as_str)
        .flat_map(|s| s.split([',', ' ', ';']))
        .filter_map(|s| {
            let addr = s
                .strip_prefix("udp://")
                .or_else(|| s.strip_prefix("tcp://"))
                .unwrap_or(s);
            addr.parse::<SocketAddr>().ok().or_else(|| {
                addr.parse::<IpAddr>()
                    .ok()
                    .map(|ip| SocketAddr::new(ip, 53))
            })
        })
        .any(|addr| {
            addr.port() == listen.port()
                && (addr.ip() == listen.ip()
                    || (listen.ip().is_unspecified()
                        && addr.ip().is_loopback()
                        && listen.is_ipv4() == addr.is_ipv4()))
        })
}

pub(super) fn network_state(
    config: &Value,
    running: bool,
    tun: bool,
    args: &Value,
) -> Result<Value> {
    use std::net::{IpAddr, Ipv4Addr, TcpListener};
    let port = args["port"]
        .as_u64()
        .and_then(|n| u16::try_from(n).ok())
        .filter(|n| *n > 0)
        .context("invalid_arguments")?;
    let bound = running.then(|| config["mixed-port"].as_u64()).flatten();
    let busy = if bound == Some(port.into()) {
        false
    } else {
        let lan = args["allow-lan"].as_bool().unwrap_or(config["allow-lan"] == true);
        let ip = if !lan {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            match config["bind-address"].as_str() {
                None | Some("*") => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
                Some(bind) => bind.trim_matches(['[', ']']).parse().context("invalid bind address")?,
            }
        };
        let wildcard = lan && config["bind-address"].as_str().is_none_or(|bind| bind == "*");
        let is_busy = |ip| match TcpListener::bind((ip, port)) {
            Ok(_) => Ok(false),
            Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => Ok(true),
            Err(err) => Err(err),
        };
        if wildcard {
            is_busy(ip).unwrap_or(false) || is_busy(IpAddr::V4(Ipv4Addr::UNSPECIFIED))?
        } else {
            is_busy(ip)?
        }
    };
    let overlap = if args["vpn"] == true {
        let addresses =
            serde_json::from_value::<funclash_common::vpn::Addresses>(args["addresses"].clone());
        match addresses {
            Ok(addresses) => addresses
                .validate(args["dual"] == true, &config["dns"], &args["exclude"])
                .err(),
            Err(_) => Some("invalid_vpn_address"),
        }
    } else {
        None
    };
    Ok(json!({
        "port":bound, "allowLan":running && config["allow-lan"] == true, "running":running, "tun":tun, "portBusy":busy, "addressError":overlap,
        "dnsLoop":dns_loop(&config["dns"]), "redirect":tun && config["tun"]["auto-redirect"] == true
    }))
}

pub(super) async fn review(engine: &Engine) -> Value {
    let check = |name: &'static str| async move {
        let args = json!({"proxy-name":name, "timeout":8000});
        diagnostic(
            &probe(
                engine,
                &args,
                funclash_common::probe::DEFAULT_URL,
                &json!({}),
                1024,
            )
            .await,
        )
    };
    let (direct, routed) = tokio::join!(check("DIRECT"), check(""));
    json!({"direct":direct, "routed":routed})
}

fn unique_urls(values: &[Value]) -> Vec<&str> {
    let mut seen = std::collections::HashSet::new();
    values
        .iter()
        .filter_map(Value::as_str)
        .map(str::trim)
        .filter(|url| !url.is_empty() && seen.insert(*url))
        .collect()
}

pub async fn invoke(engine: &Engine, method: &str, args: &Value, stamp: Value) -> Result<Value> {
    match method {
        "probe" => Ok(probe(
            engine,
            args,
            string(&args["url"])?,
            &stamp,
            args["max-body"].as_u64().unwrap_or(0).min(8 << 20) as usize,
        )
        .await),
        "outboundIp" => {
            let requested = list(&args["urls"])?;
            let built_in = args["builtin"] == true;
            let sources = if built_in {
                OUTBOUND_SOURCES.to_vec()
            } else {
                unique_urls(requested)
            };
            let futures = sources
                .into_iter()
                .map(|url| probe(engine, args, url, &stamp, 4096))
                .collect::<Vec<_>>();
            let mut urls = stream::iter(futures).buffer_unordered(3);
            while let Some(mut result) = urls.next().await {
                if result["status-code"] == 200
                    && let Some(info) = result["body"]
                        .as_str()
                        .and_then(|body| outbound_info(body, built_in))
                {
                    if built_in {
                        result.as_object_mut().unwrap().remove("body");
                        result["info"] = info;
                    }
                    return Ok(result);
                }
            }
            Ok(
                json!({"error":"failed","core-epoch":stamp["core-epoch"],"picks-version":stamp["picks-version"]}),
            )
        }
        "serviceCheck" => {
            let names = args["names"].as_array();
            let filtered = SERVICES.iter().filter(|(name, _)| {
                names.is_none_or(|n| n.is_empty() || n.iter().any(|v| v == name))
            });
            let stamp = &stamp;
            let futures = filtered.enumerate().map(|(index, (name,url))|async move {
                let response=probe(engine,args,url,stamp,8<<20).await;
                let (status,region)=service_result(name,&response);
                (index, json!({
                    "name":name,"status":status,"region":region,
                    "delay":response["delay"],"chains":response["chains"],
                    "checked-at":SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_millis(),
                    "core-epoch":stamp["core-epoch"],"picks-version":stamp["picks-version"]
                }))
            }).collect::<Vec<_>>();
            let mut items = stream::iter(futures)
                .buffer_unordered(4)
                .collect::<Vec<_>>()
                .await;
            items.sort_unstable_by_key(|(index, _)| *index);
            Ok(Value::Array(
                items.into_iter().map(|(_, row)| row).collect(),
            ))
        }
        _ => bail!("not_implemented"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_valid_address_fields_win_the_probe_race() {
        for body in [
            r#"{"ip":"1.1.1.1","country":"AU"}"#,
            r#"{"ip":"1.1.1.1","country":"Australia","country_code":"AU"}"#,
            r#"{"query":"1.1.1.1","countryCode":"AU"}"#,
            r#"{"ip":"1.1.1.1","location":{"country_code":"AU"}}"#,
            r#"{"ip":"1.1.1.1","cc":"AU"}"#,
            "ip=1.1.1.1\nloc=au",
        ] {
            assert_eq!(
                outbound_info(body, true),
                Some(json!({"ip":"1.1.1.1","countryCode":"AU"}))
            );
        }
        assert!(outbound_info("ip=2606:4700:4700::1111\nloc=US", true).is_some());
        assert!(outbound_info(r#"{"ip":"1.1.1.1","country":"Australia"}"#, false).is_some());
        for invalid in [
            r#"{"error":"try 1.1.1.1"}"#,
            "ip=::ffff:127.0.0.1\nloc=US",
            "ip=1.1.1.1",
            "ip=1.1.1.1\nloc=12",
            r#"{"ip":"1.1.1.1","country":"Australia"}"#,
        ] {
            assert!(outbound_info(invalid, true).is_none());
        }
    }

    #[test]
    fn dns_review_checks_bootstrap_and_policy_targets() {
        let mut dns = json!({"listen":"127.0.0.1:5353","default-nameserver":["127.0.0.1:5353"]});
        assert!(dns_loop(&dns));
        dns["default-nameserver"] = json!(["127.0.0.1:53"]);
        for key in ["nameserver-policy", "proxy-server-nameserver-policy"] {
            for servers in [json!("1.1.1.1,udp://127.0.0.1:5353"), json!(["tcp://127.0.0.1:5353"])] {
                dns[key] = json!({"example.org":servers});
                assert!(dns_loop(&dns));
                dns["enable"] = json!(false);
                assert!(!dns_loop(&dns));
                dns["enable"] = json!(true);
                dns[key] = json!({"example.org":["1.1.1.1:5353","127.0.0.1:53"]});
                assert!(!dns_loop(&dns));
            }
        }
    }

    #[test]
    fn network_review_distinguishes_own_listener_from_conflicts_without_exposing_config()
    -> Result<()> {
        let udp = std::net::UdpSocket::bind(("127.0.0.1", 0))?;
        let port = udp.local_addr()?.port();
        assert_eq!(network_state(&json!({}), false, false, &json!({"port":port}))?["portBusy"], false);
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
        let port = listener.local_addr()?.port();
        let config = json!({"mixed-port":port, "secret":"private", "dns":{
            "enable":true, "enhanced-mode":"fake-ip", "listen":"0.0.0.0:53", "nameserver":["udp://127.0.0.1:53"], "fake-ip-range":"10.0.0.1/16"
        }});
        let args =
            json!({"port":port, "vpn":true, "addresses":{"ipv4":"10.0.0.1","dns4":"10.0.0.2"}});
        let stopped = network_state(&config, false, false, &args)?;
        assert_eq!(stopped["portBusy"], true);
        assert_eq!(stopped["addressError"], "vpn_fake_overlap");
        assert_eq!(stopped["dnsLoop"], true);
        assert!(!stopped.to_string().contains("private"));
        let active = network_state(&config, true, true, &args)?;
        assert_eq!(active["portBusy"], false);
        assert_eq!(active["port"], port);
        assert!(!dns_loop(
            &json!({"listen":"127.0.0.1:1053","nameserver":["127.0.0.1"]})
        ));
        Ok(())
    }

    #[test]
    fn review_never_returns_response_data_or_route_details() {
        let raw = json!({"status-code":204,"delay":17,"body":"private","chains":["private"]});
        assert_eq!(diagnostic(&raw), json!({"status-code":204,"delay":17}));
        assert_eq!(
            diagnostic(&json!({"error":"timeout","message":"secret"})),
            json!({"error":"timeout"})
        );
        assert_eq!(diagnostic(&Value::Null), json!({"error":"failed"}));
    }

    #[test]
    fn repeated_endpoints_do_not_consume_probe_slots() {
        let urls = json!([" a ", "a", "", null, "b", "a"]);
        assert_eq!(unique_urls(urls.as_array().unwrap()), ["a", "b"]);
    }

    #[test]
    fn service_restrictions_can_arrive_with_http_success() {
        let response = |body: &str| json!({"status-code":200,"body":body});
        assert_eq!(
            service_result("claude", &response("loc=HK\n")),
            ("unsupported-region", "HK")
        );
        assert_eq!(
            service_result("gemini", &response("<html>")),
            ("failed", "")
        );
        assert_eq!(
            service_result("bilibili", &response("{\"code\": -10403}")),
            ("unsupported-region", "")
        );
        assert_eq!(
            service_result("discord", &response("{\"country_code\": \"DE\"}")),
            ("available", "DE")
        );
        assert_eq!(
            service_result(
                "youtube",
                &response("Premium is not available in your region")
            ),
            ("unsupported-region", "")
        );
    }
}
