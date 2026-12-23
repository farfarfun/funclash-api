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

fn valid_outbound(body: &str) -> bool {
    let public = |ip: &str| ip.parse().is_ok_and(funclash_common::address::public);
    if let Ok(data) = serde_json::from_str::<Value>(body) {
        return data.get("ip").or_else(|| data.get("query"))
            .and_then(Value::as_str).is_some_and(public)
            && ["country", "country_code", "countryCode", "cc"].iter()
                .map(|key| &data[*key]).chain([&data["location"]["country_code"]])
                .any(|value| value.as_str().is_some_and(|code| !code.is_empty()));
    }
    body.lines().any(|line| line.strip_prefix("ip=").is_some_and(public))
        && body.lines().any(|line| line.strip_prefix("loc=").is_some_and(|code| !code.is_empty()))
}

fn unique_urls(values: &[Value]) -> Vec<&str> {
    let mut seen = std::collections::HashSet::new();
    values.iter().filter_map(Value::as_str)
        .map(str::trim).filter(|url| !url.is_empty() && seen.insert(*url))
        .collect()
}

pub async fn invoke(
    engine: &Engine,
    method: &str,
    args: &Value,
    stamp: Value,
    default_url: &str,
) -> Result<Value> {
    match method {
        "asyncTestDelay" => {
            use funclash_common::probe::{DEFAULT_URL, batch, measure};
            let url = args["test-url"]
                .as_str()
                .filter(|s| !s.is_empty())
                .unwrap_or(default_url);
            let url = if url.is_empty() { DEFAULT_URL } else { url };
            let ms = args["timeout"].as_u64().unwrap_or(5000).clamp(1, 120000) as u32;
            if let Some(nodes) = args.get("nodes") {
                return batch(nodes, ms, true, |name| {
                    let engine = engine.clone();
                    let url = url.to_owned();
                    async move { engine.delay(&name, &url, ms).await }
                })
                .await;
            }
            let name = string(&args["proxy-name"])?;
            let value = measure(engine.delay(name, url, ms), ms).await;
            Ok(json!({"url":url,"name":name,"value":value}))
        }
        "probe" => Ok(probe(
            engine,
            args,
            string(&args["url"])?,
            &stamp,
            args["max-body"].as_u64().unwrap_or(0).min(8 << 20) as usize,
        )
        .await),
        "outboundIp" => {
            let futures = unique_urls(list(&args["urls"])?)
                .into_iter()
                .map(|url| probe(engine, args, url, &stamp, 4096))
                .collect::<Vec<_>>();
            let mut urls = stream::iter(futures).buffer_unordered(3);
            while let Some(result) = urls.next().await {
                if result["status-code"] == 200
                    && result["body"].as_str().is_some_and(valid_outbound)
                {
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
            let mut items = stream::iter(futures).buffer_unordered(4).collect::<Vec<_>>().await;
            items.sort_unstable_by_key(|(index, _)| *index);
            Ok(Value::Array(items.into_iter().map(|(_, row)| row).collect()))
        }
        _ => bail!("not_implemented"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_valid_address_fields_win_the_probe_race() {
        assert!(valid_outbound(r#"{"ip":"1.1.1.1","country":"AU"}"#));
        assert!(valid_outbound("ip=2606:4700:4700::1111\nloc=US"));
        assert!(!valid_outbound(r#"{"error":"try 1.1.1.1"}"#));
        assert!(!valid_outbound("ip=::ffff:127.0.0.1\nloc=US"));
        assert!(!valid_outbound("ip=1.1.1.1"));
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
