use super::*;
use funclash_common::address::public;
use reqwest::{Client, header, redirect};
use url::Host;

const MAX_BODY: usize = 8 << 20;

async fn client(url: &Url, origin: &Url) -> Result<Client> {
    ensure!(
        url.as_str().len() <= 8192
            && matches!(url.scheme(), "http" | "https")
            && url.username().is_empty()
            && url.password().is_none(),
        "invalid provider URL"
    );
    let mut builder = Client::builder()
        .no_proxy()
        .redirect(redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .user_agent("Clash.Meta/FunClash");
    let host = url.host().context("missing provider host")?;
    match host {
        Host::Domain(name) => {
            let port = url.port_or_known_default().context("missing port")?;
            let addresses: Vec<_> = tokio::net::lookup_host((name, port)).await?.collect();
            ensure!(
                !addresses.is_empty() && addresses.iter().all(|a| public(a.ip())),
                "private provider address"
            );
            // Pin the checked answers across connection attempts.
            builder = builder.resolve_to_addrs(name, &addresses);
        }
        _ if url.origin() == origin.origin() => {}
        Host::Ipv4(v) => ensure!(public(v.into()), "private provider address"),
        Host::Ipv6(v) => ensure!(public(v.into()), "private provider address"),
    }
    Ok(builder.build()?)
}

async fn download(
    origin: &Url,
    provider: &Value,
    limit: usize,
    validator: &mut Option<String>,
) -> Result<Option<Vec<u8>>> {
    let mut url = Url::parse(string(&provider["url"])?)?;
    let mut headers = header::HeaderMap::new();
    if !provider["header"].is_null() {
        for (name, values) in provider["header"]
            .as_object()
            .context("invalid provider headers")?
        {
            let name = header::HeaderName::from_bytes(name.as_bytes())?;
            ensure!(
                matches!(
                    name,
                    header::USER_AGENT | header::AUTHORIZATION | header::ACCEPT
                ),
                "unsupported provider header"
            );
            for value in values.as_array().context("invalid header values")? {
                headers.append(&name, header::HeaderValue::from_str(string(value)?)?);
            }
        }
    }
    let initial = url.clone();
    for _ in 0..5 {
        headers.remove(header::IF_NONE_MATCH);
        if url == initial
            && let Some(tag) = validator.as_deref()
        {
            headers.insert(header::IF_NONE_MATCH, header::HeaderValue::from_str(tag)?);
        }
        let mut response = client(&url, origin)
            .await?
            .get(url.clone())
            .headers(headers.clone())
            .send()
            .await
            .map_err(reqwest::Error::without_url)?;
        if response.status() == reqwest::StatusCode::NOT_MODIFIED {
            ensure!(
                headers.contains_key(header::IF_NONE_MATCH),
                "missing provider cache"
            );
            return Ok(None);
        }
        if response.status().is_redirection() {
            let next = url.join(
                response
                    .headers()
                    .get(header::LOCATION)
                    .context("missing redirect")?
                    .to_str()?,
            )?;
            ensure!(
                url.scheme() != "https" || next.scheme() == "https",
                "insecure provider redirect"
            );
            if next.origin() != url.origin() {
                headers.clear();
            }
            url = next;
            continue;
        }
        ensure!(response.status().is_success(), "provider download failed");
        *validator = if url == initial {
            etag(response.headers())
        } else {
            None
        };
        let length = response.content_length().unwrap_or_default();
        ensure!(length <= limit as u64, "provider too large");
        let mut body = Vec::with_capacity((length as usize).min(64 << 10));
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(reqwest::Error::without_url)?
        {
            ensure!(body.len() + chunk.len() <= limit, "provider too large");
            body.extend_from_slice(&chunk);
        }
        ensure!(!body.is_empty(), "empty provider");
        return Ok(Some(body));
    }
    bail!("too many provider redirects")
}

#[derive(Deserialize)]
struct Rules {
    #[serde(alias = "rules")]
    payload: Vec<String>,
}

fn payload(proxy: bool, behavior: &str, format: &str, mut bytes: Vec<u8>) -> Result<Value> {
    if proxy {
        let nodes = Engine::subscription(std::str::from_utf8(&bytes)?)?;
        ensure!(
            (1..=10000).contains(&nodes.len()),
            "invalid provider node count"
        );
        return Ok(serde_json::to_value(nodes)?);
    }
    let rules = match format {
        "yaml" => {
            serde_saphyr::from_str::<Rules>(std::str::from_utf8(&bytes)?)
                .map_err(|_| anyhow::anyhow!("invalid rule provider"))?
                .payload
        }
        "text" | "mrs" => {
            if format == "mrs" {
                bytes = funroute::convert_ruleset(behavior, "mrs", &bytes)?;
                ensure!(bytes.len() <= MAX_BODY, "expanded provider too large");
            }
            std::str::from_utf8(&bytes)?
                .lines()
                .map(str::trim)
                .filter(|line| {
                    !line.is_empty() && !line.starts_with('#') && !line.starts_with("//")
                })
                .map(str::to_owned)
                .collect()
        }
        _ => bail!("unknown provider format"),
    };
    ensure!(!rules.is_empty(), "empty rule provider");
    Ok(serde_json::to_value(rules)?)
}

const TOTAL: usize = 32 << 20;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Source {
    name: String,
    kind: String,
    options: Value,
    updated: u64,
    size: usize,
    interval: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    etag: Option<String>,
}

impl Source {
    fn key(&self) -> &'static str {
        if self.kind == "Proxy" {
            "proxy-providers"
        } else {
            "rule-providers"
        }
    }

    async fn fetch(
        &mut self,
        origin: &Url,
        remaining: usize,
        cached: Option<&Value>,
    ) -> Result<(Value, usize)> {
        let provider = &self.options;
        ensure!(
            provider["proxy"].is_null() || provider["proxy"] == "" || provider["proxy"] == "DIRECT",
            "unsupported provider proxy"
        );
        let size = provider
            .get("size-limit")
            .map(|v| v.as_u64().context("invalid size limit"))
            .transpose()?
            .unwrap_or(0);
        let limit = if size == 0 {
            MAX_BODY
        } else {
            size.min(MAX_BODY as u64) as usize
        };
        let proxy = self.kind == "Proxy";
        let behavior = provider["behavior"].as_str().unwrap_or_default().to_owned();
        let format = provider
            .get("format")
            .map(string)
            .transpose()?
            .unwrap_or("yaml")
            .to_owned();
        ensure!(!proxy || format == "yaml", "unsupported proxy format");
        if cached.is_none() {
            self.etag = None;
        }
        let Some(bytes) = download(origin, provider, remaining.min(limit), &mut self.etag).await?
        else {
            ensure!(self.size <= remaining, "providers too large");
            return Ok((cached.context("missing provider cache")?.clone(), self.size));
        };
        let downloaded = bytes.len();
        let (data, size) = tokio::task::spawn_blocking(move || -> Result<_> {
            let data = payload(proxy, &behavior, &format, bytes)?;
            let size = serde_json::to_vec(&data)?.len();
            Ok((data, size))
        })
        .await??;

        ensure!(size <= remaining, "providers too large");
        Ok((data, downloaded.max(size)))
    }
}

pub(super) async fn resolve(
    config: &mut Value,
    origin: &Url,
    previous: Option<&Profile>,
) -> Result<Vec<Source>> {
    let mut remaining = TOTAL;
    let mut sources = Vec::new();
    for (key, kind) in [("proxy-providers", "Proxy"), ("rule-providers", "Rule")] {
        let Some(providers) = config.get_mut(key).and_then(Value::as_object_mut) else {
            continue;
        };
        for (name, provider) in providers {
            if provider["type"] != "http" {
                continue;
            }
            ensure!(
                sources.len() < 64 && remaining > 0,
                "provider limit reached"
            );
            let interval = provider
                .get("interval")
                .map(|v| serde_json::from_value(v.clone()))
                .transpose()?
                .unwrap_or(0);
            let mut options = json!({"behavior":provider["behavior"]});
            let fields = provider.as_object_mut().context("invalid provider")?;
            fields.remove("path");
            fields.remove("interval");
            for field in ["url", "proxy", "header", "size-limit", "format"] {
                if let Some(value) = fields.remove(field) {
                    options[field] = value;
                }
            }
            let mut source = Source {
                name: name.clone(),
                kind: kind.into(),
                options,
                updated: 0,
                size: 0,
                interval,
                etag: None,
            };
            let cached = previous.and_then(|p| {
                let old = p
                    .sources
                    .iter()
                    .find(|s| s.kind == kind && s.name == *name && s.options == source.options)?;
                let payload = &p.routing[key][name.as_str()]["payload"];
                if !payload.is_array() {
                    return None;
                }
                source.etag = old.etag.clone();
                source.size = old.size;
                Some(payload)
            });
            let (data, size) = source.fetch(origin, remaining, cached).await?;
            source.size = size;
            source.updated = now();
            remaining -= size;
            sources.push(source);
            provider["type"] = json!("inline");
            provider["payload"] = data;
        }
    }
    Ok(sources)
}

impl Profile {
    pub fn providers(&self) -> Value {
        Value::Array(
            self.sources
                .iter()
                .map(|s| {
                    let count = self.routing[s.key()][&s.name]["payload"]
                        .as_array()
                        .map_or(0, Vec::len);
                    json!({"name":s.name,"type":s.kind,"count":count,"updated":s.updated})
                })
                .collect(),
        )
    }

    pub fn due_providers(&self, time: u64) -> Vec<Value> {
        self.sources
            .iter()
            .filter(|s| {
                s.interval > 0 && time.saturating_sub(s.updated) >= u64::from(s.interval) * 1000
            })
            .map(|s| json!({"profileId": self.id,"name":s.name,"type":s.kind,"updated":s.updated}))
            .collect()
    }

    pub async fn refresh_provider(&mut self, args: &Value) -> Result<()> {
        let index = self
            .sources
            .iter()
            .position(|s| args["name"] == s.name && args["type"] == s.kind)
            .context("unknown provider")?;
        let source = &self.sources[index];
        ensure!(
            args["updated"].as_u64() == Some(source.updated),
            "stale provider"
        );
        let mut remaining = TOTAL;
        for (i, other) in self.sources.iter().enumerate() {
            if i != index {
                remaining = remaining
                    .checked_sub(other.size)
                    .context("providers too large")?;
            }
        }
        let key = source.key();
        let name = source.name.clone();
        let cached = &self.routing[key][&name]["payload"];
        let mut refreshed = source.clone();
        let (payload, size) = refreshed
            .fetch(
                &Url::parse(&self.url)?,
                remaining,
                cached.is_array().then_some(cached),
            )
            .await?;
        let routing = self.routing.clone();
        self.routing = tokio::task::spawn_blocking(move || {
            if routing[key][&name]["payload"] == payload {
                return routing;
            }
            let mut config = (*routing).clone();
            config[key][name]["payload"] = payload;
            Arc::new(config)
        })
        .await?;
        let source = &mut Arc::make_mut(&mut self.sources)[index];
        source.etag = refreshed.etag;
        source.updated = now().max(source.updated.saturating_add(1));
        source.size = size;
        Ok(())
    }

    pub fn apply_provider(&mut self, refreshed: Self) -> Result<()> {
        ensure!(
            self.updated == refreshed.updated && self.url == refreshed.url,
            "stale profile"
        );
        self.routing = refreshed.routing;
        self.sources = refreshed.sources;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_formats() -> Result<()> {
        let mrs = funroute::convert_ruleset("domain", "text", b"example.org")?;
        for (format, bytes) in [("mrs", mrs), ("yaml", b"payload: [example.org]".to_vec())] {
            assert_eq!(
                payload(false, "domain", format, bytes)?,
                json!(["example.org"])
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn reject_private_targets_and_redirects() -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let origin = Url::parse("https://example.org/sub")?;
        for url in [
            "file:///etc/hosts",
            "http://user@1.1.1.1",
            "http://[::ffff:127.0.0.1]",
            "http://169.254.169.254",
            "http://[fc00::1]",
            "http://192.168.1.1",
        ] {
            assert!(client(&Url::parse(url)?, &origin).await.is_err());
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = Url::parse(&format!("http://{}", listener.local_addr()?))?;
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await?;
            assert!(socket.read(&mut [0; 4096]).await? > 0);
            socket.write_all(b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/\r\nContent-Length: 0\r\n\r\n").await
        });
        let error = download(&url, &json!({"url":url.as_str()}), 1024, &mut None)
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "private provider address");
        server.await??;
        Ok(())
    }
}
