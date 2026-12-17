use super::*;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;

#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct Settings {
    airport_url: String,
    pub auto_update: bool,
    pub interval_minutes: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            airport_url: String::new(),
            auto_update: true,
            interval_minutes: 1440,
        }
    }
}

impl Settings {
    pub fn validate(&self, source: &str) -> Result<()> {
        ensure!(self.interval_minutes > 0, "invalid interval");
        if !self.airport_url.is_empty() {
            let site = Url::parse(&self.airport_url)?;
            ensure!(
                self.airport_url.len() <= 2048
                    && matches!(site.scheme(), "https" | "http")
                    && site.has_host()
                    && site.username().is_empty()
                    && site.password().is_none()
                    && site != Url::parse(source)?,
                "invalid website"
            );
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Profile {
    #[serde(default)]
    pub settings: Settings,
    pub id: String,
    pub label: String,
    pub url: String,
    pub updated: u64,
    #[serde(default)]
    quota: Option<Value>,
    nodes: Arc<Value>,
    pub picks: Value,
}

pub(super) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

impl Profile {
    pub fn summary(&self) -> Value {
        json!({"id": self.id, "settings":self.settings, "label":self.label, "updated":self.updated, "quota":self.quota, "picks": self.picks})
    }

    fn config(&self, mode: &str, port: u16) -> Value {
        let names: Vec<_> = self
            .nodes
            .as_array()
            .unwrap()
            .iter()
            .map(|p| &p["name"])
            .collect();
        json!({
            "mixed-port": port, "bind-address": "127.0.0.1", "allow-lan": false,
            "mode": mode, "proxies": self.nodes,
            "proxy-groups":[{"type":"select","name":"Proxy","proxies":names}],
            "rules":["MATCH,Proxy"]
        })
    }

    pub async fn download(client: &Engine, source: &str, label: &str) -> Result<Self> {
        ensure!(
            source.len() <= 8192 && label.len() <= 256,
            "invalid subscription"
        );
        let mut url = Url::parse(source)?;
        let host = url.host_str().context("missing host")?.to_owned();
        for _ in 0..5 {
            ensure!(
                matches!(url.scheme(), "http" | "https")
                    && url.username().is_empty()
                    && url.password().is_none(),
                "invalid subscription URL"
            );
            let request = http::Request::get(url.as_str())
                .header("user-agent", "Clash.Meta/FunClash")
                .body(Vec::new())?;
            let (response, truncated, _) = client.request_with("DIRECT", request, 8 << 20).await?;
            if response.status().is_redirection() {
                let location = response
                    .headers()
                    .get("location")
                    .context("missing redirect")?
                    .to_str()?;
                let next = url.join(location)?;
                ensure!(
                    url.scheme() != "https" || next.scheme() == "https",
                    "insecure redirect"
                );
                url = next;
                continue;
            }
            ensure!(
                response.status().is_success() && !truncated,
                "subscription download failed"
            );
            let quota = response
                .headers()
                .get("subscription-userinfo")
                .and_then(|header| {
                    let mut quota = json!({});
                    for field in header.to_str().ok()?.split(';') {
                        if let Some((key, raw)) = field.trim().split_once('=')
                            && matches!(key, "upload" | "download" | "total" | "expire")
                            && let Ok(value) = raw.trim().parse::<u64>()
                            && value <= 9_007_199_254_740_991
                        {
                            quota[key] = json!(value);
                        }
                    }
                    Some(quota)
                });
            let nodes = tokio::task::spawn_blocking(move || -> Result<Value> {
                let mut nodes = Engine::subscription(std::str::from_utf8(response.body())?)?;
                ensure!(
                    !nodes.is_empty() && nodes.len() <= 10000,
                    "invalid node count"
                );
                for node in &mut nodes {
                    if matches!(
                        node.get("type").and_then(Value::as_str),
                        Some("hysteria" | "hysteria2")
                    ) && let Some(ports) = node.remove("mport").filter(|v| !v.is_null())
                    {
                        node.entry("ports").or_insert(ports);
                    }
                }
                Ok(json!(nodes))
            })
            .await??;
            return Ok(Self {
                id: String::new(),
                settings: Settings::default(),
                label: if label.is_empty() {
                    host
                } else {
                    label.to_owned()
                },
                url: source.to_owned(),
                updated: now(),
                quota,
                nodes: Arc::new(nodes),
                picks: json!({}),
            });
        }
        bail!("too many redirects")
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Profiles {
    pub profiles: Vec<Profile>,
    pub webdav: Option<webdav::WebDav>,
    pub active: Option<String>,
    pub mode: String,
    pub running: bool,
    #[serde(skip)]
    pub started: Option<u64>,
}

impl Profiles {
    pub async fn engine(&self, port: u16) -> Result<Option<Engine>> {
        let Some(id) = self.active.as_deref() else {
            return Ok(None);
        };
        let profile = self.get(id)?.clone();
        let mode = self.mode.clone();
        tokio::task::spawn_blocking(move || {
            let config = profile.config(&mode, port);
            #[cfg(target_os = "android")]
            let config = {
                let mut value = config;
                value["tun"] = json!({"enable":true,"stack":"mips","auto-route":true,"mtu":1400});
                value
            };
            let engine = Engine::from_yaml(&serde_json::to_string(&config)?)?;
            if let Some(picks) = profile.picks.as_object() {
                for (group, member) in picks {
                    // Subscription refreshes can remove the previously selected node.
                    let _ = engine.select(group, string(member)?);
                }
            }
            Ok(Some(engine))
        })
        .await?
    }

    pub async fn load(root: &Path, key: vault::Key) -> Result<Self> {
        let path = root.join("profiles.enc");
        let legacy = root.join("profiles.json");
        if path.try_exists()? {
            let data =
                serde_json::from_slice(&vault::decrypt(&key, vault::LOCAL, fs::read(path)?)?)?;
            ensure!(
                !legacy.try_exists()?,
                "both plaintext and encrypted service files exist"
            );
            return Ok(data);
        }
        if legacy.try_exists()? {
            let mut data: Self = serde_json::from_reader(fs::File::open(&legacy)?)?;
            data.webdav = None;
            data.stage(root.to_path_buf(), key)
                .await?
                .persist_noclobber(&path)?;
            fs::remove_file(legacy)?;
            return Ok(data);
        }
        Ok(Self {
            profiles: vec![],
            webdav: None,
            active: None,
            mode: "rule".into(),
            running: false,
            started: None,
        })
    }

    pub fn insert(&mut self, mut profile: Profile) -> Result<()> {
        ensure!(
            self.profiles.len() < MAX_PROFILES
                && !self.profiles.iter().any(|p| p.url == profile.url),
            "duplicate subscription or limit reached"
        );
        let mut id = profile.updated;
        profile.id = id.to_string();
        while self.profiles.iter().any(|p| p.id == profile.id) {
            id += 1;
            profile.id = id.to_string();
        }
        self.active.get_or_insert(profile.id.clone());
        self.profiles.push(profile);
        Ok(())
    }

    pub fn snapshot(&self) -> Value {
        let profiles: Vec<_> = self.profiles.iter().map(Profile::summary).collect();
        let webdav = self
            .webdav
            .as_ref()
            .map_or_else(|| json!({"configured":false}), webdav::WebDav::summary);
        json!({"webDav":webdav, "profiles":profiles, "active":self.active, "mode":self.mode, "startedAt":self.started})
    }

    pub fn get(&self, id: &str) -> Result<&Profile> {
        self.profiles
            .iter()
            .find(|p| p.id == id)
            .context("unknown profile")
    }

    pub async fn stage(&self, root: PathBuf, key: vault::Key) -> Result<tempfile::NamedTempFile> {
        let data = self.clone();
        tokio::task::spawn_blocking(move || {
            let mut file = tempfile::NamedTempFile::new_in(root)?;
            file.write_all(&vault::seal(
                &key,
                vault::LOCAL,
                serde_json::to_vec(&data)?,
            )?)?;
            file.as_file().sync_all()?;
            Ok(file)
        })
        .await?
    }
}
