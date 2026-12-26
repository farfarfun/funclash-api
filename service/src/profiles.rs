use super::*;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;

mod config;
mod providers;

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
    #[serde(skip)]
    pub previous: Option<Arc<Profile>>,
    #[serde(default)]
    quota: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    etag: Option<String>,
    nodes: Arc<Value>,
    #[serde(default)]
    routing: Arc<Value>,
    #[serde(default)]
    sources: Arc<Vec<providers::Source>>,
    pub picks: Value,
    #[serde(default)]
    added_rules: Arc<Vec<String>>,
    #[serde(default)]
    rule_revision: u64,
    #[serde(default)]
    dns: Arc<serde_json::Map<String, Value>>,
    #[serde(default)]
    dns_revision: u64,
}

pub(super) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn etag(headers: &http::HeaderMap) -> Option<String> {
    let value = headers.get(http::header::ETAG)?.to_str().ok()?;
    let quoted = value.strip_prefix("W/").unwrap_or(value);
    (value.len() <= 1024
        && quoted.len() >= 2
        && quoted.starts_with('"')
        && quoted.bytes().all(|b| b.is_ascii_graphic())
        && quoted.ends_with('"')
        && !quoted[1..quoted.len() - 1].contains('"'))
    .then(|| value.to_owned())
}

impl Profile {
    pub fn due(&self, time: u64) -> bool {
        funclash_profile::updates::due(
            self.settings.auto_update,
            Some(self.updated.try_into().unwrap_or(i64::MAX)),
            i64::from(self.settings.interval_minutes) * 60_000,
            time.try_into().unwrap_or(i64::MAX),
        )
    }

    pub fn same_routing(&self, other: &Self) -> bool {
        self.same_config(other) && Arc::ptr_eq(&self.sources, &other.sources)
    }

    pub fn same_config(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.routing, &other.routing)
    }

    pub fn summary(&self) -> Value {
        json!({"canRollback":self.previous.is_some(), "id": self.id, "settings":self.settings, "label":self.label, "updated":self.updated, "quota":self.quota, "picks": self.picks, "hasProviders":!self.sources.is_empty()})
    }

    pub fn observe_quota(&mut self, previous: &Self) {
        if self.url == previous.url
            && self.quota != previous.quota
            && let Some(quota) = &mut self.quota
        {
            funclash_profile::updates::observe_quota(
                quota,
                previous.quota.as_ref().unwrap_or(&Value::Null),
                previous.updated / 1000,
                self.updated / 1000,
            );
        }
    }

    pub fn retain_edits(&mut self, previous: &Self) {
        self.id = previous.id.clone();
        self.picks = previous.picks.clone();
        self.added_rules = previous.added_rules.clone();
        self.rule_revision = previous.rule_revision;
        self.dns = previous.dns.clone();
        self.dns_revision = previous.dns_revision;
    }

    pub async fn download(client: &Engine, source: &str, label: &str) -> Result<Self> {
        Self::fetch(client, source, label, None).await
    }

    pub async fn fetch(
        client: &Engine,
        source: &str,
        label: &str,
        previous: Option<&Self>,
    ) -> Result<Self> {
        let previous = previous.filter(|p| p.url == source);
        ensure!(
            source.len() <= 8192 && label.len() <= 256,
            "invalid subscription"
        );
        let origin = Url::parse(source)?;
        let mut url = origin.clone();
        let host = url.host_str().context("missing host")?.to_owned();
        for _ in 0..5 {
            ensure!(
                matches!(url.scheme(), "http" | "https")
                    && url.username().is_empty()
                    && url.password().is_none(),
                "invalid subscription URL"
            );
            let cached = previous.filter(|p| p.etag.is_some() && url == origin);
            let mut request =
                http::Request::get(url.as_str()).header("user-agent", "Clash.Meta/FunClash");
            if let Some(tag) = cached.and_then(|p| p.etag.as_deref()) {
                request = request.header(http::header::IF_NONE_MATCH, tag);
            }
            let request = request.body(Vec::new())?;
            let (response, truncated, _) = client.request_with("DIRECT", request, 8 << 20).await?;
            if response.status() == http::StatusCode::NOT_MODIFIED {
                let mut unchanged = cached.context("missing subscription cache")?.clone();
                if let Some(quota) = &mut unchanged.quota && quota["sample"].is_null() {
                    funclash_profile::updates::observe_quota(quota, &Value::Null, 0, unchanged.updated / 1000);
                }
                unchanged.updated = now();
                if let Some(header) = response
                    .headers()
                    .get("subscription-userinfo")
                    .and_then(|h| h.to_str().ok())
                {
                    unchanged.quota = Some(funclash_common::subscription::quota(header));
                }
                if let Some(sources) = unchanged.providers().as_array() {
                    for args in sources {
                        unchanged.refresh_provider(args).await?;
                    }
                }
                return Ok(unchanged);
            }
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
            let tag = if url == origin {
                etag(response.headers())
            } else {
                None
            };
            let mut quota = response
                .headers()
                .get("subscription-userinfo")
                .and_then(|header| header.to_str().ok())
                .map(funclash_common::subscription::quota);
            let (nodes, mut routing) = tokio::task::spawn_blocking(move || {
                Self::decode(std::str::from_utf8(response.body())?)
            })
            .await??;
            let sources = providers::resolve(&mut routing, &origin, previous).await?;
            let old = previous.map(|p| (p.nodes.clone(), p.routing.clone()));
            let (nodes, routing) = tokio::task::spawn_blocking(move || -> Result<_> {
                Self::validate(&nodes, &mut routing)?;
                if let Some((old_nodes, old_routing)) = old
                    && *old_nodes == nodes
                    && *old_routing == routing
                {
                    return Ok((old_nodes, old_routing));
                }
                Ok((Arc::new(nodes), Arc::new(routing)))
            })
            .await??;
            let updated = now();
            if let Some(value) = &mut quota {
                funclash_profile::updates::observe_quota(value, &Value::Null, 0, updated / 1000);
            }
            return Ok(Self {
                id: String::new(),
                settings: Settings::default(),
                label: if label.is_empty() {
                    host
                } else {
                    label.to_owned()
                },
                url: source.to_owned(),
                updated,
                previous: None,
                etag: tag,
                quota,
                nodes,
                routing,
                sources: Arc::new(sources),
                picks: json!({}),
                added_rules: Arc::default(),
                rule_revision: 0,
                dns: Arc::default(),
                dns_revision: 0,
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
    pub vpn: Option<Network>,
    #[serde(skip)]
    pub has_tunnel: bool,
    #[serde(skip)]
    pub started: Option<u64>,
}

impl Profiles {
    pub async fn engine(&self, port: u16) -> Result<Option<Engine>> {
        let Some(id) = self.active.as_deref() else {
            return Ok(None);
        };
        Ok(Some(self.get(id)?.engine(&self.mode, port, self.vpn).await?))
    }

    pub async fn prepare(
        &mut self,
        current: &Self,
        port: u16,
        reload: bool,
    ) -> Result<Option<Engine>> {
        let mut active = None;
        let previous: std::collections::HashMap<_, _> =
            current.profiles.iter().map(|p| (&p.id, p)).collect();
        for profile in &mut self.profiles {
            let selected = Some(&profile.id) == self.active.as_ref();
            let changed = match previous.get(&profile.id) {
                Some(old) => {
                    !Arc::ptr_eq(&old.nodes, &profile.nodes)
                        || !Arc::ptr_eq(&old.routing, &profile.routing)
                        || old.rule_revision != profile.rule_revision
                        || old.dns_revision != profile.dns_revision
                }
                None => true,
            };
            if !(changed || selected && reload) {
                continue;
            }
            let engine = profile.engine(&self.mode, port, self.vpn).await?;
            if let Some(picks) = profile.picks.as_object_mut() {
                picks.retain(|group, member| {
                    engine.selected(group).is_some_and(|name| member == &name)
                });
            }
            if selected {
                active = Some(engine);
            }
        }
        Ok(active)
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
            vpn: None,
            has_tunnel: false,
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
        json!({"serviceVersion":env!("CARGO_PKG_VERSION"),"tunEnabled":self.has_tunnel && self.started.is_some(),"supportsLiveSearch":true,"supportsTrafficHistory":true,"supportsActivityPages":true,"supportsDelayDetails":true,"supportsProviders":true,"supportsDnsOverrides":true,"supportsAddedRules":true,"webDav":webdav, "profiles":profiles, "active":self.active, "mode":self.mode, "startedAt":self.started})
    }

    pub fn get(&self, id: &str) -> Result<&Profile> {
        self.profiles
            .iter()
            .find(|p| p.id == id)
            .context("unknown profile")
    }

    pub fn get_mut(&mut self, id: &str) -> Result<&mut Profile> {
        self.profiles
            .iter_mut()
            .find(|p| p.id == id)
            .context("unknown profile")
    }

    pub async fn stage(&self, root: PathBuf, key: vault::Key) -> Result<tempfile::NamedTempFile> {
        let mut data = self.clone();
        if data.vpn.is_some() {
            data.running = false;
        }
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

#[cfg(test)]
mod tests;
