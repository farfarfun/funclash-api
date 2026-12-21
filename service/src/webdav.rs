use super::*;
use digest_auth::{AuthContext, HttpMethod};
use reqwest::{Client, Method, Response, StatusCode, header};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use url::Url;

const FILE: &str = "subscriptions-v2.enc";
const MAX_MANIFEST: usize = 2 << 20;

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct WebDav {
    uri: String,
    user: String,
    password: String,
    #[serde(default)]
    passphrase: String,
    auto: bool,
    last_sync: Option<u64>,
    failed: bool,
}

#[derive(Serialize, Deserialize)]
struct Subscription {
    #[serde(default)]
    settings: profiles::Settings,
    label: String,
    url: String,
}

#[derive(Serialize, Deserialize)]
struct Manifest {
    version: u8,
    subscriptions: Vec<Subscription>,
}

impl WebDav {
    pub fn summary(&self) -> Value {
        json!({"configured":true,"auto":self.auto,"lastSync":self.last_sync,"failed":self.failed})
    }

    fn from_args(args: &Value) -> Result<Self> {
        let mut root = Url::parse(string(&args["uri"])?.trim())?;
        ensure!(
            root.host().is_some()
                && root.username().is_empty()
                && root.password().is_none()
                && root.query().is_none()
                && root.fragment().is_none(),
            "invalid WebDAV address"
        );
        ensure!(
            root.scheme() == "https"
                || (root.scheme() == "http"
                    && matches!(root.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))),
            "WebDAV requires HTTPS"
        );
        root.path_segments_mut()
            .map_err(|_| anyhow::anyhow!("invalid WebDAV address"))?
            .pop_if_empty()
            .push("FunClash")
            .push("");
        let user = string(&args["user"])?.trim();
        let password = string(&args["password"])?;
        ensure!(
            !user.is_empty() && !user.contains(':') && !password.is_empty(),
            "invalid WebDAV credentials"
        );
        let phrase = string(&args["passphrase"])?;
        ensure!(
            phrase.trim().chars().count() >= 12 && phrase.len() <= 1024 && phrase != password,
            "invalid backup passphrase"
        );
        Ok(Self {
            passphrase: phrase.to_owned(),
            uri: root.into(),
            user: user.into(),
            password: password.into(),
            auto: false,
            last_sync: None,
            failed: false,
        })
    }

    async fn request(&self, client: &Client, method: Method, body: &[u8]) -> Result<Response> {
        let mut url = Url::parse(&self.uri)?;
        if method.as_str() != "MKCOL" {
            url = url.join(FILE)?;
        }
        let build = || {
            let request = client.request(method.clone(), url.clone());
            if method == Method::PUT {
                request
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .body(body.to_vec())
            } else {
                request
            }
        };
        let response = build()
            .basic_auth(&self.user, Some(&self.password))
            .send()
            .await?;
        if response.status() == StatusCode::UNAUTHORIZED
            && let Some(mut prompt) = response
                .headers()
                .get_all(header::WWW_AUTHENTICATE)
                .iter()
                .filter_map(|h| h.to_str().ok())
                .find_map(|h| digest_auth::parse(h).ok())
        {
            let context = AuthContext::new_with_method(
                self.user.as_str(),
                self.password.as_str(),
                url.path(),
                Some(body),
                HttpMethod::from(method.as_str()),
            );
            let auth = prompt.respond(&context)?.to_string();
            return Ok(build().header(header::AUTHORIZATION, auth).send().await?);
        }
        Ok(response)
    }

    async fn upload(&self, client: &Client, profiles: &[Profile]) -> Result<()> {
        ensure!(!profiles.is_empty(), "empty subscription list");
        let manifest = Manifest {
            version: 2,
            subscriptions: profiles
                .iter()
                .map(|p| Subscription {
                    settings: p.settings.clone(),
                    url: p.url.clone(),
                    label: p.label.clone(),
                })
                .collect(),
        };
        let bytes = vault::backup(self.passphrase.clone(), serde_json::to_vec(&manifest)?).await?;
        ensure!(bytes.len() <= MAX_MANIFEST, "manifest too large");
        let status = self
            .request(client, Method::from_bytes(b"MKCOL")?, &[])
            .await?
            .status();
        ensure!(
            status.is_success() || status == StatusCode::METHOD_NOT_ALLOWED,
            "WebDAV collection unavailable"
        );
        let status = self.request(client, Method::PUT, &bytes).await?.status();
        ensure!(
            matches!(status.as_u16(), 200 | 201 | 204),
            "WebDAV upload failed"
        );
        Ok(())
    }

    async fn download(&self, client: &Client) -> Result<Vec<Subscription>> {
        let mut response = self.request(client, Method::GET, &[]).await?;
        ensure!(
            response.status() == StatusCode::OK,
            "WebDAV download failed"
        );
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            ensure!(
                bytes.len() + chunk.len() <= MAX_MANIFEST,
                "manifest too large"
            );
            bytes.extend_from_slice(&chunk);
        }
        let bytes = vault::restore(self.passphrase.clone(), bytes).await?;
        let manifest: Manifest = serde_json::from_slice(&bytes)?;
        ensure!(
            manifest.version == 2
                && !manifest.subscriptions.is_empty()
                && manifest.subscriptions.len() <= MAX_PROFILES,
            "invalid subscription manifest"
        );
        Ok(manifest.subscriptions)
    }
}

pub(super) fn sources(profiles: &[Profile]) -> HashSet<(String, String)> {
    profiles.iter().map(|p| (p.id.clone(), p.url.clone())).collect()
}

impl Service {
    pub async fn sync_subscriptions(&self) {
        let mut tick = tokio::time::interval(Duration::from_secs(900));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            let Ok(_operation) = self.dav_lock.try_lock() else {
                continue;
            };
            let settings = self.state.lock().await.data.webdav.clone();
            if let Some(dav) = settings.filter(|d| d.auto)
                && self.restore_subscriptions(&dav).await.is_err()
            {
                eprintln!("WebDAV sync failed. Retrying on the next scheduled check.");
            }
        }
    }

    pub(super) async fn webdav(&self, method: &str, args: &Value) -> Result<Value> {
        let _operation = self
            .dav_lock
            .try_lock()
            .context("WebDAV operation in progress")?;
        let settings = self.state.lock().await.data.webdav.clone();
        let settings = match method {
            "panel.setWebDav" if args.is_null() => None,
            "panel.setWebDav" => {
                let dav = WebDav::from_args(args)?;
                let status = dav
                    .request(&self.dav_client, Method::GET, &[])
                    .await?
                    .status();
                ensure!(matches!(status.as_u16(), 200 | 404), "WebDAV unavailable");
                if status.as_u16() == 200 {
                    dav.download(&self.dav_client).await?;
                }
                Some(dav)
            }
            "panel.setWebDavAuto" => {
                let mut dav = settings.context("WebDAV not configured")?;
                dav.auto = args.as_bool().context("invalid_arguments")?;
                Some(dav)
            }
            "panel.backupSubscriptions" => {
                let dav = settings.context("WebDAV not configured")?;
                let profiles = self.state.lock().await.data.profiles.clone();
                dav.upload(&self.dav_client, &profiles).await?;
                return Ok(json!(profiles.len()));
            }
            "panel.restoreSubscriptions" => {
                let dav = settings.context("WebDAV not configured")?;
                return self.restore_subscriptions(&dav).await;
            }
            _ => bail!("not_implemented"),
        };
        let mut state = self.state.lock().await;
        let mut next = state.data.clone();
        next.webdav = settings;
        self.commit(&mut state, next, false, None).await?;
        Ok(json!(true))
    }

    async fn fetch_subscriptions(&self, dav: &WebDav, mut known: HashSet<String>) -> Result<Vec<Profile>> {
        let sources = dav.download(&self.dav_client).await?;
        let mut added = Vec::new();
        let mut size = 0;
        for source in sources {
            if !known.insert(source.url.clone()) {
                continue;
            }
            ensure!(known.len() <= MAX_PROFILES, "too many subscriptions");
            source.settings.validate(&source.url)?;
            let mut profile = Profile::download(&self.client, &source.url, &source.label).await?;
            profile.settings = source.settings;
            size += serde_json::to_vec(&profile)?.len();
            ensure!(size <= 32 << 20, "subscriptions too large");
            added.push(profile);
        }
        Ok(added)
    }

    async fn restore_subscriptions(&self, dav: &WebDav) -> Result<Value> {
        let baseline = sources(&self.state.lock().await.data.profiles);
        let known = baseline.iter().map(|(_, url)| url.clone()).collect();
        let result = timeout(Duration::from_secs(120), self.fetch_subscriptions(dav, known))
            .await
            .context("WebDAV timeout")
            .and_then(|r| r);
        let mut state = self.state.lock().await;
        let data = &mut state.data;
        ensure!(sources(&data.profiles) == baseline, "subscriptions changed during restore");
        if matches!(&result, Ok(profiles) if profiles.is_empty())
            && let Some(settings) = data.webdav.as_mut()
            && !settings.failed
        {
            settings.last_sync = Some(now());
            self.updates.send_replace(data.snapshot());
            return Ok(json!(0));
        }
        let mut next = data.clone();
        let dav = next.webdav.as_mut().context("WebDAV not configured")?;
        dav.failed = result.is_err();
        let profiles = match result {
            Ok(profiles) => profiles,
            Err(error) => {
                if !data.webdav.as_ref().is_some_and(|d| d.failed) {
                    self.commit(&mut state, next, false, None).await?;
                }
                return Err(error);
            }
        };
        dav.last_sync = Some(now());
        let before = next.profiles.len();
        for profile in profiles {
            next.insert(profile)?;
        }
        let reload = next.active != data.active;
        let added = next.profiles.len() - before;
        self.commit(&mut state, next, reload, None).await?;
        Ok(json!(added))
    }
}
