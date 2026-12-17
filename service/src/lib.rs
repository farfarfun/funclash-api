use anyhow::{Context, Result, bail, ensure};
use funclash_core::Core;
use funroute::Engine;
use profiles::{Profile, Profiles, now};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::sync::{Mutex, broadcast, mpsc};
use tokio::{sync::watch, time::timeout};

mod profiles;
mod webdav;

const MAX_PROFILES: usize = 128;

fn string(value: &Value) -> Result<&str> {
    value.as_str().context("invalid_arguments")
}

pub struct Service {
    root: PathBuf,
    port: u16,
    core: Core,
    client: Engine,
    data: Mutex<Profiles>,
    dav_client: reqwest::Client,
    dav_lock: Mutex<()>,
    updates: watch::Sender<Value>,
    traffic: broadcast::Sender<Value>,
}

impl Service {
    pub fn updates(&self) -> watch::Receiver<Value> {
        self.updates.subscribe()
    }

    pub fn traffic(&self) -> broadcast::Receiver<Value> {
        self.traffic.subscribe()
    }

    pub async fn open(root: PathBuf, port: u16) -> Result<Arc<Self>> {
        let data = Profiles::load(&root.join("profiles.json"))?;
        let (tx, _) = mpsc::channel(1);
        let core = Core::new(tx);
        let service = Arc::new(Self {
            root,
            port,
            core,
            client: Engine::from_yaml("rules: ['MATCH,DIRECT']")?,
            data: Mutex::new(data),
            dav_client: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .connect_timeout(Duration::from_secs(8))
                .timeout(Duration::from_secs(20))
                .build()?,
            dav_lock: Mutex::new(()),
            updates: watch::channel(Value::Null).0,
            traffic: broadcast::channel(2).0,
        });
        {
            let mut data = service.data.lock().await;
            service.apply(&data).await?;
            if data.running {
                match service.running(true).await {
                    Ok(()) => data.started = Some(now()),
                    Err(_) => {
                        eprintln!(
                            "Could not restore the proxy listener. Check the proxy port and start it from the panel."
                        );
                        data.running = false;
                    }
                }
            }
            service.updates.send_replace(data.snapshot());
        }
        Ok(service)
    }

    async fn apply(&self, data: &Profiles) -> Result<()> {
        if data.active.is_none() {
            self.core.call("shutdown", &Value::Null).await?;
        }
        self.core
            .call("initClash", &json!({"home-dir":self.root}))
            .await?;
        if let Some(id) = &data.active {
            let profile = data.get(id)?;
            self.core
                .configure(profile.config(&data.mode, self.port), &profile.picks)
                .await?;
        }
        Ok(())
    }

    async fn running(&self, enabled: bool) -> Result<()> {
        let method = if enabled {
            "startListener"
        } else {
            "stopListener"
        };
        self.core.call(method, &Value::Null).await?;
        Ok(())
    }

    pub async fn call(&self, method: &str, args: &Value) -> Result<Value> {
        match method {
            "panel.setWebDav"
            | "panel.setWebDavAuto"
            | "panel.backupSubscriptions"
            | "panel.restoreSubscriptions" => return self.webdav(method, args).await,
            "panel.getStartTime" => return Ok(self.updates.borrow()["startedAt"].clone()),
            "getProxies" => return self.core.call(method, args).await,
            _ => {}
        }

        let download = match method {
            "panel.importSubscription" => Some((
                string(&args["url"])?.to_owned(),
                args["label"].as_str().unwrap_or_default().to_owned(),
                None,
            )),
            "panel.updateSubscription" => {
                let profile = self.data.lock().await.get(string(args)?)?.clone();
                Some((
                    profile.url.clone(),
                    profile.label.clone(),
                    Some(profile.updated),
                ))
            }
            _ => None,
        };
        if let Some((url, label, revision)) = download {
            let mut profile = timeout(
                Duration::from_secs(30),
                Profile::download(&self.client, &url, &label),
            )
            .await??;
            let mut current = self.data.lock().await;
            let mut next = current.clone();
            if let Some(revision) = revision {
                let previous = next
                    .profiles
                    .iter_mut()
                    .find(|p| p.id == args.as_str().unwrap_or_default())
                    .context("unknown profile")?;
                ensure!(previous.updated == revision, "stale update");
                profile.id = previous.id.clone();
                profile.picks = previous.picks.clone();
                *previous = profile;
            } else {
                next.insert(profile)?;
            }
            let reload = next.active != current.active
                || args
                    .as_str()
                    .is_some_and(|id| Some(id) == next.active.as_deref());
            self.commit(&mut current, next, reload, None).await?;
            return Ok(json!(true));
        }
        let mut current = self.data.lock().await;
        let mut next = current.clone();
        let mut selection = None;
        let reload = match method {
            "panel.activateProfile" => {
                next.active = Some(next.get(string(args)?)?.id.clone());
                next.active != current.active
            }
            "panel.deleteSubscription" => {
                let id = string(args)?;
                next.get(id)?;
                next.profiles.retain(|p| p.id != id);
                if next.active.as_deref() == Some(id) {
                    next.active = next.profiles.first().map(|p| p.id.clone());
                    next.running &= next.active.is_some();
                }
                next.active != current.active
            }
            "panel.selectProxy" => {
                let id = string(&args["profileId"])?;
                ensure!(next.active.as_deref() == Some(id), "inactive profile");
                let (group, proxy) = (string(&args["group"])?, string(&args["proxy"])?);
                let profile = next
                    .profiles
                    .iter_mut()
                    .find(|p| p.id == id)
                    .context("unknown profile")?;
                profile.picks[group] = json!(proxy);
                selection = Some(json!({"group-name":group, "proxy-name":proxy}));
                false
            }
            "panel.setMode" => {
                let mode = string(args)?;
                ensure!(matches!(mode, "rule" | "global" | "direct"), "invalid mode");
                next.mode = mode.into();
                next.mode != current.mode
            }
            "panel.setRunning" => {
                next.running = args.as_bool().context("invalid_arguments")?;
                ensure!(
                    !next.running || next.active.is_some(),
                    "import a subscription first"
                );
                false
            }
            "panel.applyProfile" | "panel.restartCore" => true,
            _ => bail!("not_implemented"),
        };
        self.commit(&mut current, next, reload, selection).await?;
        Ok(json!(true))
    }

    async fn commit(
        &self,
        current: &mut Profiles,
        mut next: Profiles,
        reload: bool,
        selection: Option<Value>,
    ) -> Result<()> {
        if next.running != current.running {
            next.started = next.running.then(now);
        }
        let staged = next.stage(self.root.clone()).await?;
        if reload {
            self.apply(&next).await?;
        } else if let Some(args) = selection {
            let result = self.core.call("changeProxy", &args).await?;
            ensure!(result["message"] == "", "invalid selection");
        } else if next.running != current.running {
            self.running(next.running).await?;
        }
        if let Err(error) = staged.persist(self.root.join("profiles.json")) {
            self.apply(current).await?;
            self.running(current.running).await?;
            return Err(error.error.into());
        }
        *current = next;
        self.updates.send_replace(current.snapshot());
        Ok(())
    }

    pub async fn sample(&self) {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            if self.traffic.receiver_count() != 0
                && self.data.lock().await.running
                && let Ok(stats) = self
                    .core
                    .call("getTrafficSnapshot", &Value::Bool(false))
                    .await
            {
                let _ = self.traffic.send(stats);
            }
        }
    }

    pub async fn refresh(&self) {
        loop {
            let due: Vec<_> = self
                .data
                .lock()
                .await
                .profiles
                .iter()
                .filter(|p| now().saturating_sub(p.updated) >= 24 * 3600 * 1000)
                .map(|p| p.id.clone())
                .collect();
            for id in due {
                if self
                    .call("panel.updateSubscription", &json!(id))
                    .await
                    .is_err()
                {
                    eprintln!("Could not refresh subscription {id}. Keeping the previous nodes.");
                }
            }
            tokio::time::sleep(Duration::from_secs(900)).await;
        }
    }
}
