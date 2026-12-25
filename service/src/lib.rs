use anyhow::{Context, Result, bail, ensure};
use funroute::{Engine, Running};
use profiles::{Profile, Profiles, now};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::{Mutex, MutexGuard, broadcast, watch},
    time::timeout,
};

mod activity;
use funclash_common::activity::Activity;
mod dashboard;
mod network;
pub use network::Network;
mod profiles;
use funclash_common::{routing, rpc::string, traffic};
mod vault;
mod webdav;

const MAX_PROFILES: usize = 128;

type RefreshFailures = HashMap<(u64, Value), (u32, u64)>;

#[cfg(unix)]
pub type OpenTunnel = Arc<dyn Fn(&Engine) -> Result<std::os::fd::OwnedFd> + Send + Sync>;

struct State {
    #[cfg(unix)]
    tunnel: Option<OpenTunnel>,
    data: Profiles,
    engine: Option<Engine>,
    listener: Option<Running>,
    activity: Option<Activity>,
    logs: Option<dashboard::Logs>,
    history: [traffic::History; 2],
    usage: traffic::Ledger,
}

impl Drop for State {
    fn drop(&mut self) {
        self.sample();
    }
}

impl State {
    fn sample(&mut self) -> Option<Value> {
        self.listener.as_ref()?;
        let engine = self.engine.as_ref()?;
        let time = now() / 1000;
        let totals = engine.traffic_by_outbound();
        let counters = engine.traffic();
        traffic::record(&mut self.history, time / 3600, &counters, &totals["proxy"]);
        self.usage.tick(time, &totals);
        engine.visit_usage(self.usage.enabled(), |row, bytes| self.usage.attribute(time, row, bytes));
        Some(counters)
    }

    async fn activate(&mut self, engine: Option<Engine>, running: bool) -> Result<()> {
        // A running listener keeps its event registry and byte counters on reload.
        let registry = if self.listener.is_some() { &self.engine } else { &engine };
        let logs = registry.as_ref().filter(|_| running && self.data.vpn.is_some())
            .map(|engine| dashboard::Logs::new(engine.clone()));
        let activity = registry
            .as_ref()
            .filter(|_| running)
            .map(|engine| Activity::new(engine.subscribe_connections(),engine.subscribe_dns()));
        if running {
            let next = engine.clone().context("missing active profile")?;
            next.traffic_by_outbound();
            match self.listener.as_mut() {
                Some(listener) => listener.reload(next).await?,
                None => {
                    #[cfg(unix)]
                    if let Some(open) = &self.tunnel {
                        let fd = open(&next)?;
                        self.listener = Some(next.start_with_tun_fd(fd).await?);
                        self.logs = logs;
                        self.activity = activity;
                        self.engine = engine;
                        return Ok(());
                    }
                    self.listener = Some(next.start().await?);
                }
            }
        } else {
            self.sample();
            self.listener = None;
            self.usage.flush();
        }
        self.logs = logs;
        self.activity = activity;
        self.engine = engine;
        Ok(())
    }

    fn proxies(&self) -> Value {
        let Some(engine) = &self.engine else {
            return json!({"proxies":{}, "all":[]});
        };
        match self
            .data
            .active
            .as_deref()
            .and_then(|id| self.data.get(id).ok())
        {
            Some(profile) => profile.proxies(engine),
            None => json!({"proxies":{}, "all":[]}),
        }
    }
}

pub struct Service {
    root: PathBuf,
    port: u16,
    client: Engine,
    key: vault::Key,
    state: Mutex<State>,
    writer: Mutex<()>,
    #[cfg(test)]
    staging: Mutex<()>,
    proxies: routing::ProxyCache,
    dav_client: reqwest::Client,
    dav_lock: Mutex<()>,
    probe_slots: tokio::sync::Semaphore,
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

    pub async fn open(
        root: PathBuf,
        port: u16,
        key: vault::Key,
        #[cfg(unix)] tunnel: Option<OpenTunnel>,
    ) -> Result<Arc<Self>> {
        Self::open_network(root, Network { port, ..Default::default() }, key,
            #[cfg(unix)] tunnel).await
    }

    pub async fn open_network(
        root: PathBuf,
        network: Network,
        key: vault::Key,
        #[cfg(unix)] tunnel: Option<OpenTunnel>,
    ) -> Result<Arc<Self>> {
        let port = network.port;
        let mut data = Profiles::load(&root, key).await?;
        #[cfg(unix)]
        {
            data.has_tunnel = tunnel.is_some();
        }
        if data.has_tunnel && !cfg!(target_os = "android") {
            ensure!(data.active.is_some(), "import a subscription first");
            data.vpn = Some(network);
            data.running = true;
        }
        let engine = data.engine(port).await?;
        let mut state = State {
            #[cfg(unix)]
            tunnel,
            data,
            engine,
            listener: None,
            activity: None,
            logs: None,
            history: Default::default(),
            usage: traffic::Ledger::open(&root, now() / 1000),
        };
        if state.data.running {
            match state.activate(state.engine.clone(), true).await {
                Ok(()) => state.data.started = Some(now()),
                Err(error) if state.data.vpn.is_some() => return Err(error),
                Err(_) => {
                    eprintln!(
                        "Could not restore the proxy listener. Check the proxy port and start it from the panel."
                    );
                    state.data.running = false;
                }
            }
        }
        let updates = watch::channel(state.data.snapshot()).0;
        Ok(Arc::new(Self {
            root,
            port,
            key,
            client: Engine::from_yaml("rules: ['MATCH,DIRECT']")?,
            state: Mutex::new(state),
            writer: Mutex::new(()),
            #[cfg(test)]
            staging: Mutex::new(()),
            proxies: Default::default(),
            dav_client: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .connect_timeout(Duration::from_secs(8))
                .timeout(Duration::from_secs(20))
                .build()?,
            dav_lock: Mutex::new(()),
            probe_slots: tokio::sync::Semaphore::new(funclash_common::probe::MAX_CONCURRENT),
            updates,
            traffic: broadcast::channel(2).0,
        }))
    }

    pub async fn call(&self, method: &str, args: &Value) -> Result<Value> {
        self.dispatch(method, args, None).await
    }

    async fn dispatch(&self, method: &str, args: &Value, scheduled: Option<u64>) -> Result<Value> {
        match method {
            "panel.setWebDav"
            | "panel.setWebDavAuto"
            | "panel.backupSubscriptions"
            | "panel.restoreSubscriptions" => return self.webdav(method, args).await,
            "panel.getStartTime" => return Ok(self.updates.borrow()["startedAt"].clone()),
            "panel.delays" => return self.delays(args).await,
            "panel.trafficReport" => return self.state.lock().await.usage.report(args),
            "panel.trafficSettings" => {
                let mut state = self.state.lock().await;
                let State { engine, usage, .. } = &mut *state;
                let time = now() / 1000;
                if let Some(e) = engine.as_ref() {
                    usage.tick(time, &e.traffic_by_outbound());
                    e.visit_usage(usage.enabled(), |row, bytes| usage.attribute(time, row, bytes));
                }
                let result = usage.configure(time, args)?;
                if let Some(e) = engine {
                    if args["clear"] == true { e.visit_usage(false, |_,_|{}); }
                    e.visit_usage(usage.enabled(), |_,_|{});
                }
                return Ok(result);
            }
            "getTraffic" | "getTotalTraffic" | "getTrafficSnapshot" => {
                let mut state = self.state.lock().await;
                let State { engine, history, .. } = &mut *state;
                return traffic::read(history, method, args, now() / 3_600_000, |proxy| {
                    let engine = engine.as_ref().context("inactive")?;
                    Ok(if proxy {
                        engine.traffic_by_outbound()["proxy"].take()
                    } else {
                        engine.traffic()
                    })
                });
            }
            "panel.activity" => {
                let mut state = self.state.lock().await;
                let State {
                    activity, engine, ..
                } = &mut *state;
                return match (activity, engine) {
                    (Some(activity), Some(engine)) => activity.rows(||engine.connections(), args),
                    _ if args["view"] == "live" && args["paged"] == true => Ok(json!({"rows":[],"next":null})),
                    _ => Ok(json!([])),
                };
            }
            "panel.getProviders" => {
                return Ok(self.state.lock().await.data.get(string(args)?)?.providers());
            }
            "panel.updateProvider" => {
                let id = string(&args["profileId"])?;
                let old = self.state.lock().await.data.get(id)?.clone();
                if scheduled.is_some_and(|version| !old.settings.auto_update || version != old.updated) {
                    return Ok(json!(false));
                }
                let mut refreshed = old.clone();
                timeout(Duration::from_secs(30), refreshed.refresh_provider(args)).await??;
                let (_writer, state) = self.begin_write().await;
                let current = state.data.get(id)?;
                if scheduled.is_some() && !current.settings.auto_update {
                    return Ok(json!(false));
                }
                ensure!(current.same_routing(&old), "stale provider");
                let reload = state.data.active.as_deref() == Some(id) && !current.same_config(&refreshed);
                let mut next = state.data.clone();
                next.get_mut(id)?.apply_provider(refreshed)?;
                self.commit(state, next, reload).await?;
                return Ok(json!(true));
            }
            "panel.getDnsOverrides" => {
                return Ok(self
                    .state
                    .lock()
                    .await
                    .data
                    .get(string(args)?)?
                    .dns_overrides());
            }
            "panel.getAddedRules" => {
                return Ok(self.state.lock().await.data.get(string(args)?)?.rules());
            }
            "getProxies" => {
                let state = self.state.lock().await;
                let Some(engine) = &state.engine else {
                    return routing::snapshot(state.proxies(), args);
                };
                let generation = engine.proxy_revision();
                if let Some(delta) = self.proxies.delta(generation, args, |name| Some((engine.selected(name)?, engine.smart_status(name)))) {
                    return Ok(delta);
                }
                let response = state.proxies();
                drop(state);
                return self.proxies.snapshot(generation, response, args);
            }
            _ => {}
        }

        if method == "panel.editSubscription" {
            let id = string(&args["id"])?;
            let label = string(&args["label"])?.trim();
            ensure!(!label.is_empty() && label.len() <= 256, "invalid label");
            let settings: profiles::Settings = serde_json::from_value(args["settings"].clone())?;
            let old = self.state.lock().await.data.get(id)?.clone();
            if let Some(expected) = args.get("expected") {
                let snapshot = old.summary();
                ensure!(expected["label"] == snapshot["label"]
                    && expected["updated"] == snapshot["updated"]
                    && ["autoUpdate","intervalMinutes","airportUrl"].iter().all(|key| expected[*key] == snapshot["settings"][*key]), "stale edit");
            }
            let source = args["url"]
                .as_str()
                .filter(|url| !url.is_empty())
                .unwrap_or(&old.url);
            settings.validate(source)?;
            let replacement = if source != old.url {
                Some(
                    timeout(
                        Duration::from_secs(30),
                        Profile::download(&self.client, source, label),
                    )
                    .await??,
                )
            } else {
                None
            };
            let (_writer, state) = self.begin_write().await;
            let mut next = state.data.clone();
            ensure!(
                !next.profiles.iter().any(|p| p.id != id && p.url == source),
                "duplicate subscription"
            );
            let reload = replacement.is_some() && next.active.as_deref() == Some(id);
            let current = next.get_mut(id)?;
            ensure!(
                current.same_routing(&old)
                    && current.updated == old.updated
                    && current.settings == old.settings
                    && current.label == old.label,
                "stale edit"
            );
            if let Some(mut profile) = replacement {
                profile.retain_edits(current);
                *current = profile;
            }
            current.label = label.into();
            current.settings = settings;
            self.commit(state, next, reload).await?;
            return Ok(json!(true));
        }

        let download = match method {
            "panel.importSubscription" => Some((
                string(&args["url"])?.to_owned(),
                args["label"].as_str().unwrap_or_default().to_owned(),
                None,
            )),
            "panel.updateSubscription" => {
                let profile = self.state.lock().await.data.get(string(args)?)?.clone();
                if let Some(revision) = scheduled
                    && (profile.updated != revision || !profile.due(now()))
                {
                    return Ok(json!(false));
                }
                Some((profile.url.clone(), profile.label.clone(), Some(profile)))
            }
            _ => None,
        };
        if let Some((url, label, revision)) = download {
            let mut profile = timeout(
                Duration::from_secs(30),
                Profile::fetch(&self.client, &url, &label, revision.as_ref()),
            )
            .await??;
            let (_writer, state) = self.begin_write().await;
            let current = &state.data;
            let mut next = current.clone();
            let mut changed = true;
            if let Some(revision) = revision {
                let previous = next.get_mut(string(args)?)?;
                if scheduled.is_some() && (!previous.due(now()) || !previous.same_routing(&revision)) {
                    return Ok(json!(false));
                }
                ensure!(previous.same_routing(&revision) && previous.updated == revision.updated
                    && previous.url == revision.url && previous.settings == revision.settings
                    && previous.label == revision.label, "stale update");
                profile.settings = previous.settings.clone();
                profile.label = previous.label.clone();
                profile.observe_quota(previous);
                profile.retain_edits(previous);
                profile.updated = profile.updated.max(previous.updated.saturating_add(1));
                changed = !profile.same_config(previous);
                if changed {
                    previous.previous = None;
                    profile.previous = Some(std::sync::Arc::new(previous.clone()));
                } else {
                    profile.previous = previous.previous.clone();
                }
                *previous = profile;
            } else {
                next.insert(profile)?;
            }
            let reload = next.active != current.active
                || changed && args
                    .as_str()
                    .is_some_and(|id| Some(id) == next.active.as_deref());
            self.commit(state, next, reload).await?;
            return Ok(json!(true));
        }
        let (_writer, state) = self.begin_write().await;
        let current = &state.data;
        let mut next = current.clone();
        let reload = match method {
            "panel.activateProfile" | "panel.deleteSubscription" => {
                let id = string(args)?;
                let remove = method == "panel.deleteSubscription";
                let plan = funclash_profile::updates::transition(
                    next.active.clone(), next.profiles.iter().map(|p| p.id.clone()), id.to_owned(), remove,
                ).context("unknown profile")?;
                if remove {
                    next.profiles.retain(|p| p.id != id);
                }
                next.active = plan.active;
                next.running &= !plan.stop;
                next.active != current.active
            }
            "panel.rollbackSubscription" => {
                let id = string(&args["profileId"])?;
                let profile = next.get_mut(id)?;
                ensure!(Some(profile.updated) == args["updated"].as_u64(), "stale update");
                let mut old = (*profile.previous.take().context("history unavailable")?).clone();
                ensure!(old.url == profile.url && old.id == profile.id, "stale subscription");
                old.settings = profile.settings.clone();
                old.label = profile.label.clone();
                old.retain_edits(profile);
                *profile = old;
                next.active.as_deref() == Some(id)
            }
            "panel.setDnsOverrides" => {
                let id = string(&args["profileId"])?;
                next.get_mut(id)?.set_dns(args)?;
                next.active.as_deref() == Some(id)
            }
            "panel.setAddedRules" => {
                let id = string(&args["profileId"])?;
                next.get_mut(id)?.set_rules(args)?;
                next.active.as_deref() == Some(id)
            }
            "panel.selectProxy" => {
                let id = string(&args["profileId"])?;
                ensure!(funclash_profile::panel::accepts_target(method, id, next.active.as_deref(), &[]), "inactive profile");
                let (group, proxy) = (string(&args["group"])?, string(&args["proxy"])?);
                if let Some(engine) = state.engine.as_ref().filter(|e| e.smart_status(group).is_some()) {
                    engine.pin_smart(group, proxy)?;
                    self.updates.send_replace(state.data.snapshot());
                    return Ok(json!(true));
                }
                let profile = next.get_mut(id)?;
                let picks = profile.picks.as_object_mut().context("invalid picks")?;
                if proxy.is_empty() {
                    picks.remove(group);
                } else {
                    picks.insert(group.to_owned(), json!(proxy));
                }
                drop(state);
                let mut staged = Some(self.stage(&next).await?);
                let mut state = self.state.lock().await;
                let current = &state.data;
                let before = current.get(id)?.picks[group].as_str().unwrap_or_default();
                let engine = state.engine.as_ref().context("missing active profile")?;
                let outcome = funclash_profile::picks::select(
                    current.active.as_deref(), id, group, before, proxy, |op, member| {
                        std::future::ready(match op {
                            "select" | "restore" if member.is_empty() => engine.clear_selection(group).is_ok(),
                            "select" | "restore" => engine.select(group, member).is_ok(),
                            "persist" => staged.take().is_some_and(|file| file.persist(self.root.join("profiles.enc")).is_ok()),
                            _ => false,
                        })
                    },
                ).await;
                if outcome == "recoveryFailed" {
                    let previous = state.data.engine(self.port).await?;
                    let running = state.data.running;
                    state.activate(previous, running).await?;
                }
                ensure!(outcome == "saved", "selection {outcome}");
                state.data = next;
                self.updates.send_replace(state.data.snapshot());
                return Ok(json!(true));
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
        self.commit(state, next, reload).await?;
        Ok(json!(true))
    }

    async fn begin_write(&self) -> (MutexGuard<'_, ()>, MutexGuard<'_, State>) {
        let writer = self.writer.lock().await;
        (writer, self.state.lock().await)
    }

    async fn stage(&self, next: &Profiles) -> Result<tempfile::NamedTempFile> {
        #[cfg(test)]
        let _gate = self.staging.lock().await;
        next.stage(self.root.clone(), self.key).await
    }

    async fn commit(
        &self,
        state: MutexGuard<'_, State>,
        mut next: Profiles,
        reload: bool,
    ) -> Result<()> {
        let toggle = next.running != state.data.running;
        let reset_counters = reload && !(next.running && state.listener.is_some());
        if toggle {
            next.started = next.running.then(now);
        }
        // The writer guard serializes edits while readers keep the last committed snapshot.
        let current = state.data.clone();
        drop(state);
        let prepared = next.prepare(&current, self.port, reload).await?;
        let staged = self.stage(&next).await?;
        let mut state = self.state.lock().await;
        let previous = state.engine.clone();
        if reload || toggle {
            let engine = if reload { prepared } else { previous.clone() };
            state.activate(engine, next.running).await?;
        }
        if let Err(error) = staged.persist(self.root.join("profiles.enc")) {
            if reload || toggle {
                state.activate(previous, current.running).await?;
            }
            return Err(error.error.into());
        }
        if reset_counters {
            state.usage.reset();
            for history in &mut state.history {
                history.reset_counter();
            }
        }
        state.data = next;
        self.updates.send_replace(state.data.snapshot());
        Ok(())
    }

    #[cfg(unix)]
    pub async fn vpn_network_changed(&self) {
        let state = self.state.lock().await;
        if state.tunnel.is_some()
            && state.listener.as_ref().is_some_and(|l| !l.is_finished())
            && let Some(engine) = &state.engine
        {
            engine.flush_dns();
            engine.close_connections();
        }
    }

    #[cfg(unix)]
    pub async fn vpn_ended(&self) {
        loop {
            let state = self.state.lock().await;
            if state.listener.as_ref().is_none_or(Running::is_finished) {
                return;
            }
            drop(state);
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }

    pub async fn sample(&self) {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            self.sample_once().await;
        }
    }

    async fn sample_once(&self) {
        let mut state = self.state.lock().await;
        let Some(counters) = state.sample() else { return };
        let State { engine: Some(engine), history, activity, .. } = &mut *state else { return };
        if self.traffic.receiver_count() == 0 {
            return;
        }
        let mut snapshot = history[0].current(&counters);
        let (requests, dns) = activity.as_mut().map(Activity::counts).unwrap_or_default();
        snapshot["requests"] = json!(requests);
        snapshot["dns"] = json!(dns);
        snapshot["live"] = json!(engine.connection_count());
        let _ = self.traffic.send(snapshot);
    }

    async fn refresh_due(
        &self,
        method: &str,
        due: Vec<(u64, Value)>,
        failures: &mut RefreshFailures,
        time: u64,
    ) {
        let mut previous = std::mem::take(failures);
        for job in due {
            let (version, args) = &job;
            let (count, retry) = previous.remove(&job).unwrap_or_default();
            if time < retry {
                failures.insert(job, (count, retry));
            } else if self.dispatch(method, args, Some(*version)).await.is_err() {
                let retry = now().saturating_add(60_000 << count.min(4));
                failures.insert(job, (count.saturating_add(1), retry));
                eprintln!("Automatic {method} failed. Keeping the previous snapshot.");
            }
        }
    }

    pub async fn refresh(&self) {
        let mut subscriptions = RefreshFailures::new();
        let mut providers = RefreshFailures::new();
        loop {
            let time = now();
            let due = self.state.lock().await.data.profiles.iter()
                .filter(|p| p.due(time))
                .map(|p| (p.updated, json!(p.id)))
                .collect();
            self.refresh_due("panel.updateSubscription", due, &mut subscriptions, time).await;
            let time = now();
            let due = self
                .state
                .lock()
                .await
                .data
                .profiles
                .iter()
                .filter(|p| p.settings.auto_update)
                .flat_map(|p| p.due_providers(time).into_iter().map(move |args| (p.updated, args)))
                .collect();
            self.refresh_due("panel.updateProvider", due, &mut providers, time).await;
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    }
}
