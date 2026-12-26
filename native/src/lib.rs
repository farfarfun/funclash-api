use anyhow::{Context, Result, bail, ensure};
use funroute::{Engine, LoadOptions, Running};
use futures_util::FutureExt;
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{Mutex, broadcast, mpsc},
    task::JoinSet,
};

#[cfg(target_os = "android")]
mod android;
mod activity;
mod files;
mod offline;
mod probes;
#[cfg(target_os = "linux")]
mod tailnet;
use funclash_common::{probe, routing, rpc::{Channel, string}, traffic};

#[derive(Default)]
struct State {
    home: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    tailnet: Option<tailnet::Session>,
    #[cfg(target_os = "linux")]
    tailnet_revision: u64,
    config: Value,
    engine: Option<Engine>,
    ranker: funclash_common::connections::Ranker,
    activity: Option<funclash_common::activity::Activity>,
    running: Option<Running>,
    start_pending: bool,
    panel_port: u16,
    logs: bool,
    watch: bool,
    revision: u64,
    dns_revision: u64,
    system_dns: Vec<String>,
    uses_system_dns: bool,
    listener_revision: u64,
    epoch: u64,
    version: u64,
    picks: Value,
    profile_id: Option<i64>,
    test_url: String,
    history: [traffic::History; 2],
    usage: traffic::Ledger,
    tasks: JoinSet<()>,
    observers: JoinSet<()>,
    #[cfg(target_os = "android")]
    vpn: Option<android::Vpn>,
}
#[derive(Clone)]
pub struct Core {
    state: Arc<Mutex<State>>,
    proxies: Arc<routing::ProxyCache>,
    probe_slots: Arc<tokio::sync::Semaphore>,
    tx: mpsc::Sender<Vec<u8>>,
    sequence: Arc<AtomicU64>,
}

fn list(v: &Value) -> Result<&[Value]> {
    v.as_array().map(Vec::as_slice).context("invalid_arguments")
}
fn event(kind: &str, data: Value) -> Vec<u8> {
    Channel::Native.event(kind, data).to_string().into_bytes()
}

impl Drop for State {
    fn drop(&mut self) {
        self.stop_sampling();
    }
}

impl State {
    fn sample(&mut self) {
        let Some(engine) = self.engine.as_ref().filter(|_| self.running.is_some()) else { return };
        let Ok(now) = std::time::UNIX_EPOCH.elapsed() else { return };
        let now = now.as_secs();
        let totals = engine.traffic_by_outbound();
        traffic::record(&mut self.history, now / 3600, &engine.traffic(), &totals["proxy"]);
        self.usage.tick(now, &totals);
        engine.visit_usage(self.usage.enabled(), |row, bytes| self.usage.attribute(now, row, bytes));
    }

    fn stop_sampling(&mut self) {
        self.sample();
        self.running = None;
        self.usage.flush();
    }

    fn home(&self) -> Result<&Path> {
        self.home.as_deref().context("not initialized")
    }
    fn engine(&self) -> Result<&Engine> {
        self.engine.as_ref().context("config is not applied")
    }
    async fn start(&self, engine: &Engine) -> Result<Running> {
        for attempt in 0..=10 {
            #[cfg(target_os = "android")]
            let result = if let Some(vpn) = &self.vpn {
                ensure!(engine.mobile_tun().is_some(), "no mobile TUN configuration");
                engine.clone().start_with_tun_fd(vpn.fd.try_clone()?).await
            } else {
                engine.clone().start().await
            };
            #[cfg(not(target_os = "android"))]
            let result = engine.clone().start().await;
            match result {
                Err(e) if attempt < 10 && e.kind() == std::io::ErrorKind::AddrInUse => {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                other => return Ok(other?),
            }
        }
        unreachable!()
    }

    fn stamp(&self) -> Value {
        json!({"core-epoch":self.epoch,"picks-version":self.version})
    }
    fn route(&self) -> Value {
        json!({"core-epoch":self.epoch,"picks-version":self.version,"picks":self.picks})
    }
    fn update_route(&mut self, tx: &mpsc::Sender<Vec<u8>>, structural: bool) {
        let mut picks = json!({});
        if let Some(engine) = &self.engine {
            for name in routing::groups(&self.config) {
                if let Some(member) = engine.selected(name) {
                    picks[name] = member.into();
                }
            }
        }
        if structural {
            self.epoch += 1;
        } else if picks == self.picks {
            return;
        }
        self.picks = picks;
        self.version += 1;
        if self.watch {
            let _ = tx.try_send(event("routeChanged", self.route()));
        }
    }
    fn providers(&self) -> Result<Vec<Value>> {
        Ok(self.engine()?.providers().into_iter().map(|v|{
            let name=v["name"].as_str().unwrap_or_default();
            let key=if v["type"]=="Proxy"{"proxy-providers"}else{"rule-providers"};
            json!({"name":name,"type":v["type"],"vehicle-type":v["vehicleType"],"path":self.config[key][name]["path"],
                "count":v["proxies"].as_array().map(Vec::len).or_else(||v["ruleCount"].as_u64().map(|n|n as usize)).unwrap_or_default(),
                "update-at":v["updatedAt"].as_str().unwrap_or("0001-01-01T00:00:00Z"),"subscription-info":v["subscriptionInfo"]})
        }).collect())
    }
}

impl Core {
    pub fn new(tx: mpsc::Sender<Vec<u8>>) -> Self {
        Self {
            state: Default::default(),
            proxies: Default::default(),
            probe_slots: Arc::new(tokio::sync::Semaphore::new(probe::MAX_CONCURRENT)),
            sequence: Default::default(),
            tx,
        }
    }
    pub async fn configure(&self, config: Value, selected: &Value) -> Result<()> {
        let mut state = self.state.lock().await;
        self.apply(&mut state, config, selected, None).await
    }

    pub async fn call(&self, method: &str, arguments: &Value) -> Result<Value> {
        let seq = self.sequence.fetch_add(1, Ordering::Relaxed) + 1;
        self.invoke(seq, method, arguments).await
    }

    pub fn decode(&self, bytes: &[u8]) -> (u64, Value) {
        (
            self.sequence.fetch_add(1, Ordering::Relaxed) + 1,
            serde_json::from_slice(bytes).unwrap_or_default(),
        )
    }
    pub async fn reply(&self, (seq, call): (u64, Value)) -> Vec<u8> {
        let method = call["method"].as_str().unwrap_or("");
        let result = std::panic::AssertUnwindSafe(self.invoke(seq, method, &call["arguments"]))
            .catch_unwind()
            .await;
        let response = match result {
            Ok(answer) => Channel::Native.reply(&call["id"], method, answer),
            Err(_) => Channel::Native.internal_error(&call["id"]),
        };
        response.to_string().into_bytes()
    }

    fn subscribe(
        &self,
        s: &mut State,
        engine: &Engine,
        mut requests: broadcast::Receiver<Value>,
        mut dns: broadcast::Receiver<Value>,
    ) {
        s.tasks = JoinSet::new();
        let weak = Arc::downgrade(&self.state);
        s.tasks.spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let Some(state) = weak.upgrade() else { break };
                state.lock().await.sample();
            }
        });
        let tx = self.tx.clone();
        let snapshot = engine.clone();
        s.tasks.spawn(async move {
            loop {
                match requests.recv().await {
                    Ok(data) => {
                        if let Some(row) = activity::request(data) && tx.send(event("request", row)).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        let mut current = snapshot.connections();
                        let Some(rows) = current["connections"].as_array_mut() else {continue};
                        for connection in rows.drain(..).take(512).filter_map(activity::request)
                        {
                            if tx.send(event("request", connection)).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            }
        });
        let tx = self.tx.clone();
        s.tasks.spawn(async move {
            loop {
                match dns.recv().await {
                    Ok(query) if tx.capacity() > tx.max_capacity() / 4 => {
                        if let Some(row)=activity::dns(query) {
                            let _ = tx.try_send(event("dns", row));
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                    _ => {}
                }
            }
        });
    }

    fn observe(&self, s: &mut State) {
        s.observers = JoinSet::new();
        let Some(engine) = s.engine.clone() else {
            return;
        };
        if s.logs {
            let tx = self.tx.clone();
            s.observers.spawn(async move {
                engine
                    .collect_logs(|v| {
                        let _ = tx.try_send(event(
                            "log",
                            json!({"LogLevel":v["type"],"Payload":v["payload"]}),
                        ));
                    })
                    .await;
            });
        }
        if s.watch {
            let weak = Arc::downgrade(&self.state);
            let tx = self.tx.clone();
            s.observers.spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    let Some(state) = weak.upgrade() else { break };
                    state.lock().await.update_route(&tx, false);
                }
            });
        }
    }

    async fn apply(
        &self,
        s: &mut State,
        config: Value,
        selected: &Value,
        pending: Option<&Path>,
    ) -> Result<()> {
        let profile = s.profile_id;
        self.apply_for(s, config, selected, pending, profile).await
    }

    fn effective(s: &State, mut effective: Value) -> Result<(Value, bool)> {
        #[cfg(target_os = "android")]
        android::configure(&mut effective, s.vpn.as_ref())?;
        files::normalize(&mut effective)?;
        let uses_system_dns = files::replace_system_dns(&mut effective, &s.system_dns);
        if cfg!(target_os = "linux") && s.panel_port != 0 && effective["tun"]["enable"] == true {
            for key in ["exclude-src-port", "exclude-dst-port"] {
                let ports = &mut effective["tun"][key];
                if ports.is_null() {
                    *ports = json!([]);
                }
                let ports = ports.as_array_mut().context("invalid TUN port exclusion")?;
                if !ports.contains(&json!(s.panel_port)) {
                    ports.push(json!(s.panel_port));
                }
            }
        }
        Ok((effective, uses_system_dns))
    }

    async fn load_engine(home: PathBuf, effective: Value) -> Result<Engine> {
        tokio::task::spawn_blocking(move || {
            let mut options = LoadOptions {
                directory: Some(home.clone()),
                download_geo: true,
                ..Default::default()
            };
            let yaml = effective.to_string();
            match options.from_yaml(&yaml) {
                Err(e)
                    if effective.get("geodata-mode").is_none()
                        && e.chain()
                            .any(|cause| cause.to_string() == "invalid Country.mmdb")
                        && home.join("GEOIP.dat").is_file() =>
                {
                    options.geodata_mode = true;
                    options.from_yaml(&yaml)
                }
                result => result,
            }
        })
        .await?
    }

    async fn apply_for(
        &self,
        s: &mut State,
        config: Value,
        selected: &Value,
        pending: Option<&Path>,
        profile: Option<i64>,
    ) -> Result<()> {
        let (effective, uses_system_dns) = Self::effective(s, config.clone())?;
        let engine = Self::load_engine(s.home()?.to_owned(), effective).await?;
        #[cfg(target_os = "linux")]
        if let Some(session) = &s.tailnet && profile == s.profile_id {
            ensure!(!tailnet::conflicts(&config), "Disconnect Tailscale before changing network settings");
            engine.set_tailnet_socket(Some(session.socket.clone()));
        }
        engine.prepare().await?;
        routing::restore(selected, |group, member| engine.select(group, member));
        let subscriptions = if let Some(running) = &mut s.running {
            running.reload(engine.clone()).await?;
            None
        } else {
            engine.traffic_by_outbound();
            Some((engine.subscribe_connections(), engine.subscribe_dns()))
        };
        let started = if s.start_pending && s.running.is_none() {
            Some(s.start(&engine).await?)
        } else {
            None
        };
        if let Some(pending) = pending {
            let home = s.home()?;
            if let Err(e) = fs::rename(pending, home.join("config.yaml")) {
                if let (Some(running), Some(previous)) = (&mut s.running, &s.engine) {
                    running.reload(previous.clone()).await?;
                }
                return Err(e.into());
            }
        }
        if let Some(running) = started {
            s.running = Some(running);
        }
        s.start_pending = false;
        if let Some((requests, dns)) = subscriptions {
            for history in &mut s.history { history.reset_counter(); }
            s.usage.reset();
            self.subscribe(s, &engine, requests, dns);
        }
        s.ranker = Default::default();
        s.activity = Some(funclash_common::activity::Activity::new(
            engine.subscribe_connections(), engine.subscribe_dns(),
        ));
        #[cfg(target_os = "linux")]
        if profile != s.profile_id { s.stop_tailnet(); }
        s.profile_id = profile;
        s.engine = Some(engine);
        s.config = config;
        s.uses_system_dns = uses_system_dns;
        self.observe(s);
        s.update_route(&self.tx, true);
        Ok(())
    }

    async fn invoke(&self, seq: u64, method: &str, a: &Value) -> Result<Value> {
        if method == "validateConfig" && a["runtime"] == true {
            let path = PathBuf::from(string(&a["path"])?);
            let config = tokio::task::spawn_blocking(move || files::read_config(&path)).await??;
            let state = self.state.lock().await;
            let home = state.home()?.to_owned();
            let (mut effective, _) = Self::effective(&state, config)?;
            drop(state);
            effective["profile"] = json!({"store-selected":false,"store-fake-ip":false});
            Self::load_engine(home, effective).await?;
            return Ok(json!(""));
        }
        if matches!(
            method,
            "getConfig"
                | "validateConfig"
                | "decryptConfig"
                | "validateFilters"
                | "validateProxies"
                | "convertProxies"
                | "decodeShareLinks"
                | "encodeShareLinks"
                | "dumpRuleSet"
        ) {
            return files::invoke(method, a);
        }
        #[cfg(target_os = "linux")]
        if method == "tailnet" { return self.tailnet(seq, a).await; }
        if method == "tryRules" {
            let state = self.state.lock().await;
            let (current, picks) = (state.config.clone(), state.picks.clone());
            drop(state);
            return offline::compare(current, picks, a).await;
        }
        if method == "parseSubscriptionQuota" {
            return Ok(funclash_common::subscription::quota(string(a)?));
        }
        if method == "getMemoryStats" {
            return Ok(
                json!({"rss":memory_stats::memory_stats().map_or(0,|m|m.physical_mem),"heapInuse":0,"heapIdle":0,"stackInuse":0,"runtimeOther":0}),
            );
        }
        let mut s = self.state.lock().await;
        if matches!(method, "startListener" | "stopListener") {
            if seq < s.listener_revision {
                return Ok(json!(true));
            }
            s.listener_revision = seq;
        }
        match method {
            "initClash" => {
                let home = PathBuf::from(string(&a["home-dir"])?).canonicalize()?;
                ensure!(home.is_dir(), "invalid home directory");
                if s.home.as_ref() != Some(&home) {
                    s.usage = traffic::Ledger::open(&home, std::time::UNIX_EPOCH.elapsed()?.as_secs());
                }
                s.home = Some(home);
            }
            "trafficReport" => return s.usage.report(a),
            "trafficSettings" => {
                s.sample();
                let result = s.usage.configure(std::time::UNIX_EPOCH.elapsed()?.as_secs(), a)?;
                if result == false { return Ok(result); }
                if let Some(e) = &s.engine {
                    if a["clear"] == true { e.visit_usage(false, |_,_|{}); }
                    e.visit_usage(s.usage.enabled(), |_,_|{});
                }
                return Ok(result);
            }
            "getIsInit" => return Ok(json!(s.home.is_some())),
            "shutdown" => *s = State::default(),
            "startLog" | "stopLog" => {
                s.logs = method == "startLog";
                self.observe(&mut s);
            }
            "forceGc" => {
                if let Some(engine) = &s.engine {
                    engine.compact();
                }
            }
            "watchRoute" => {
                if seq > s.revision {
                    s.watch = a.as_bool().context("invalid_arguments")?;
                    s.revision = seq;
                    self.observe(&mut s);
                }
                return Ok(s.route());
            }
            "setupConfig" => {
                let staged = a["staged"] == true;
                let path = s.home()?.join(if staged {
                    "config.yaml.pending"
                } else {
                    "config.yaml"
                });
                let result = async {
                    let config = files::read_config(&path)?;
                    self.apply_for(&mut s, config, &a["selected-map"], staged.then_some(path.as_path()), a["profile-id"].as_i64()).await
                }
                .await;
                if !staged && result.is_err() {
                    s.tasks.abort_all();
                    s.observers.abort_all();
                    #[cfg(target_os = "linux")]
                    s.stop_tailnet();
                    #[cfg(target_os = "android")]
                    {
                        s.vpn = None;
                    }
                    s.stop_sampling();
                    s.ranker = Default::default();
                    s.activity = None;
                    s.engine = None;
                    s.config = Value::Null;
                    s.start_pending = false;
                    s.update_route(&self.tx, true);
                }
                result?;
                s.test_url = a["test-url"].as_str().unwrap_or_default().to_owned();
                return Ok(json!(""));
            }
            "updateConfig" => {
                s.engine()?;
                let mut next = s.config.clone();
                files::patch(&mut next, a)?;
                let pending = if next["mixed-port"] != s.config["mixed-port"] {
                    let mut file = tempfile::NamedTempFile::new_in(s.home()?)?;
                    serde_json::to_writer(&mut file, &next)?;
                    file.as_file().sync_all()?;
                    Some(file.into_temp_path())
                } else {
                    None
                };
                let previous_port = s.panel_port;
                if let Some(port) = a.get("panel-port") {
                    s.panel_port = port
                        .as_u64()
                        .and_then(|n| n.try_into().ok())
                        .context("invalid_arguments")?;
                }
                let selected = s.picks.clone();
                if let Err(error) = self.apply(&mut s, next, &selected, pending.as_deref()).await {
                    s.panel_port = previous_port;
                    return Err(error);
                }
                return Ok(json!(""));
            }
            "startListener" => {
                if s.running.is_none() {
                    if let Some(engine) = s.engine.clone() {
                        s.running = Some(s.start(&engine).await?);
                    } else {
                        s.start_pending = true;
                    }
                }
            }
            "stopListener" => {
                #[cfg(target_os = "linux")]
                s.stop_tailnet();
                s.start_pending = false;
                s.stop_sampling();
                if let Some(e) = &s.engine {
                    e.close_connections();
                }
            }
            "getProxies" => {
                let Some(engine) = &s.engine else {
                    return routing::snapshot(json!({"proxies":{},"all":[]}), a);
                };
                let generation = engine.proxy_revision();
                if let Some(delta) = self.proxies.delta(generation, a, |name| Some((engine.selected(name)?, engine.smart_status(name)))) {
                    return Ok(delta);
                }
                let response = routing::proxies(engine.proxies(), &s.config);
                drop(s);
                return self.proxies.snapshot(generation, response, a);
            }
            "changeProxy" => {
                ensure!(s.profile_id == a["profile-id"].as_i64(), "inactive profile");
                let (name, member) = (string(&a["group-name"])?, string(&a["proxy-name"])?);
                let engine = s.engine()?;
                let before = engine.selected(name);
                let temporary = engine.smart_status(name).is_some();
                let result = if temporary {
                    engine.pin_smart(name, member)
                } else if member.is_empty() {
                    engine.clear_selection(name)
                } else {
                    engine.select(name, member)
                };
                let changed = before != engine.selected(name);
                if changed && result.is_ok() {
                    match a["close-connections"].as_bool() {
                        Some(true) => engine.close_connections(),
                        Some(false) => engine.flush_dns(),
                        None => (),
                    }
                }
                s.update_route(&self.tx, false);
                return Ok(
                    json!({"changed":changed,"temporary":temporary,"message":result.err().map(|e|e.to_string()).unwrap_or_default()}),
                );
            }
            "getExternalProviders" if s.engine.is_none() => return Ok(json!([])),
            "getExternalProviders" => return Ok(json!(s.providers()?)),
            "getExternalProvider" => {
                return Ok(s
                    .providers()?
                    .into_iter()
                    .find(|p| p["name"] == *a)
                    .unwrap_or_default());
            }
            "updateExternalProvider" | "sideLoadExternalProvider" => {
                let name = string(if method == "updateExternalProvider" {
                    a
                } else {
                    &a["providerName"]
                })?;
                let provider = s
                    .providers()?
                    .into_iter()
                    .find(|p| p["name"] == name)
                    .context("unknown provider")?;
                let engine = s.engine()?.clone();
                if method == "sideLoadExternalProvider" {
                    files::side_load(&engine, s.home()?, &provider, string(&a["data"])?).await?;
                } else {
                    drop(s);
                    if provider["type"] == "Proxy" {
                        engine.refresh_proxy_provider(name).await?;
                    } else {
                        engine.refresh_rule_provider(name).await?;
                    }
                    s = self.state.lock().await;
                }
                s.update_route(&self.tx, true);
                let _ = self.tx.try_send(event("loaded", json!(name)));
                return Ok(json!(""));
            }
            "updateGeoData" => {
                let engine = s.engine()?.clone();
                drop(s);
                let _ = self
                    .tx
                    .try_send(event("geoUpdate", json!({"type":a,"updating":true})));
                let result = engine.refresh_geo().await;
                let _=self.tx.try_send(event("geoUpdate",json!({"type":a,"updating":false,"error":result.as_ref().err().map(ToString::to_string)})));
                result?;
                return Ok(json!(""));
            }
            "clearEffect" => return files::clear(s.home()?, a),
            "compileRuleSet" => {
                let home = s.home()?.to_owned();
                let engine = s.engine.clone();
                drop(s);
                return files::compile(&home, engine, a).await;
            }
            "asyncTestDelay" => {
                let engine = s.engine()?.clone();
                let revision = engine.proxy_revision();
                let url = s.test_url.clone();
                drop(s);
                return probe::schedule(
                    &self.probe_slots, probe::Origin::Native(&url), a,
                    || async {
                        let state = self.state.lock().await;
                        state.engine.as_ref().is_some_and(|e| e.proxy_revision() == revision)
                    },
                    |name, url, ms| {
                        let engine = engine.clone();
                        async move { engine.delay(&name, &url, ms).await }
                    },
                ).await;
            }
            "networkReview" if a["action"] == "vpnStartup" => {
                s.engine()?;
                let global = ["route-address", "route-exclude-address"].iter().all(|key| {
                    s.config["tun"][*key].as_array().is_some_and(Vec::is_empty)
                });
                return Ok(json!({"port":s.config["mixed-port"],"implicitGlobal":global}));
            }
            "networkReview" if a["action"] == "state" => {
                let running = s.running.is_some();
                #[cfg(target_os = "android")]
                let tun = running && s.vpn.is_some();
                #[cfg(not(target_os = "android"))]
                let tun = running && s.config["tun"]["enable"] == true;
                return probes::network_state(&s.config, running, tun, a);
            }
            "networkReview" => {
                let engine = s.engine()?.clone();
                let stamp = s.stamp();
                drop(s);
                let review = probes::review(&engine).await;
                let current = self.state.lock().await;
                ensure!(current.engine.is_some() && current.stamp() == stamp, "stale probe");
                return Ok(review);
            }
            "probe" | "outboundIp" | "serviceCheck" => {
                let engine = s.engine()?.clone();
                let stamp = s.stamp();
                drop(s);
                return probes::invoke(&engine, method, a, stamp).await;
            }
            "resetTraffic" => {
                let engine = s.engine()?.clone();
                s.history[0].clear(traffic::counters(&engine.traffic()));
                s.history[1].clear(traffic::counters(&engine.traffic_by_outbound()["proxy"]));
            }
            "getTraffic" | "getTotalTraffic" | "getTrafficSnapshot" => {
                let engine = s.engine()?.clone();
                let hour = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?.as_secs() / 3600;
                return traffic::read(&mut s.history, method, a, hour, |proxy| {
                    Ok(if proxy {
                        engine.traffic_by_outbound()["proxy"].take()
                    } else {
                        engine.traffic()
                    })
                });
            }
            "getConnections" if a.get("activity").is_some() => {
                let args=&a["activity"];
                let State { engine, activity, .. }=&mut *s;
                let page = match (engine, activity) {
                    (Some(engine), Some(activity)) => activity.rows(|| engine.connections(), args)?,
                    _ if args["view"] == "live" && args["paged"] == true => json!({"rows":[],"next":null}),
                    _ => json!([]),
                };
                return Ok(json!({"activityVersion":1,"page":page}));
            }
            "getConnections" => {
                let mut snapshot = activity::snapshot(s.engine()?.connections())?;
                if a["ranked"] == true && let Some(rows) = snapshot["connections"].as_array_mut() {
                    s.ranker.rank(rows, std::time::Instant::now());
                }
                return Ok(snapshot);
            }
            "getConnectionCount" => return Ok(json!(s.engine()?.connection_count())),
            "closeConnections" => s.engine()?.close_connections(),
            "closeConnection" => s.engine()?.close_connection(string(a)?),
            "resetConnections" => s.engine()?.flush_dns(),
            "updateDns" if seq > s.dns_revision => {
                let servers = string(a)?
                    .split(',')
                    .filter(|v| !v.is_empty())
                    .map(|v| {
                        v.parse::<std::net::SocketAddr>()
                            .map(|addr| addr.to_string())
                    })
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                s.dns_revision = seq;
                if servers != s.system_dns && s.uses_system_dns && s.engine.is_some() {
                    let selected = s.picks.clone();
                    let config = s.config.clone();
                    let old = std::mem::replace(&mut s.system_dns, servers);
                    if let Err(error) = self.apply(&mut s, config, &selected, None).await {
                        s.system_dns = old;
                        return Err(error);
                    }
                } else {
                    s.system_dns = servers;
                    if let Some(engine) = &s.engine {
                        engine.flush_dns();
                    }
                }
            }
            "updateDns" => {}
            "crash" => std::process::abort(),
            _ => bail!("not_implemented"),
        }
        Ok(json!(true))
    }
}
