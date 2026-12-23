use super::*;
use funclash_common::probe;
use std::collections::VecDeque;
use std::sync::OnceLock;
use std::time::Instant;
use tokio::sync::broadcast::error::TryRecvError;

struct Recent {
    events: broadcast::Receiver<Value>,
    rows: VecDeque<Value>,
    total: u64,
}

impl Recent {
    fn new(events: broadcast::Receiver<Value>) -> Self {
        Self {
            events,
            rows: VecDeque::new(),
            total: 0,
        }
    }

    fn drain(&mut self, project: fn(&Value) -> Value) {
        for _ in 0..512 {
            match self.events.try_recv() {
                Ok(item) => {
                    self.total += 1;
                    if self.rows.len() == 100 {
                        self.rows.pop_back();
                    }
                    self.rows.push_front(project(&item));
                }
                Err(TryRecvError::Lagged(n)) => self.total += n,
                Err(_) => break,
            }
        }
    }
}

fn connection(item: &Value) -> Value {
    let meta = &item["metadata"];
    let host = meta["host"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| meta["destinationIP"].as_str().unwrap_or_default());
    json!({"start":item["start"],"rule":item["rule"],"rulePayload":item["rulePayload"],
        "host":host,"port":meta["destinationPort"],"type":meta["network"],"route":item["chains"][0],"up":item["upload"],"down":item["download"]})
}

#[derive(Default)]
struct Live {
    current: LiveSnapshot,
    previous: Option<LiveSnapshot>,
    ranker: funclash_common::connections::Ranker,
}

#[derive(Default)]
struct LiveSnapshot {
    revision: String,
    at: Option<Instant>,
    rows: Vec<Value>,
    fields: OnceLock<Vec<String>>,
}

impl Live {
    fn update(&mut self, mut snapshot: Value, now: Instant) {
        self.previous = Some(std::mem::take(&mut self.current));
        self.current.revision = rand::random::<u64>().to_string();
        self.current.at = Some(now);
        if let Some(rows) = snapshot["connections"].as_array_mut() {
            self.ranker.rank(rows, now);
            self.current.rows.extend(rows.iter().map(|item| {
                let mut row = connection(item);
                for key in ["id", "uploadSpeed", "downloadSpeed"] {
                    row[key] = item[key].clone();
                }
                row
            }));
        }
    }

    fn search(&self, args: &Value) -> Result<Value> {
        if let Some(token) = args.get("snapshot") {
            let revision = token.as_str().context("invalid snapshot")?;
            if revision != self.current.revision {
                if let Some(previous) = &self.previous {
                    if previous.revision == revision && previous.at.is_some_and(|at| at.elapsed() < Duration::from_secs(5)) {
                        return previous.search(args);
                    }
                }
                if args["recover"] == true {
                    return Ok(json!({"stale":true}));
                }
                bail!("stale connection snapshot");
            }
        }
        self.current.search(args)
    }
}

impl LiveSnapshot {
    fn search(&self, args: &Value) -> Result<Value> {
        let query = args["query"].as_str().unwrap_or_default();
        ensure!(query.len() <= 512, "query too long");
        let text = query.to_lowercase();
        let terms: Vec<_> = text.split_whitespace().collect();
        let offset = args["cursor"].as_u64().unwrap_or_default();
        ensure!(offset <= self.rows.len() as u64, "invalid cursor");
        let mut rows = Vec::new();
        let mut next = None;
        let fields = (!terms.is_empty()).then(|| self.fields.get_or_init(|| {
            self.rows.iter().map(|row| {
                format!("{}\n{}\n{}\n{}",
                    row["host"].as_str().unwrap_or_default(),
                    row["type"].as_str().unwrap_or_default(),
                    row["route"].as_str().unwrap_or_default(),
                    row["port"].as_str().map(str::to_owned)
                        .or_else(|| row["port"].as_u64().map(|n| n.to_string())).unwrap_or_default())
                    .to_lowercase()
            }).collect()
        }));
        for (index, row) in self.rows.iter().enumerate().skip(offset as usize) {
            if fields.is_some_and(|texts| !terms.iter().all(|term| texts[index].contains(*term))) {
                continue;
            }
            if rows.len() == 200 {
                next = Some(index);
                break;
            }
            rows.push(row);
        }
        Ok(json!({"snapshot":self.revision,"rows":rows,"next":next}))
    }
}

fn page<'a>(rows: impl Iterator<Item = &'a Value>, args: &Value, max: usize) -> Value {
    let offset = args["offset"].as_u64().unwrap_or_default().min(usize::MAX as u64) as usize;
    let limit = args["limit"].as_u64().unwrap_or(max as u64).min(max as u64) as usize;
    Value::Array(rows.skip(offset).take(limit).cloned().collect())
}

fn recent(rows: &VecDeque<Value>, args: &Value) -> Result<Value> {
    let query = args["query"].as_str().unwrap_or_default();
    ensure!(query.len() <= 512, "query too long");
    let text = query.to_lowercase();
    let terms: Vec<_> = text.split_whitespace().collect();
    let matches = rows.iter().filter(|row| {
        if terms.is_empty() {
            return true;
        }
        let mut fields = String::new();
        for key in ["host", "type", "route"] {
            if let Some(value) = row[key].as_str() {
                fields.push_str(&value.to_lowercase());
                fields.push('\n');
            }
        }
        terms.iter().all(|term| fields.contains(*term))
    });
    Ok(page(matches, args, 100))
}

pub(super) struct Activity {
    pub group: OnceLock<String>,
    live: Live,
    requests: Recent,
    dns: Recent,
}

impl Activity {
    #[cfg(test)]
    pub(super) fn assert_subscribed(&self, engine: &Engine) {
        assert!(self.dns.events.same_channel(&engine.subscribe_dns()));
        assert!(self.requests.events.same_channel(&engine.subscribe_connections()));
    }

    pub fn invalidate(&mut self) {
        self.live = Live::default();
    }

    pub fn new(engine: &Engine) -> Self {
        Self {
            group: OnceLock::new(),
            live: Live::default(),
            requests: Recent::new(engine.subscribe_connections()),
            dns: Recent::new(engine.subscribe_dns()),
        }
    }

    fn drain(&mut self) {
        self.requests.drain(connection);
        self.dns.drain(|item| json!({"host":item["domain"], "type":item["type"], "delay":item["delay"], "route":item["rcode"]}));
    }

    pub fn counts(&mut self) -> (u64, u64) {
        self.drain();
        (self.requests.total, self.dns.total)
    }

    pub fn rows(&mut self, engine: &Engine, args: &Value) -> Result<Value> {
        self.drain();
        let view = args.as_str().or_else(|| args["view"].as_str()).context("invalid view")?;
        Ok(match view {
            "live" if args.is_object() => {
                if args.get("snapshot").is_none() && self.live.current.at.is_none_or(|time| time.elapsed() >= Duration::from_millis(500)) {
                    self.live.update(engine.connections(), Instant::now());
                }
                if args["paged"] == true {
                    return self.live.search(args);
                }
                page(self.live.current.rows.iter(), args, 200)
            }
            "requests" => recent(&self.requests.rows, args)?,
            "dns" => recent(&self.dns.rows, args)?,
            "live" => Value::Array(
                engine.connections()["connections"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .take(200)
                    .map(connection)
                    .collect(),
            ),
            _ => bail!("invalid activity view"),
        })
    }
}

impl Service {
    pub(super) async fn delays(&self, args: &Value) -> Result<Value> {
        let names = args["nodes"].as_array().context("missing nodes")?;
        ensure!((1..=probe::MAX_BATCH).contains(&names.len()), "invalid batch size");
        let _slots = self.probe_slots.acquire_many(names.len() as u32).await?;
        let engine = {
            let state = self.state.lock().await;
            ensure!(
                state.data.active.as_deref() == Some(string(&args["profileId"])?),
                "inactive profile"
            );
            state.engine.clone().context("missing engine")?
        };
        let detailed = args["details"] == true;
        let timeout = if detailed {
            args["timeout"].as_u64().unwrap_or(5000).clamp(1, 12000) as u32
        } else {
            5000
        };
        probe::batch(&args["nodes"], timeout, detailed, |name| {
            let engine = engine.clone();
            async move { engine.delay(&name, probe::DEFAULT_URL, timeout).await }
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_dns_before_paging_and_preserve_legacy_shape() -> Result<()> {
        let rows = VecDeque::from([
            json!({"host":"a.example","type":"AAAA","route":"NXDOMAIN"}),
            json!({"host":"b.test","type":"A","route":"NOERROR"}),
            json!({"host":"c.example","type":"A","route":"NXDOMAIN"}),
        ]);
        assert_eq!(recent(&rows, &json!("dns"))?, json!(rows));
        let result = recent(&rows, &json!({"query":"NXdomain EXAMPLE","offset":1,"limit":1}))?;
        assert_eq!(result, json!([rows[2]]));
        assert!(recent(&rows, &json!({"query":"a".repeat(513)})).is_err());
        Ok(())
    }

    #[test]
    fn live_search_uses_one_snapshot_and_filters_before_the_page_limit() -> Result<()> {
        for count in [0, 200, 201, 1000, 5000] {
            let mut live = Live::default();
            let rows: Vec<_> = (0..count).map(|i| json!({
                "id":i.to_string(), "download":count-i, "metadata":{"host":format!("host-{i}.test"),
                "destinationPort":443, "network":"TCP"}, "chains":["Proxy"]
            })).collect();
            live.update(json!({"connections":rows}), Instant::now());
            let mut args = json!({"query":"tcp 443 PROXY"});
            let mut pages = 0;
            let mut seen = 0;
            loop {
                let result = live.search(&args)?;
                pages += 1;
                let page = result["rows"].as_array().unwrap();
                assert!(page.len() <= 200);
                for item in page {
                    assert_eq!(item["id"], seen.to_string());
                    seen += 1;
                }
                args["snapshot"] = result["snapshot"].clone();
                if result["next"].is_null() { break; }
                args["cursor"] = result["next"].clone();
            }
            assert_eq!(seen, count);
            assert_eq!(pages, ((count + 199) / 200).max(1));
            let bytes = live.current.fields.get().unwrap().iter().map(String::len).sum::<usize>();
            assert!(bytes <= count as usize * 40);
            if count > 200 {
                let result = live.search(&json!({"query":"HOST-200.test 443"}))?;
                assert_eq!(result["rows"][0]["id"], "200");
            }
            assert!(live.search(&json!({"query":"a".repeat(513)})).is_err());
            live.update(json!({"connections":[]}), Instant::now());
            assert_eq!(live.search(&args)?["snapshot"], args["snapshot"]);
            live.update(json!({"connections":[]}), Instant::now());
            assert!(live.search(&args).is_err());
            args["recover"] = json!(true);
            assert_eq!(live.search(&args)?, json!({"stale":true}));
        }
        Ok(())
    }

    #[test]
    fn rank_before_paging_and_ignore_reset_counters() {
        let mut live = Live::default();
        let now = Instant::now();
        let snapshot = |n| json!({"connections":[
            {"id":"a","upload":1000,"download":n},
            {"id":"b","upload":100,"download":100-n}
        ]});
        live.update(snapshot(100), now);
        live.update(snapshot(0), now + Duration::from_secs(2));
        let first = page(live.current.rows.iter(), &json!({"limit":1}), 200);
        assert_eq!(first[0]["id"], "b");
        assert_eq!(first[0]["downloadSpeed"], 50);
        assert_eq!(page(live.current.rows.iter(), &json!({"offset":1}), 200)[0]["downloadSpeed"], 0);
        assert_eq!(page(live.current.rows.iter(), &json!({"offset":999}), 200), json!([]));
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
#[ignore = "ten minute pressure replay"]
fn live_snapshot_soak() -> Result<()> {
    fn rss_kib() -> Result<usize> {
        let status = std::fs::read_to_string("/proc/self/status")?;
        let line = status.lines().find(|s| s.starts_with("VmRSS:")).context("RSS")?;
        Ok(line.split_whitespace().nth(1).context("RSS value")?.parse()?)
    }

    let mut live = Live::default();
    let start = Instant::now();
    let mut warm = 0;
    let mut round = 0;
    while start.elapsed() < Duration::from_secs(600) {
        let rows: Vec<_> = (0..5000).map(|i| json!({
            "id": format!("{round}-{i}"), "download":i, "metadata":{"host":"stress.test"}
        })).collect();
        live.update(json!({"connections":rows}), Instant::now());
        let page = live.search(&json!({"query":"stress.test"}))?;
        assert_eq!(page["rows"].as_array().unwrap().len(), 200);
        round += 1;
        if round == 50 {
            warm = rss_kib()?;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let end = rss_kib()?;
    println!("soak rounds={round} warm_kib={warm} final_kib={end}");
    assert!(warm > 0 && end <= warm + 32 * 1024);
    for _ in 0..2 {
        live.update(json!({"connections":[]}), Instant::now());
    }
    assert!(live.current.rows.is_empty() && live.previous.unwrap().rows.is_empty());
    Ok(())
}
