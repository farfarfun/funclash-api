use anyhow::{Context, Result, bail, ensure};
use funclash_profile::activity::{connection, dns};
pub use funclash_profile::activity::attach_timeline;
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::hash::{BuildHasher, RandomState};
use std::sync::OnceLock;
use std::time::Duration;
use std::time::Instant;
use tokio::sync::broadcast;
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

#[derive(Default)]
struct Live {
    current: LiveSnapshot,
    previous: Option<LiveSnapshot>,
    ranker: crate::connections::Ranker,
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
        self.current.revision = RandomState::new().hash_one(now).to_string();
        self.current.at = Some(now);
        let mut rows = snapshot.get_mut("connections")
            .and_then(Value::as_array_mut).map(std::mem::take).unwrap_or_default();
        #[cfg(test)]
        let start = Instant::now();
        self.ranker.rank(&mut rows, now);
        #[cfg(test)]
        let sort = start.elapsed();
        for item in &mut rows {
            let mut row = connection(item);
            for key in ["id", "uploadSpeed", "downloadSpeed"] {
                row[key] = item.get_mut(key).map(Value::take).unwrap_or_default();
            }
            *item = row;
        }
        #[cfg(test)]
        if matches!(rows.len(), 5000 | 20000) && self.previous.as_ref().unwrap().at.is_none() {
            println!("live count={} rank_us={} project_us={}", rows.len(), sort.as_micros(),
                     (start.elapsed() - sort).as_micros());
        }
        self.current.rows = rows;
    }

    fn search(&self, args: &Value) -> Result<Value> {
        if let Some(token) = args.get("snapshot") {
            let revision = token.as_str().context("invalid snapshot")?;
            if revision != self.current.revision {
                if let Some(previous) = &self.previous {
                    if previous.revision == revision
                        && previous
                            .at
                            .is_some_and(|at| at.elapsed() < Duration::from_secs(5))
                    {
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
        let fields = (!terms.is_empty()).then(|| {
            self.fields.get_or_init(|| {
                self.rows
                    .iter()
                    .map(|row| {
                        format!(
                            "{}\n{}\n{}\n{}\n{}\n{}\n{}",
                            row["failureStage"].as_str().map_or("", |_| "failed"),
                            row["failureStage"].as_str().unwrap_or_default(),
                            row["rule"].as_str().unwrap_or_default(),
                            row["host"].as_str().unwrap_or_default(),
                            row["type"].as_str().unwrap_or_default(),
                            row["route"].as_str().unwrap_or_default(),
                            row["port"]
                                .as_str()
                                .map(str::to_owned)
                                .or_else(|| row["port"].as_u64().map(|n| n.to_string()))
                                .unwrap_or_default()
                        )
                        .to_lowercase()
                    })
                    .collect()
            })
        });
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
    let offset = args["offset"]
        .as_u64()
        .unwrap_or_default()
        .min(usize::MAX as u64) as usize;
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
        if row["failureStage"].is_string() {
            fields.push_str("failed\n");
        }
        for key in ["host", "type", "route", "rule", "failureStage"] {
            if let Some(value) = row[key].as_str() {
                fields.push_str(&value.to_lowercase());
                fields.push('\n');
            }
        }
        terms.iter().all(|term| fields.contains(*term))
    });
    Ok(page(matches, args, 100))
}

pub struct Activity {
    pub group: OnceLock<String>,
    live: Live,
    requests: Recent,
    dns: Recent,
}

impl Activity {
    pub fn subscribed(
        &self,
        requests: broadcast::Receiver<Value>,
        dns: broadcast::Receiver<Value>,
    ) -> bool {
        self.dns.events.same_channel(&dns) && self.requests.events.same_channel(&requests)
    }

    pub fn invalidate(&mut self) {
        self.live = Live::default();
    }

    pub fn new(requests: broadcast::Receiver<Value>, dns: broadcast::Receiver<Value>) -> Self {
        Self {
            group: OnceLock::new(),
            live: Live::default(),
            requests: Recent::new(requests),
            dns: Recent::new(dns),
        }
    }

    fn drain(&mut self) {
        self.requests.drain(connection);
        self.dns.drain(dns);
    }

    pub fn counts(&mut self) -> (u64, u64) {
        self.drain();
        (self.requests.total, self.dns.total)
    }

    pub fn rows(&mut self, snapshot: impl FnOnce() -> Value, args: &Value) -> Result<Value> {
        ensure!(
            args.get("version").is_none_or(|v| v == 1),
            "unsupported activity version"
        );
        for key in ["offset", "cursor", "limit"] {
            ensure!(args.get(key).is_none_or(Value::is_u64), "invalid_arguments");
        }
        ensure!(
            args.get("query").is_none_or(Value::is_string),
            "invalid_arguments"
        );
        self.drain();
        let view = args
            .as_str()
            .or_else(|| args["view"].as_str())
            .context("invalid view")?;
        Ok(match view {
            "live" if args.is_object() => {
                if args.get("snapshot").is_none()
                    && self
                        .live
                        .current
                        .at
                        .is_none_or(|time| time.elapsed() >= Duration::from_millis(500))
                {
                    self.live.update(snapshot(), Instant::now());
                }
                if args["paged"] == true {
                    return self.live.search(args);
                }
                page(self.live.current.rows.iter(), args, 200)
            }
            "requests" => recent(&self.requests.rows, args)?,
            "dns" => recent(&self.dns.rows, args)?,
            "live" => Value::Array(
                snapshot()["connections"]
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lag_counts_missing_events_and_never_replays_another_session() -> Result<()> {
        let (tx, rx) = broadcast::channel(128);
        let (dns, queries) = broadcast::channel(128);
        let mut activity = Activity::new(rx, queries);
        for n in 0..10000 {
            tx.send(json!({"metadata":{"host":n.to_string(),"processPath":"secret"}}))
                .unwrap();
            dns.send(json!({"domain":n.to_string(),"upstream":"secret"}))
                .unwrap();
        }
        assert_eq!(activity.counts(), (10000, 10000));
        for kind in ["requests", "dns"] {
            let page = activity.rows(|| unreachable!(), &json!({"version":1,"view":kind}))?;
            assert_eq!(page.as_array().unwrap().len(), 100);
            assert_eq!(page[0]["host"], "9999");
            assert!(!page.to_string().contains("secret"));
        }
        assert!(
            activity
                .rows(|| unreachable!(), &json!({"version":2,"view":"dns"}))
                .is_err()
        );
        let first = activity.rows(
            || json!({"connections":[]}),
            &json!({"view":"live","paged":true}),
        )?;
        let mut next = Activity::new(tx.subscribe(), dns.subscribe());
        assert_eq!(next.counts(), (0, 0));
        let reply = next.rows(
            || unreachable!(),
            &json!({"view":"live","paged":true,"snapshot":first["snapshot"],"recover":true}),
        )?;
        assert_eq!(reply, json!({"stale":true}));
        Ok(())
    }

    #[test]
    fn filter_dns_before_paging_and_preserve_legacy_shape() -> Result<()> {
        let rows = VecDeque::from([
            json!({"host":"a.example","type":"AAAA","route":"NXDOMAIN"}),
            json!({"host":"b.test","type":"A","route":"NOERROR"}),
            json!({"host":"c.example","type":"A","route":"NXDOMAIN"}),
        ]);
        assert_eq!(recent(&rows, &json!("dns"))?, json!(rows));
        let result = recent(
            &rows,
            &json!({"query":"NXdomain EXAMPLE","offset":1,"limit":1}),
        )?;
        assert_eq!(result, json!([rows[2]]));
        assert!(recent(&rows, &json!({"query":"a".repeat(513)})).is_err());
        Ok(())
    }

    #[test]
    fn live_search_uses_one_snapshot_and_filters_before_the_page_limit() -> Result<()> {
        for count in [0, 200, 201, 1000, 5000, 20000] {
            let mut live = Live::default();
            let rows: Vec<_> = (0..count).map(|i| json!({
                "id":i.to_string(), "download":count-i, "metadata":{"host":format!("host-{i}.test"),
                "destinationPort":443, "network":"TCP"}, "chains":["Proxy"]
            })).collect();
            live.update(json!({"connections":rows}), Instant::now());
            let mut args = json!({"query":"tcp 443 PROXY"});
            let search = Instant::now();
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
                if result["next"].is_null() {
                    break;
                }
                args["cursor"] = result["next"].clone();
            }
            println!("live count={count} all_pages_us={}", search.elapsed().as_micros());
            assert_eq!(seen, count);
            assert_eq!(pages, ((count + 199) / 200).max(1));
            let bytes = live
                .current
                .fields
                .get()
                .unwrap()
                .iter()
                .map(String::len)
                .sum::<usize>();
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
        let snapshot = |n| {
            json!({"connections":[
                {"id":"a","upload":1000,"download":n},
                {"id":"b","upload":100,"download":100-n}
            ]})
        };
        live.update(snapshot(100), now);
        live.update(snapshot(0), now + Duration::from_secs(2));
        let first = page(live.current.rows.iter(), &json!({"limit":1}), 200);
        assert_eq!(first[0]["id"], "b");
        assert_eq!(first[0]["downloadSpeed"], 50);
        assert_eq!(
            page(live.current.rows.iter(), &json!({"offset":1}), 200)[0]["downloadSpeed"],
            0
        );
        assert_eq!(
            page(live.current.rows.iter(), &json!({"offset":999}), 200),
            json!([])
        );
        live.update(json!({"connections":null}), now + Duration::from_secs(3));
        live.update(snapshot(100), now + Duration::from_secs(4));
        assert!(live.current.rows.iter().all(|row| row["downloadSpeed"] == 0));
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
#[ignore = "ten minute pressure replay"]
fn live_snapshot_soak() -> Result<()> {
    fn rss_kib() -> Result<usize> {
        let status = std::fs::read_to_string("/proc/self/status")?;
        let line = status
            .lines()
            .find(|s| s.starts_with("VmRSS:"))
            .context("RSS")?;
        Ok(line
            .split_whitespace()
            .nth(1)
            .context("RSS value")?
            .parse()?)
    }

    let mut live = Live::default();
    let start = Instant::now();
    let mut warm = 0;
    let mut round = 0;
    while start.elapsed() < Duration::from_secs(600) {
        let rows: Vec<_> = (0..5000)
            .map(|i| {
                json!({
                    "id": format!("{round}-{i}"), "download":i, "metadata":{"host":"stress.test"}
                })
            })
            .collect();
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
