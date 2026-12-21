use super::*;
use funclash_common::probe;
use std::collections::{HashMap, VecDeque};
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
    json!({"host":host,"port":meta["destinationPort"],"type":meta["network"],"route":item["chains"][0],"up":item["upload"],"down":item["download"]})
}

#[derive(Default)]
struct Live {
    at: Option<Instant>,
    totals: HashMap<String, (u64, u64)>,
    rows: Vec<Value>,
}

impl Live {
    fn update(&mut self, snapshot: Value, now: Instant) {
        let elapsed = self.at.replace(now).map(|at| now.duration_since(at).as_secs_f64());
        let previous = std::mem::take(&mut self.totals);
        self.rows.clear();
        for item in snapshot["connections"].as_array().into_iter().flatten() {
            let mut row = connection(item);
            if let Some(id) = item["id"].as_str() {
                let up = item["upload"].as_u64().unwrap_or_default();
                let down = item["download"].as_u64().unwrap_or_default();
                if let (Some((sent, received)), Some(seconds)) = (previous.get(id), elapsed) {
                    let rate = |delta: u64| (delta as f64 / seconds.max(0.5)).round() as u64;
                    row["uploadSpeed"] = rate(up.saturating_sub(*sent)).into();
                    row["downloadSpeed"] = rate(down.saturating_sub(*received)).into();
                }
                self.totals.insert(id.to_owned(), (up, down));
                row["id"] = id.into();
            }
            self.rows.push(row);
        }
        self.rows.sort_by_cached_key(|row| {
            let total = |a: &str, b: &str| row[a].as_u64().unwrap_or_default()
                .saturating_add(row[b].as_u64().unwrap_or_default());
            std::cmp::Reverse((total("uploadSpeed", "downloadSpeed"), total("up", "down")))
        });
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
    live: Live,
    requests: Recent,
    dns: Recent,
}

impl Activity {
    pub fn new(engine: &Engine) -> Self {
        Self {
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
                if self.live.at.is_none_or(|time| time.elapsed() >= Duration::from_millis(500)) {
                    self.live.update(engine.connections(), Instant::now());
                }
                page(self.live.rows.iter(), args, 200)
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
    fn rank_before_paging_and_ignore_reset_counters() {
        let mut live = Live::default();
        let now = Instant::now();
        let snapshot = |n| json!({"connections":[
            {"id":"a","upload":1000,"download":n},
            {"id":"b","upload":100,"download":100-n}
        ]});
        live.update(snapshot(100), now);
        live.update(snapshot(0), now + Duration::from_secs(2));
        let first = page(live.rows.iter(), &json!({"limit":1}), 200);
        assert_eq!(first[0]["id"], "b");
        assert_eq!(first[0]["downloadSpeed"], 50);
        assert_eq!(page(live.rows.iter(), &json!({"offset":1}), 200)[0]["downloadSpeed"], 0);
        assert_eq!(page(live.rows.iter(), &json!({"offset":999}), 200), json!([]));
    }
}
