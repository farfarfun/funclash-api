use super::*;
use std::collections::VecDeque;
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

pub(super) struct Activity {
    requests: Recent,
    dns: Recent,
}

impl Activity {
    pub fn new(engine: &Engine) -> Self {
        Self {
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

    pub fn rows(&mut self, engine: &Engine, page: &str) -> Result<Value> {
        self.drain();
        Ok(match page {
            "requests" => json!(self.requests.rows),
            "dns" => json!(self.dns.rows),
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
        ensure!((1..=6).contains(&names.len()), "invalid batch size");
        let engine = {
            let state = self.state.lock().await;
            ensure!(
                state.data.active.as_deref() == Some(string(&args["profileId"])?),
                "inactive profile"
            );
            state.engine.clone().context("missing engine")?
        };
        let mut jobs = tokio::task::JoinSet::new();
        for name in names {
            let name = string(name)?.to_owned();
            let engine = engine.clone();
            jobs.spawn(async move {
                let delay = engine
                    .delay(&name, "https://www.gstatic.com/generate_204", 5000)
                    .await
                    .ok();
                (name, delay)
            });
        }
        let mut result = json!({});
        while let Some(job) = jobs.join_next().await {
            let (name, delay) = job?;
            result[&name] = json!(delay);
        }
        Ok(result)
    }
}
