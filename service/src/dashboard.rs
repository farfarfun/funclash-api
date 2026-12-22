use super::*;
use funclash_common::probe;
use std::collections::VecDeque;

pub(super) struct Logs {
    rows: Arc<std::sync::Mutex<VecDeque<Value>>>,
    task: tokio::task::JoinHandle<()>,
}

fn event(item: &Value) -> Value {
    let message = item["payload"]
        .as_str()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let category = [
        "timeout",
        "refused",
        "unreachable",
        "dns",
        "tls",
        "connect",
        "route",
    ]
    .into_iter()
    .find(|word| message.contains(word))
    .unwrap_or("core");
    let level = match item["type"].as_str() {
        Some("error" | "Error") => "error",
        Some("warning" | "warn" | "Warn") => "warn",
        Some("debug" | "Debug") => "debug",
        _ => "info",
    };
    json!({"time":now(),"level":level,"category":category})
}

impl Logs {
    pub fn new(engine: Engine) -> Self {
        let rows = Arc::new(std::sync::Mutex::new(VecDeque::new()));
        let sink = rows.clone();
        let task = tokio::spawn(async move {
            engine
                .collect_logs(|item| {
                    let row = event(&item);
                    if let Ok(mut entries) = sink.lock() {
                        entries.truncate(99);
                        entries.push_front(row);
                    }
                })
                .await;
        });
        Self { rows, task }
    }
}

impl Drop for Logs {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn selection(profile: &Profile, mode: &str) -> (String, String) {
    if mode == "direct" {
        return (String::new(), "DIRECT".into());
    }
    if let Some(picks) = profile.picks.as_object() {
        if let Some((group, node)) = picks
            .get_key_value("GLOBAL")
            .filter(|_| mode == "global")
            .or_else(|| {
                picks
                    .iter()
                    .find(|(key, _)| mode == "rule" && *key != "GLOBAL")
            })
        {
            return (group.clone(), node.as_str().unwrap_or_default().to_owned());
        }
    }
    (String::new(), String::new())
}

impl Service {
    pub async fn dashboard(&self, args: &Value) -> Result<Value> {
        let mut state = self.state.lock().await;
        let engine = state.engine.clone().context("inactive")?;
        ensure!(state.listener.is_some(), "inactive");
        let profile = state
            .data
            .get(state.data.active.as_deref().context("inactive")?)?;
        let (group, node) = selection(profile, &state.data.mode);
        match string(&args["action"])? {
            "summary" => {
                let seconds = now().saturating_sub(state.data.started.unwrap_or_else(now)) / 1000;
                let traffic = engine.traffic();
                Ok(
                    json!({"profile":profile.label,"mode":state.data.mode,"group":group,"node":node,
                    "uptime":format!("{:02}:{:02}:{:02}",seconds/3600,seconds/60%60,seconds%60),
                    "up":traffic["upTotal"],"down":traffic["downTotal"],"count":engine.connection_count()}),
                )
            }
            "diagnose" => {
                drop(state);
                let port = timeout(
                    Duration::from_secs(1),
                    tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, self.port)),
                )
                .await;
                let dns = timeout(
                    Duration::from_secs(3),
                    tokio::net::lookup_host(("www.gstatic.com", 443)),
                )
                .await;
                let delay = if node.is_empty() {
                    None
                } else {
                    Some(
                        engine
                            .delay(&node, probe::DEFAULT_URL, 3500)
                            .await
                            .unwrap_or_default(),
                    )
                };
                Ok(
                    json!({"port":matches!(port,Ok(Ok(_))),"dns":dns.is_ok_and(|r|r.is_ok_and(|mut it|it.next().is_some())),"delay":delay}),
                )
            }
            "logs" => {
                let logs = state.logs.as_ref().context("inactive")?;
                let rows = logs.rows.lock().map_err(|_| anyhow::anyhow!("closed"))?;
                Ok(json!({"events":*rows}))
            }
            "connections" => {
                let activity = state.activity.as_mut().context("inactive")?;
                let rows = activity.rows(&engine, &json!({"view":"live","limit":50}))?;
                Ok(json!({"rows":rows}))
            }
            "close" | "closeAll" => {
                if args["action"] == "close" {
                    let id = string(&args["id"])?;
                    ensure!((1..=128).contains(&id.len()), "invalid id");
                    engine.close_connection(id);
                } else {
                    engine.close_connections();
                }
                if let Some(activity) = state.activity.as_mut() {
                    activity.invalidate();
                }
                Ok(json!({}))
            }
            _ => bail!("unknown action"),
        }
    }
}

#[test]
fn logs_never_echo_input() {
    let item = event(&json!({"type":"https://secret","payload":"DNS timeout https://secret"}));
    assert_eq!(item["category"], "timeout");
    assert!(!item.to_string().contains("secret"));
}
