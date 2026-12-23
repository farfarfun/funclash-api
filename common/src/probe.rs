use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use tokio::{sync::Semaphore, task::JoinSet};

pub const DEFAULT_URL: &str = "https://www.gstatic.com/generate_204";
const MAX_BATCH: usize = 6;
pub use funclash_profile::profile::MAX_CONCURRENT;

pub enum Origin<'a> {
    Native(&'a str),
    Panel,
}

async fn measure(request: impl Future<Output = Result<u16>>, timeout_ms: u32) -> i32 {
    let timeout = Duration::from_millis(timeout_ms.into());
    let start = Instant::now();
    match tokio::time::timeout(timeout, request).await {
        Ok(Ok(delay)) => i32::from(delay),
        Ok(Err(_)) if start.elapsed() < timeout => -2,
        _ => -1,
    }
}

pub async fn schedule<F, Check>(
    slots: &Semaphore,
    origin: Origin<'_>,
    args: &Value,
    current: impl Fn() -> Check,
    mut request: impl FnMut(String, String, u32) -> F,
) -> Result<Value>
where
    F: Future<Output = Result<u16>> + Send + 'static,
    Check: Future<Output = bool>,
{
    let timeout = args["timeout"].as_u64().unwrap_or(5000);
    let (url, timeout_ms, detailed, single) = match origin {
        Origin::Native(default) => {
            let url = args["test-url"]
                .as_str()
                .filter(|s| !s.is_empty())
                .unwrap_or(default);
            (
                if url.is_empty() { DEFAULT_URL } else { url },
                timeout.clamp(1, 120000) as u32,
                true,
                args.get("nodes").is_none(),
            )
        }
        Origin::Panel if args["details"] == true => {
            (DEFAULT_URL, timeout.clamp(1, 12000) as u32, true, false)
        }
        Origin::Panel => (DEFAULT_URL, 5000, false, false),
    };
    let names = if single {
        std::slice::from_ref(&args["proxy-name"])
    } else {
        args["nodes"]
            .as_array()
            .context("invalid_arguments")?
            .as_slice()
    };
    ensure!((1..=MAX_BATCH).contains(&names.len()), "invalid_arguments");
    let mut result = json!({});
    for name in names {
        let name = name.as_str().context("invalid_arguments")?;
        ensure!(!name.is_empty() && name.len() <= 4096, "invalid_arguments");
        result[name] = Value::Null;
    }
    let nodes = result.as_object().unwrap();
    let _slots = slots.acquire_many(nodes.len() as u32).await?;
    ensure!(current().await, "stale probe");
    let mut jobs = JoinSet::new();
    for name in nodes.keys() {
        let name = name.clone();
        let probe = request(name.clone(), url.to_owned(), timeout_ms);
        jobs.spawn(async move { (name, measure(probe, timeout_ms).await) });
    }
    while let Some(job) = jobs.join_next().await {
        let (name, delay) = job?;
        if detailed || delay >= 0 {
            result[name] = json!(delay);
        }
    }
    ensure!(current().await, "stale probe");
    if single {
        let name = names[0].as_str().unwrap();
        return Ok(json!({"url":url,"name":name,"value":result[name]}));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn classify_failures_and_limit_batches() {
        let slots = Semaphore::new(3);
        let args = json!({"nodes":["ok", "ok", "failed", "slow"],"timeout":20,"details":true,"test-url":"http://127.0.0.1"});
        let mut count = 0;
        let result = schedule(
            &slots,
            Origin::Panel,
            &args,
            || async { true },
            |name, url, ms| {
                count += 1;
                assert_eq!(url, DEFAULT_URL);
                assert_eq!(ms, 20);
                assert_eq!(slots.available_permits(), 0);
                async move {
                    match name.as_str() {
                        "ok" => Ok(7),
                        "slow" => std::future::pending().await,
                        _ => anyhow::bail!("failed"),
                    }
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(count, 3);
        assert_eq!(slots.available_permits(), 3);
        assert_eq!(result, json!({"ok":7, "failed":-2, "slow":-1}));
        for invalid in [json!([]), json!(["a", 1]), json!(vec!["a"; 7])] {
            let args = json!({"nodes":invalid});
            assert!(
                schedule(
                    &slots,
                    Origin::Panel,
                    &args,
                    || async { true },
                    |_, _, _| async { Ok(0) }
                )
                .await
                .is_err()
            );
        }
    }

    #[tokio::test]
    async fn old_formats_and_stale_results() -> Result<()> {
        let slots = Semaphore::new(1);
        let args = json!({"proxy-name":"A"});
        let result = schedule(
            &slots,
            Origin::Native("test"),
            &args,
            || async { true },
            |_, _, _| async { Ok(12) },
        )
        .await?;
        assert_eq!(result, json!({"url":"test","name":"A","value":12}));
        let result = schedule(
            &slots,
            Origin::Panel,
            &json!({"nodes":["bad"]}),
            || async { true },
            |_, _, _| async { anyhow::bail!("failed") },
        )
        .await?;
        assert_eq!(result, json!({"bad":null}));
        for valid in [false, true] {
            let active = std::cell::Cell::new(valid);
            let result = schedule(
                &slots,
                Origin::Native("test"),
                &args,
                || std::future::ready(active.get()),
                |_, _, _| {
                    assert!(valid);
                    active.set(false);
                    async { Ok(12) }
                },
            )
            .await;
            assert_eq!(result.unwrap_err().to_string(), "stale probe");
            assert_eq!(slots.available_permits(), 1);
        }
        Ok(())
    }
}
