use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use tokio::task::JoinSet;

pub const DEFAULT_URL: &str = "https://www.gstatic.com/generate_204";
pub const MAX_BATCH: usize = 6;

pub async fn measure(request: impl Future<Output = Result<u16>>, timeout_ms: u32) -> i32 {
    let timeout = Duration::from_millis(timeout_ms.into());
    let start = Instant::now();
    match tokio::time::timeout(timeout, request).await {
        Ok(Ok(delay)) => i32::from(delay),
        Ok(Err(_)) if start.elapsed() < timeout => -2,
        _ => -1,
    }
}

pub async fn batch<F>(
    nodes: &Value,
    timeout_ms: u32,
    detailed: bool,
    mut request: impl FnMut(String) -> F,
) -> Result<Value>
where
    F: Future<Output = Result<u16>> + Send + 'static,
{
    let names = nodes.as_array().context("missing nodes")?;
    ensure!((1..=MAX_BATCH).contains(&names.len()), "invalid batch size");
    let mut result = json!({});
    for name in names {
        let name = name.as_str().context("invalid node")?;
        ensure!(!name.is_empty() && name.len() <= 4096, "invalid node");
        result[name] = Value::Null;
    }
    let mut jobs = JoinSet::new();
    for name in result.as_object().unwrap().keys() {
        let name = name.clone();
        let probe = request(name.clone());
        jobs.spawn(async move { (name, measure(probe, timeout_ms).await) });
    }
    while let Some(job) = jobs.join_next().await {
        let (name, delay) = job?;
        if detailed || delay >= 0 {
            result[name] = json!(delay);
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn classify_failures_and_limit_batches() {
        let nodes = json!(["ok", "ok", "failed", "slow"]);
        let mut count = 0;
        let result = batch(&nodes, 20, true, |name| {
            count += 1;
            async move {
                match name.as_str() {
                    "ok" => Ok(7),
                    "slow" => std::future::pending().await,
                    _ => anyhow::bail!("failed"),
                }
            }
        }).await.unwrap();
        assert_eq!(count, 3);
        assert_eq!(result, json!({"ok":7, "failed":-2, "slow":-1}));
        for invalid in [json!([]), json!(["a", 1]), json!(vec!["a"; 7])] {
            assert!(batch(&invalid, 10, true, |_| async { Ok(0) }).await.is_err());
        }
    }
}
