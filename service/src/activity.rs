use super::*;
use funclash_common::probe;

impl Service {
    pub(super) async fn delays(&self, args: &Value) -> Result<Value> {
        let id = string(&args["profileId"])?;
        let engine = {
            let state = self.state.lock().await;
            ensure!(state.data.active.as_deref() == Some(id), "inactive profile");
            state.engine.clone().context("missing engine")?
        };
        let revision = engine.proxy_revision();
        probe::schedule(
            &self.probe_slots, probe::Origin::Panel, args,
            || async {
                let state = self.state.lock().await;
                state.data.active.as_deref() == Some(id)
                    && state.engine.as_ref().is_some_and(|e| e.proxy_revision() == revision)
            },
            |name, url, ms| {
                let engine = engine.clone();
                async move { engine.delay(&name, &url, ms).await }
            },
        ).await
    }
}
