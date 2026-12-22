use super::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{sync::Mutex, time::SystemTime};
use tokio::sync::watch;

#[derive(Clone)]
pub(super) enum Actor {
    Owner,
    Device(String),
}

impl Actor {
    pub(super) fn is_owner(&self) -> bool {
        matches!(self, Self::Owner)
    }
}

#[derive(Clone, Deserialize, Serialize)]
struct Device {
    id: String,
    name: String,
    digest: [u8; 32],
}

pub struct Access {
    path: PathBuf,
    owner: String,
    audit: Mutex<VecDeque<Value>>,
    devices: watch::Sender<Vec<Device>>,
}

fn random() -> String {
    URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
}

impl Access {
    pub(super) fn load(root: &Path, managed: bool) -> Result<Arc<Self>> {
        let path = root.join("devices.json");
        let devices = if path.try_exists()? {
            serde_json::from_reader(fs::File::open(&path)?)?
        } else {
            Vec::new()
        };
        let owner = if managed { random() } else { token(root)? };
        Ok(Arc::new(Self {
            path,
            owner,
            audit: Mutex::default(),
            devices: watch::channel(devices).0,
        }))
    }

    pub(super) fn owner(&self) -> &str {
        &self.owner
    }

    fn edit(&self, update: impl FnOnce(&mut Vec<Device>) -> Result<()>) -> Result<()> {
        let mut result = Ok(());
        self.devices.send_if_modified(|devices| {
            let mut next = devices.clone();
            result = (|| {
                update(&mut next)?;
                let mut tmp = tempfile::NamedTempFile::new_in(self.path.parent().unwrap())?;
                serde_json::to_writer(&mut tmp, &next)?;
                tmp.as_file().sync_all()?;
                tmp.persist(&self.path)?;
                Ok(())
            })();
            if result.is_err() {
                return false;
            }
            *devices = next;
            true
        });
        result
    }

    pub fn clear(&self) -> Result<()> {
        self.edit(|devices| {
            devices.clear();
            Ok(())
        })
    }

    pub(super) async fn call(
        &self,
        host: &Service,
        actor: &Actor,
        method: &str,
        args: &Value,
    ) -> Result<Value> {
        if let Actor::Device(id) = actor {
            ensure!(
                self.devices.borrow().iter().any(|d| d.id == *id),
                "revoked device"
            );
        }
        let result = self.dispatch(host, actor.is_owner(), method, args).await;
        if matches!(
            method,
            "panel.pair"
                | "panel.revoke"
                | "panel.setWebDav"
                | "panel.setWebDavAuto"
                | "panel.backupSubscriptions"
                | "panel.restoreSubscriptions"
                | "panel.updateProvider"
                | "panel.editSubscription"
                | "panel.importSubscription"
                | "panel.updateSubscription"
                | "panel.activateProfile"
                | "panel.rollbackSubscription"
                | "panel.deleteSubscription"
                | "panel.setDnsOverrides"
                | "panel.setAddedRules"
                | "panel.selectProxy"
                | "panel.setMode"
                | "panel.setRunning"
                | "panel.applyProfile"
                | "panel.restartCore"
        ) {
            let id = match actor {
                Actor::Owner => "owner",
                Actor::Device(id) => id,
            };
            let mut audit = self.audit.lock().unwrap();
            if audit.len() == 128 {
                audit.pop_front();
            }
            audit.push_back(json!({
                "at": SystemTime::UNIX_EPOCH.elapsed().unwrap_or_default().as_millis(),
                "actor": id, "method": method, "ok": result.is_ok()
            }));
        }
        result
    }

    async fn dispatch(
        &self,
        host: &Service,
        owner: bool,
        method: &str,
        args: &Value,
    ) -> Result<Value> {
        match method {
            "panel.audit" | "panel.devices" | "panel.pair" | "panel.revoke" if !owner => {
                anyhow::bail!("owner required")
            }
            "panel.audit" => Ok(json!(&*self.audit.lock().unwrap())),
            "panel.devices" => Ok(Value::Array(
                self.devices
                    .borrow()
                    .iter()
                    .map(|d| json!({"id":d.id,"name":d.name}))
                    .collect(),
            )),
            "panel.pair" => {
                let name = args.as_str().context("missing label")?.trim();
                ensure!(
                    !name.is_empty() && name.len() <= 128 && !name.contains(char::is_control),
                    "invalid label"
                );
                let token = random();
                self.edit(|devices| {
                    ensure!(
                        devices.len() < 64 && !devices.iter().any(|d| d.name == name),
                        "duplicate or too many devices"
                    );
                    devices.push(Device {
                        id: random(),
                        name: name.into(),
                        digest: Sha256::digest(&token).into(),
                    });
                    Ok(())
                })?;
                Ok(json!(token))
            }
            "panel.revoke" => {
                let id = args.as_str().context("missing device")?;
                self.edit(|devices| {
                    let pos = devices
                        .iter()
                        .position(|d| d.id == id)
                        .context("unknown device")?;
                    devices.remove(pos);
                    Ok(())
                })?;
                Ok(json!(true))
            }
            _ => host.call(method, args).await,
        }
    }

    pub(super) fn authenticate(
        &self,
        token: &str,
    ) -> Option<(Actor, impl Future<Output = ()> + use<>)> {
        let owner = bool::from(self.owner.as_bytes().ct_eq(token.as_bytes()));
        let digest: [u8; 32] = Sha256::digest(token).into();
        let mut devices = self.devices.subscribe();
        let actor = if owner {
            Actor::Owner
        } else {
            let items = devices.borrow_and_update();
            let device = items.iter().find(|d| bool::from(d.digest.ct_eq(&digest)))?;
            Actor::Device(device.id.clone())
        };
        Some((actor, async move {
            if owner {
                std::future::pending::<()>().await;
            }
            while devices.changed().await.is_ok() {
                if !devices
                    .borrow_and_update()
                    .iter()
                    .any(|d| bool::from(d.digest.ct_eq(&digest)))
                {
                    break;
                }
            }
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn audit_is_private_bounded_and_survives_revocation() -> Result<()> {
        let root = tempfile::tempdir()?;
        let access = Access::load(root.path(), true)?;
        let host = Service::open(
            root.path().to_owned(),
            7890,
            [7; 32],
            #[cfg(target_os = "android")]
            None,
        )
        .await?;
        let (owner, _) = access.authenticate(access.owner()).unwrap();
        let token = access
            .call(&host, &owner, "panel.pair", &json!("private label"))
            .await?;
        let other = access
            .call(&host, &owner, "panel.pair", &json!("other"))
            .await?;
        let token = token.as_str().unwrap();
        let (device, revoked) = access.authenticate(token).unwrap();
        let devices = access
            .call(&host, &owner, "panel.devices", &Value::Null)
            .await?;
        for method in [
            "panel.devices",
            "panel.audit",
            "panel.pair",
            "panel.revoke",
            token,
        ] {
            assert!(
                access
                    .call(&host, &device, method, &json!(token))
                    .await
                    .is_err()
            );
        }
        access
            .call(&host, &owner, "panel.revoke", &devices[0]["id"])
            .await?;
        timeout(Duration::from_secs(1), revoked).await?;
        assert!(access.authenticate(token).is_none());
        assert!(access.authenticate(other.as_str().unwrap()).is_some());
        assert!(
            access
                .call(&host, &device, "panel.getStartTime", &Value::Null)
                .await
                .is_err()
        );
        let audit = access
            .call(&host, &owner, "panel.audit", &Value::Null)
            .await?;
        assert_eq!(audit.as_array().unwrap().len(), 5);
        assert_eq!(audit[2]["actor"], devices[0]["id"]);
        assert_eq!(audit[2]["ok"], false);
        assert_eq!(audit[4]["ok"], true);
        for secret in [token, access.owner(), "private label"] {
            assert!(!audit.to_string().contains(secret));
        }
        for _ in 0..130 {
            assert!(
                access
                    .call(&host, &owner, "panel.pair", &Value::Null)
                    .await
                    .is_err()
            );
        }
        let audit = access
            .call(&host, &owner, "panel.audit", &Value::Null)
            .await?;
        assert_eq!(audit.as_array().unwrap().len(), 128);
        assert!(
            audit
                .as_array()
                .unwrap()
                .iter()
                .all(|row| row["ok"] == false)
        );
        Ok(())
    }
}
