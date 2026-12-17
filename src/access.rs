use super::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::watch;

#[derive(Clone, Deserialize, Serialize)]
struct Device {
    id: String,
    name: String,
    digest: [u8; 32],
}

pub struct Access {
    path: PathBuf,
    owner: String,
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
        owner: bool,
        method: &str,
        args: &Value,
    ) -> Result<Value> {
        match method {
            "panel.devices" if owner => Ok(Value::Array(
                self.devices
                    .borrow()
                    .iter()
                    .map(|d| json!({"id":d.id,"name":d.name}))
                    .collect(),
            )),
            "panel.pair" if owner => {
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
            "panel.revoke" if owner => {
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
    ) -> Option<(bool, impl Future<Output = ()> + use<>)> {
        let owner = bool::from(self.owner.as_bytes().ct_eq(token.as_bytes()));
        let digest: [u8; 32] = Sha256::digest(token).into();
        let mut devices = self.devices.subscribe();
        let valid =
            move |items: &Vec<Device>| items.iter().any(|d| bool::from(d.digest.ct_eq(&digest)));
        if !owner && !valid(&devices.borrow_and_update()) {
            return None;
        }
        Some((owner, async move {
            if owner {
                std::future::pending::<()>().await;
            }
            while devices.changed().await.is_ok() {
                if !valid(&devices.borrow_and_update()) {
                    break;
                }
            }
        }))
    }
}
