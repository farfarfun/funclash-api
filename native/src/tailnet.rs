use super::*;
use ipnet::IpNet;
use std::{
    os::unix::fs::{MetadataExt, PermissionsExt},
    process::Stdio,
};
use tokio::{
    process::{Child, Command},
    time::timeout,
};

const CLIENT: &str = "/usr/bin/tailscale";
const DAEMON: &str = "/usr/sbin/tailscaled";

fn installed() -> bool {
    [CLIENT, DAEMON].iter().all(|path| {
        fs::metadata(path).is_ok_and(|meta| {
            meta.is_file()
                && meta.uid() == 0
                && meta.mode() & 0o022 == 0
                && meta.mode() & 0o111 != 0
        })
    })
}

pub(super) fn conflicts(config: &Value) -> bool {
    if config["tun"]["enable"] == true
        || config["allow-lan"] == true
        || config["listeners"]
            .as_array()
            .is_some_and(|list| !list.is_empty())
    {
        return true;
    }
    let nets: [IpNet; 2] = [
        "100.64.0.0/10".parse().unwrap(),
        "fd7a:115c:a1e0::/48".parse().unwrap(),
    ];
    ["fake-ip-range", "fake-ip-range6"]
        .iter()
        .filter_map(|key| config["dns"][*key].as_str()?.parse::<IpNet>().ok())
        .any(|range| {
            nets.iter()
                .any(|net| net.contains(&range) || range.contains(net))
        })
}

fn summarize(status: &Value) -> Value {
    let mut result = match status["BackendState"].as_str() {
        Some("Running") if status["Self"]["Online"] == false => json!({"state":"offline"}),
        Some("Running") => json!({"state":"online"}),
        Some("NeedsLogin" | "NeedsMachineAuth") => json!({"state":"login"}),
        _ => json!({"state":"connecting"}),
    };
    if result["state"] == "login" {
        if let Some(link) = status["AuthURL"].as_str().filter(|link| {
            link.strip_prefix("https://login.tailscale.com/a/")
                .is_some_and(|code| {
                    !code.is_empty()
                        && code.len() <= 256
                        && code
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                })
        }) {
            result["url"] = link.into();
        }
        return result;
    }
    if result["state"] == "online" {
        result["peers"] = Value::Array(
            status["Peer"]
                .as_object()
                .into_iter()
                .flat_map(|peers| peers.values())
                .take(256)
                .filter_map(|p| {
                    let address = p["TailscaleIPs"]
                        .as_array()?
                        .iter()
                        .find_map(|ip| ip.as_str()?.parse::<std::net::IpAddr>().ok())?;
                    Some(json!({"ip":address,"online":p["Online"]==true}))
                })
                .collect(),
        );
    }
    result
}

fn command(program: &str, root: &Path, socket: &Path) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear()
        .env("HOME", root)
        .env("PATH", "/usr/bin:/bin")
        .current_dir(root)
        .arg(format!("--socket={}", socket.display()))
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd
}

pub(super) struct Session {
    daemon: Child,
    login: Child,
    _root: tempfile::TempDir,
    pub socket: PathBuf,
}

impl Session {
    async fn start() -> Result<Self> {
        let root = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let socket = root.path().join("socket");
        let mut daemon = command(DAEMON, root.path(), &socket)
            .args([
                "--tun=userspace-networking",
                "--state=mem:",
                "--port=0",
                "--no-logs-no-support",
            ])
            .arg(format!("--statedir={}", root.path().display()))
            .spawn()?;
        for _ in 0..40 {
            ensure!(daemon.try_wait()?.is_none(), "tailnet unavailable");
            if socket.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        ensure!(socket.exists(), "tailnet unavailable");
        let login = command(CLIENT, root.path(), &socket)
            .args([
                "up",
                "--shields-up",
                "--accept-dns=false",
                "--accept-routes=false",
                "--hostname=funclash",
            ])
            .spawn()?;
        Ok(Self {
            daemon,
            login,
            _root: root,
            socket,
        })
    }

    fn running(&mut self) -> Result<bool> {
        Ok(self.daemon.try_wait()?.is_none() && self.login.try_wait()?.is_none_or(|s| s.success()))
    }

    async fn status(socket: &Path) -> Result<Value> {
        let output = timeout(
            Duration::from_secs(2),
            command(CLIENT, socket.parent().context("invalid socket")?, socket)
                .args(["status", "--json"])
                .stdout(Stdio::piped())
                .output(),
        )
        .await??;
        Ok(summarize(&serde_json::from_slice(&output.stdout)?))
    }
}

impl State {
    pub fn stop_tailnet(&mut self) {
        if self.tailnet.take().is_some()
            && let Some(engine) = &self.engine
        {
            engine.set_tailnet_socket(None);
        }
    }
}

impl Core {
    pub(super) async fn tailnet(&self, seq: u64, a: &Value) -> Result<Value> {
        let action = string(&a["action"])?;
        let mut state = self.state.lock().await;
        ensure!(
            a["profile"].is_i64() && a["profile"].as_i64() == state.profile_id,
            "inactive profile"
        );
        if action != "status" {
            ensure!(
                seq > state.tailnet_revision && seq >= state.listener_revision,
                "stale request"
            );
            state.tailnet_revision = seq;
        }
        if action == "logout" {
            state.stop_tailnet();
            return Ok(json!({"state":"off"}));
        }
        if let Some(session) = &mut state.tailnet {
            ensure!(action == "status", "already connected");
            if !session.running()? {
                return Ok(json!({"state":"offline"}));
            }
            let socket = session.socket.clone();
            drop(state);
            let status = Session::status(&socket)
                .await
                .unwrap_or_else(|_| json!({"state":"offline"}));
            let state = self.state.lock().await;
            ensure!(
                state
                    .tailnet
                    .as_ref()
                    .is_some_and(|session| session.socket == socket),
                "stale request"
            );
            return Ok(status);
        }
        if !installed() {
            return Ok(json!({"state":"missing"}));
        }
        if conflicts(&state.config) || Path::new("/sys/class/net/tailscale0").exists() {
            return Ok(json!({"state":"conflict"}));
        }
        if state.running.is_none() {
            return Ok(json!({"state":"stopped"}));
        }
        if action == "status" {
            return Ok(json!({"state":"off"}));
        }
        ensure!(action == "start", "invalid_arguments");
        let epoch = state.epoch;
        drop(state);
        let session = Session::start().await.context("tailnet unavailable")?;
        let mut state = self.state.lock().await;
        ensure!(
            state.epoch == epoch
                && state.tailnet_revision == seq
                && seq >= state.listener_revision
                && state.profile_id == a["profile"].as_i64()
                && state.running.is_some()
                && state.tailnet.is_none()
                && !conflicts(&state.config)
                && !Path::new("/sys/class/net/tailscale0").exists(),
            "inactive profile"
        );
        state
            .engine()?
            .set_tailnet_socket(Some(session.socket.clone()));
        state.tailnet = Some(session);
        Ok(json!({"state":"connecting"}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    #[ignore = "requires an isolated Linux network namespace and the official binaries"]
    async fn isolated_tailnet_session() -> Result<()> {
        ensure!(installed(), "missing helper");
        let mut session = Session::start().await?;
        let socket = session.socket.clone();
        let status = Session::status(&socket).await?;
        ensure!(
            session.running()? && status["state"] != "online",
            "unexpected session state"
        );
        assert!(!session._root.path().join("tailscaled.state").exists());
        drop(session);
        assert!(!socket.exists());
        Ok(())
    }

    #[test]
    fn isolates_authentication_and_rejects_address_conflicts() {
        for config in [
            json!({"tun":{"enable":true}}),
            json!({"allow-lan":true}),
            json!({"dns":{"fake-ip-range":"100.100.0.0/16"}}),
            json!({"dns":{"fake-ip-range6":"fd7a:115c::/32"}}),
        ] {
            assert!(conflicts(&config));
        }
        assert!(!conflicts(
            &json!({"dns":{"fake-ip-range":"198.18.0.0/16"}})
        ));
        let mut status = json!({"BackendState":"NeedsLogin","AuthURL":"https://login.tailscale.com/a/test1",
            "Peer":{"private":{"Online":true,"TailscaleIPs":["100.64.0.2"]}}});
        assert_eq!(summarize(&status)["url"], status["AuthURL"]);
        status["AuthURL"] = "https://login.tailscale.com.evil.test/a/private".into();
        assert_eq!(summarize(&status), json!({"state":"login"}));
        status["BackendState"] = "Running".into();
        let live = summarize(&status);
        assert_eq!(live["peers"][0]["ip"], "100.64.0.2");
        assert!(!live.to_string().contains("private"));
        status["Self"] = json!({"Online":false});
        assert_eq!(summarize(&status), json!({"state":"offline"}));
        status["Self"]["Online"] = true.into();
        assert_eq!(summarize(&status), live);
        status["BackendState"] = "NeedsLogin".into();
        assert_eq!(summarize(&status), json!({"state":"login"}));
        status["BackendState"] = "Starting".into();
        assert_eq!(summarize(&status), json!({"state":"connecting"}));
    }
}
