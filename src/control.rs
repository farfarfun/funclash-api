use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

const SOCKET: &str = ".control.sock";

pub fn bind(root: &Path) -> Result<UnixListener> {
    let path = root.join(SOCKET);
    if path.try_exists()? {
        fs::remove_file(&path)?;
    }
    Ok(UnixListener::bind(path)?)
}

pub async fn listen(listener: UnixListener, host: &Service) {
    let session = rand::random::<u128>().to_string();
    while let Ok((stream, _)) = listener.accept().await {
        let _ = timeout(Duration::from_secs(10), serve(stream, host, &session)).await;
    }
}

async fn serve(mut stream: UnixStream, host: &Service, session: &str) -> Result<()> {
    let mut data = Vec::new();
    timeout(
        Duration::from_secs(1),
        (&mut stream).take(1025).read_to_end(&mut data),
    )
    .await??;
    ensure!(data.len() <= 1024, "request too large");
    let args: Value = serde_json::from_slice(&data)?;
    check(&args, session)?;
    let mut result = host.dashboard(&args).await?;
    result["session"] = json!(session);
    let bytes = serde_json::to_vec(&result)?;
    ensure!(bytes.len() < 192 * 1024, "reply too large");
    stream.write_all(&bytes).await?;
    Ok(())
}

fn check(args: &Value, session: &str) -> Result<()> {
    ensure!(
        args["action"] == "summary" || args["session"] == session,
        "expired session"
    );
    Ok(())
}

#[cfg(any(target_env = "ohos", all(test, target_os = "linux")))]
pub fn request(root: &Path, args: &Value) -> Result<Value> {
    use std::io::Read;
    let mut socket = std::os::unix::net::UnixStream::connect(root.join(SOCKET))?;
    socket.set_write_timeout(Some(Duration::from_secs(1)))?;
    socket.set_read_timeout(Some(Duration::from_secs(11)))?;
    socket.write_all(&serde_json::to_vec(args)?)?;
    socket.shutdown(std::net::Shutdown::Write)?;
    let mut data = Vec::new();
    socket.take(192 * 1024).read_to_end(&mut data)?;
    Ok(serde_json::from_slice(&data)?)
}

#[test]
fn stale_actions_cannot_control_a_new_vpn() {
    assert!(check(&json!({"action":"summary"}), "new").is_ok());
    for action in ["close", "closeAll", "connections", "diagnose", "logs"] {
        assert!(check(&json!({"action":action,"session":"old"}), "new").is_err());
        assert!(check(&json!({"action":action}), "new").is_err());
        assert!(check(&json!({"action":action,"session":"new"}), "new").is_ok());
    }
}
