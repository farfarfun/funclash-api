#![recursion_limit = "256"]

use anyhow::{Context, Result, ensure};
use axum::{
    Router,
    extract::{
        State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, StatusCode, header},
    response::Response,
    routing::get,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
#[cfg(unix)]
pub use funclash_service::OpenTunnel;
use funclash_common::rpc::{Channel, PANEL_VERSION as PROTOCOL};
use funclash_service::{Network, Service};
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use std::{io::Write, net::SocketAddr};
use subtle::ConstantTimeEq;
use tokio::{sync::broadcast, time::timeout};
use tower_http::services::ServeDir;

mod access;
#[cfg(unix)]
mod control;
#[cfg(any(target_env = "ohos", all(test, target_os = "linux")))]
mod harmony;
mod keys;
pub use access::Access;

#[cfg(unix)]
static NETWORK_CHANGED: tokio::sync::Notify = tokio::sync::Notify::const_new();

fn frame(payload: Value) -> String {
    json!({"c":"core", "p":payload}).to_string()
}

fn token(root: &Path) -> Result<String> {
    let path = root.join("owner.token");
    if !path.try_exists()? {
        let mut file = tempfile::NamedTempFile::new_in(root)?;
        writeln!(
            file,
            "{}",
            URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
        )?;
        file.persist_noclobber(&path)?;
    }
    let token = fs::read_to_string(path)?.trim().to_owned();
    ensure!(token.len() >= 32, "invalid owner.token");
    Ok(token)
}

pub async fn serve(
    root: PathBuf,
    web: Option<PathBuf>,
    listen: SocketAddr,
    port: u16,
) -> Result<()> {
    run(
        root,
        web,
        listen,
        Network { port, ..Default::default() },
        None,
        None,
        #[cfg(unix)]
        None,
    )
    .await
}

type Ready = tokio::sync::oneshot::Sender<(String, Arc<Access>)>;

pub async fn managed(
    root: PathBuf,
    web: Option<PathBuf>,
    port: u16,
    ready: Ready,
    key: Option<[u8; 32]>,
    #[cfg(target_os = "android")] tunnel: OpenTunnel,
) -> Result<()> {
    run(
        root,
        web,
        ([127, 0, 0, 1], 0).into(),
        Network { port, ..Default::default() },
        Some(ready),
        key,
        #[cfg(target_os = "android")]
        Some(tunnel),
        #[cfg(all(unix, not(target_os = "android")))]
        None,
    )
    .await
}

async fn run(
    root: PathBuf,
    web: Option<PathBuf>,
    listen: SocketAddr,
    network: Network,
    ready: Option<Ready>,
    key: Option<[u8; 32]>,
    #[cfg(unix)] tunnel: Option<OpenTunnel>,
) -> Result<()> {
    let mut directory = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut directory, 0o700);
    directory.recursive(true).create(&root)?;
    let root = root.canonicalize()?;
    let mut app = Router::new().route("/bridge", get(upgrade));
    let web = web
        .map(|w| w.canonicalize())
        .transpose()
        .context("missing web directory")?;
    if let Some(web) = &web {
        ensure!(web.join("index.html").is_file(), "missing web/index.html");
        ensure!(!root.starts_with(web), "data must be outside web directory");
        app = app.fallback_service(ServeDir::new(web));
    }
    let lock = fs::File::options()
        .create(true)
        .write(true)
        .truncate(false)
        .open(root.join(".service.lock"))?;
    lock.try_lock().context("data directory is in use")?;
    let access = Access::load(&root, ready.is_some())?;
    let key = match key {
        Some(key) => key,
        None => keys::load(&root, web.as_deref())?,
    };
    let listener = tokio::net::TcpListener::bind(listen).await?;
    #[cfg(unix)]
    let vpn = tunnel.is_some() && !cfg!(target_os = "android");
    let host = Service::open_network(
        root.clone(),
        network,
        key,
        #[cfg(unix)]
        tunnel,
    )
    .await?;
    #[cfg(unix)]
    let vpn_socket = if vpn {
        let path = root.join(".vpn.sock");
        if path.try_exists()? {
            fs::remove_file(&path)?;
        }
        Some((tokio::net::UnixListener::bind(path)?, control::bind(&root)?))
    } else {
        None
    };
    let addr = listener.local_addr()?;
    let link = format!("http://{addr}/#token={}", access.owner());
    if let Some(sender) = ready {
        ensure!(
            sender.send((link.clone(), access.clone())).is_ok(),
            "host closed"
        );
    } else {
        eprintln!(
            "Panel http://{listen}/  Token file {}",
            root.join("owner.token").display()
        );
    }
    let app = app.with_state((host.clone(), access));
    tokio::select! {
        result=axum::serve(listener,app).into_future()=> result?,
        _=async {
            #[cfg(unix)]
            if let Some((socket, commands)) = vpn_socket {
                return tokio::select! {
                    _ = control::listen(commands, &host) => (),
                    _ = host.vpn_ended() => (),
                    _ = async {
                        loop {
                            NETWORK_CHANGED.notified().await;
                            host.vpn_network_changed().await;
                        }
                    } => (),
                    _ = async {
                        use tokio::io::AsyncWriteExt;
                        while let Ok((mut client, _)) = socket.accept().await {
                            let _ = timeout(Duration::from_secs(1), client.write_all(link.as_bytes())).await;
                        }
                    } => (),
                };
            }
            std::future::pending::<()>().await
        }=>{},
        _=host.sample()=>{},
        _=host.refresh()=>{},
        _=host.sync_subscriptions()=>{},
    }
    Ok(())
}

async fn upgrade(
    State((host, access)): State<(Arc<Service>, Arc<Access>)>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> std::result::Result<Response, StatusCode> {
    let authority = headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .ok_or(StatusCode::FORBIDDEN)?;
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|h| h.to_str().ok())
        .ok_or(StatusCode::FORBIDDEN)?;
    let allowed = std::env::var("FUNCLASH_PANEL_ORIGINS").unwrap_or_default();
    if origin != format!("http://{authority}")
        && origin != format!("https://{authority}")
        && !allowed
            .split(',')
            .any(|item| !item.is_empty() && item.trim() == origin)
    {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(ws
        .max_message_size(65536)
        .max_frame_size(65536)
        .on_upgrade(move |socket| async move {
            let _ = session(socket, host, access).await;
        }))
}

async fn send(socket: &mut WebSocket, message: String) -> Result<()> {
    timeout(
        Duration::from_secs(10),
        socket.send(Message::Text(message.into())),
    )
    .await??;
    Ok(())
}

async fn answer(
    socket: &mut WebSocket,
    host: Arc<Service>,
    access: Arc<Access>,
    actor: access::Actor,
    queue: &mut VecDeque<Message>,
    call: &Value,
) -> Result<String> {
    let id = &call["id"];
    ensure!(id.is_string(), "missing id");
    let method = call["method"].as_str().context("missing method")?;
    let name = method.to_owned();
    let args = call["arguments"].clone();
    let request = tokio::spawn(async move { access.call(&host, &actor, &name, &args).await });
    tokio::pin!(request);
    let result = loop {
        tokio::select! {
            result = &mut request => break result,
            message = socket.recv(), if queue.len() < 8 => match message {
                Some(Ok(text @ Message::Text(_))) => queue.push_back(text),
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => (),
                // Finish an in-flight commit even if its caller disconnected.
                _ => break request.await,
            },
            _ = tokio::time::sleep(Duration::from_secs(15)) => {
                let ping = socket.send(Message::Ping(Default::default()));
                if !matches!(timeout(Duration::from_secs(5), ping).await, Ok(Ok(()))) {
                    break request.await;
                }
            }
        }
    };
    Ok(frame(match result {
        Ok(answer) => Channel::Panel.reply(id, method, answer),
        Err(_) => Channel::Panel.internal_error(id),
    }))
}

async fn session(mut socket: WebSocket, host: Arc<Service>, access: Arc<Access>) -> Result<()> {
    let hello: Value = match timeout(Duration::from_secs(10), socket.recv()).await? {
        Some(Ok(Message::Text(text))) => serde_json::from_str(&text)?,
        _ => return Ok(()),
    };
    let hello = &hello["hello"];
    let token = hello["token"].as_str().unwrap_or_default();
    if hello["protocol"] != PROTOCOL {
        return send(
            &mut socket,
            json!({"reject":{"reason":"protocolMismatch"}}).to_string(),
        )
        .await;
    }
    let Some((actor, revoked)) = access.authenticate(token) else {
        return send(
            &mut socket,
            json!({"reject":{"reason":"badToken"}}).to_string(),
        )
        .await;
    };
    tokio::pin!(revoked);
    let mut updates = host.updates();
    let mut queue = VecDeque::new();
    let mut traffic = None::<broadcast::Receiver<Value>>;
    let config = json!({"owner":actor.is_owner(),"service":updates.borrow_and_update().clone(), "themeProps":{}});
    send(
        &mut socket,
        json!({"welcome":{"protocol":PROTOCOL,"config":config}}).to_string(),
    )
    .await?;
    loop {
        let reply = tokio::select! {
            biased;
            _=&mut revoked=>break,
            result=updates.changed()=>{
                result?;
                let data=updates.borrow_and_update().clone();
                frame(Channel::Panel.event("service", data))
            }
            sample=async {traffic.as_mut().unwrap().recv().await}, if traffic.is_some()=>match sample {Ok(message)=>frame(Channel::Panel.event("traffic", message)), Err(_)=>continue},
            message=async {
                match queue.pop_front() {
                    Some(message) => Some(Ok(message)),
                    None => socket.recv().await,
                }
            }=>{
                let text=match message {
                    Some(Ok(Message::Text(text)))=>text,
                    Some(Ok(Message::Ping(_) | Message::Pong(_)))=>continue,
                    _=>break,
                };
                let request:Value=serde_json::from_str(&text)?;
                ensure!(request["c"]=="core","unknown channel");
                let call=&request["p"];
                if let Some(watch)=call["watchTraffic"].as_bool() {
                    traffic=watch.then(||host.traffic());
                    continue;
                }
                {
                    let reply = answer(&mut socket, host.clone(), access.clone(), actor.clone(), &mut queue, call);
                    tokio::pin!(reply);
                    tokio::select!{
                        biased;
                        _=&mut revoked=>break,
                        result=&mut reply=>result?,
                    }
                }
            }
        };
        send(&mut socket, reply).await?;
    }
    Ok(())
}
