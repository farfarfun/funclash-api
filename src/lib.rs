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
#[cfg(target_os = "android")]
pub use funclash_service::OpenTunnel;
use funclash_service::Service;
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

const PROTOCOL: u8 = 2;

fn frame(payload: Value) -> String {
    json!({"c":"core", "p":payload}).to_string()
}

fn token(root: &Path) -> Result<String> {
    let path = root.join("panel.token");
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
    ensure!(token.len() >= 32, "invalid panel.token");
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
        port,
        None,
        #[cfg(target_os = "android")]
        None,
    )
    .await
}

type Ready = tokio::sync::oneshot::Sender<String>;

pub async fn managed(
    root: PathBuf,
    web: Option<PathBuf>,
    port: u16,
    ready: Ready,
    #[cfg(target_os = "android")] tunnel: OpenTunnel,
) -> Result<()> {
    run(
        root,
        web,
        ([127, 0, 0, 1], 0).into(),
        port,
        Some(ready),
        #[cfg(target_os = "android")]
        Some(tunnel),
    )
    .await
}

async fn run(
    root: PathBuf,
    web: Option<PathBuf>,
    listen: SocketAddr,
    port: u16,
    ready: Option<Ready>,
    #[cfg(target_os = "android")] tunnel: Option<OpenTunnel>,
) -> Result<()> {
    let mut directory = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut directory, 0o700);
    directory.recursive(true).create(&root)?;
    let root = root.canonicalize()?;
    let mut app = Router::new().route("/bridge", get(upgrade));
    if let Some(web) = web {
        let web = web.canonicalize().context("missing web directory")?;
        ensure!(web.join("index.html").is_file(), "missing web/index.html");
        ensure!(
            !root.starts_with(&web),
            "data must be outside web directory"
        );
        app = app.fallback_service(ServeDir::new(web));
    }
    let lock = fs::File::options()
        .create(true)
        .write(true)
        .truncate(false)
        .open(root.join(".service.lock"))?;
    lock.try_lock().context("data directory is in use")?;
    let secret = if ready.is_some() && cfg!(target_os = "android") {
        URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
    } else {
        token(&root)?
    };
    let listener = tokio::net::TcpListener::bind(listen).await?;
    let host = Service::open(
        root.clone(),
        port,
        #[cfg(target_os = "android")]
        tunnel,
    )
    .await?;
    if let Some(sender) = ready {
        let addr = listener.local_addr()?;
        ensure!(
            sender
                .send(format!("http://{addr}/#token={secret}"))
                .is_ok(),
            "host closed"
        );
    } else {
        eprintln!(
            "Panel http://{listen}/  Token file {}",
            root.join("panel.token").display()
        );
    }
    let app = app.with_state((host.clone(), secret));
    tokio::select! {
        result=axum::serve(listener,app).into_future()=> result?,
        _=host.sample()=>{},
        _=host.refresh()=>{},
        _=host.sync_subscriptions()=>{},
    }
    Ok(())
}

async fn upgrade(
    State((host, secret)): State<(Arc<Service>, String)>,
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
            let _ = session(socket, host, &secret).await;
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
    host: &Service,
    queue: &mut VecDeque<Message>,
    call: &Value,
) -> Result<String> {
    let id = call["id"].as_str().context("missing id")?;
    let method = call["method"].as_str().context("missing method")?;
    let request = host.call(method, &call["arguments"]);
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
    Ok(match result {
        Ok(value) => frame(json!({"id":id,"result":value})),
        Err(_) => frame(
            json!({"id":id,"error":{"code":"core_error","message":format!("{method} failed")}}),
        ),
    })
}

async fn session(mut socket: WebSocket, host: Arc<Service>, secret: &str) -> Result<()> {
    let hello: Value = match timeout(Duration::from_secs(10), socket.recv()).await? {
        Some(Ok(Message::Text(text))) => serde_json::from_str(&text)?,
        _ => return Ok(()),
    };
    let hello = &hello["hello"];
    let token = hello["token"].as_str().unwrap_or_default();
    let reject = if hello["protocol"] != PROTOCOL {
        Some("protocolMismatch")
    } else if !bool::from(secret.as_bytes().ct_eq(token.as_bytes())) {
        Some("badToken")
    } else {
        None
    };
    if let Some(reason) = reject {
        return send(&mut socket, json!({"reject":{"reason":reason}}).to_string()).await;
    }
    let mut updates = host.updates();
    let mut queue = VecDeque::new();
    let mut traffic = None::<broadcast::Receiver<Value>>;
    let config = json!({"service":updates.borrow_and_update().clone(), "themeProps":{}});
    send(
        &mut socket,
        json!({"welcome":{"protocol":PROTOCOL,"config":config}}).to_string(),
    )
    .await?;
    loop {
        let reply = tokio::select! {
            result=updates.changed()=>{
                result?;
                let data=updates.borrow_and_update().clone();
                frame(json!({"service":data}))
            }
            sample=async {traffic.as_mut().unwrap().recv().await}, if traffic.is_some()=>match sample {Ok(message)=>frame(json!({"traffic":message})), Err(_)=>continue},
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
                answer(&mut socket, &host, &mut queue, call).await?
            }
        };
        send(&mut socket, reply).await?;
    }
    Ok(())
}
