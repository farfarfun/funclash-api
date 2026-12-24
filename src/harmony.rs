use super::*;
mod settings;

#[unsafe(no_mangle)]
unsafe extern "C" fn funclash_settings(
    root: *const c_char,
    api: i32,
    request: *const c_char,
    out: *mut u8,
    capacity: usize,
) -> bool {
    if root.is_null() || request.is_null() || out.is_null() {
        return false;
    }
    let Ok(path) = unsafe { CStr::from_ptr(root) }.to_str() else {
        return false;
    };
    let Ok(args) = serde_json::from_slice(unsafe { CStr::from_ptr(request) }.to_bytes()) else {
        return false;
    };
    let response = settings::command(Path::new(path), api, args).unwrap_or_else(|error| {
        let message = error.to_string();
        let code = match message.as_str() {
            "invalid_vpn_address" | "vpn_fake_overlap" | "vpn_route_overlap"
            | "invalid_port" | "invalid_mtu" | "invalid_network" | "invalid_bundle"
            | "too_many_apps" | "empty_allow" | "port_in_use" | "no_port" => message.as_str(),
            _ => "settings_error",
        };
        json!({"error":code})
    });
    let text = response.to_string();
    if text.len() >= capacity {
        return false;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(text.as_ptr(), out, text.len());
        *out.add(text.len()) = 0;
    }
    true
}

use std::os::fd::BorrowedFd;
use std::{ffi::CStr, os::raw::c_char, sync::Mutex, thread};
use tokio::sync::oneshot;

struct Host {
    link: String,
    stop: oneshot::Sender<()>,
    worker: thread::JoinHandle<()>,
}

static HOST: Mutex<Option<Host>> = Mutex::new(None);

#[unsafe(no_mangle)]
extern "C" fn funclash_network_changed() {
    // Only the currently running VPN may receive this event.
    NETWORK_CHANGED.notify_waiters();
}

impl Host {
    fn start(
        root: PathBuf,
        key: [u8; 32],
        network: Network,
        tunnel: Option<OpenTunnel>,
    ) -> Result<Self> {
        let (stop, stopped) = oneshot::channel();
        let (ready, address) = oneshot::channel();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let worker = thread::Builder::new().spawn(move || {
            runtime.block_on(async {
                tokio::select! {
                    _ = run(root, None, ([127,0,0,1],0).into(), network, Some(ready), Some(key), tunnel) => (),
                    _ = stopped => (),
                }
            });
        })?;
        let mut host = Self { stop, worker, link: String::new() };
        match address.blocking_recv() {
            Ok((link, _)) => {
                host.link = link;
                Ok(host)
            }
            Err(error) => {
                host.shutdown();
                Err(error.into())
            }
        }
    }

    fn shutdown(self) {
        let _ = self.stop.send(());
        let _ = self.worker.join();
    }
}

// Called off the UI thread with a NUL-terminated sandbox path, 32 key bytes and a 128-byte output.
#[unsafe(no_mangle)]
unsafe extern "C" fn funclash_open(
    root: *const c_char,
    key: *const [u8; 32],
    fd: i32,
    settings: *const c_char,
    out: *mut [u8; 128],
) -> bool {
    if root.is_null() || key.is_null() || out.is_null() {
        return false;
    }
    let Ok(path) = unsafe { CStr::from_ptr(root) }.to_str() else {
        return false;
    };
    if settings.is_null() {
        return false;
    }
    let Ok(network) =
        serde_json::from_slice::<Network>(unsafe { CStr::from_ptr(settings) }.to_bytes())
    else {
        return false;
    };
    if network.validate().is_err() {
        return false;
    }
    let Ok(mut slot) = HOST.lock() else {
        return false;
    };
    if slot.as_ref().is_some_and(|h| !h.worker.is_finished()) {
        return false;
    }
    slot.take();
    let tunnel: Option<OpenTunnel> = match fd {
        -1 => None,
        3.. => {
            let Ok(owned) = unsafe { BorrowedFd::borrow_raw(fd) }.try_clone_to_owned() else {
                return false;
            };
            Some(Arc::new(move |_| Ok(owned.try_clone()?)))
        }
        _ => return false,
    };
    let Ok(host) = Host::start(path.into(), unsafe { *key }, network, tunnel) else {
        return false;
    };
    let link = &host.link;
    if link.len() >= 128 {
        host.shutdown();
        return false;
    }
    let buffer = unsafe { &mut *out };
    buffer[..link.len()].copy_from_slice(link.as_bytes());
    buffer[link.len()] = 0;
    *slot = Some(host);
    true
}

#[unsafe(no_mangle)]
unsafe extern "C" fn funclash_close(link: *const c_char) {
    if link.is_null() {
        return;
    }
    let owner = unsafe { CStr::from_ptr(link) }.to_bytes();
    if let Ok(mut slot) = HOST.lock()
        && slot.as_ref().is_some_and(|host| host.link.as_bytes() == owner)
        && let Some(host) = slot.take()
    {
        host.shutdown();
    }
}

#[unsafe(no_mangle)]
extern "C" fn funclash_alive() -> bool {
    HOST.lock()
        .is_ok_and(|slot| slot.as_ref().is_some_and(|h| !h.worker.is_finished()))
}

#[unsafe(no_mangle)]
unsafe extern "C" fn funclash_vpn_panel(root: *const c_char, out: *mut [u8; 128]) -> bool {
    use std::{io::Read, os::unix::net::UnixStream};
    if root.is_null() || out.is_null() {
        return false;
    }
    let Ok(path) = unsafe { CStr::from_ptr(root) }.to_str() else {
        return false;
    };
    let Ok(socket) = UnixStream::connect(Path::new(path).join(".vpn.sock")) else {
        return false;
    };
    let mut data = Vec::new();
    if socket
        .set_read_timeout(Some(Duration::from_secs(1)))
        .is_err()
        || socket.take(128).read_to_end(&mut data).is_err()
        || data.is_empty()
        || data.len() >= 128
    {
        return false;
    }
    let buffer = unsafe { &mut *out };
    buffer[..data.len()].copy_from_slice(&data);
    buffer[data.len()] = 0;
    true
}

#[test]
fn local_panel_rotates_credentials_and_releases_directory() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = std::ffi::CString::new(dir.path().as_os_str().as_encoded_bytes())?;
    let config = std::ffi::CString::new(serde_json::to_string(&Network::default())?)?;
    let open = || {
        let mut out = [0; 128];
        unsafe { funclash_open(root.as_ptr(), &[7; 32], -1, config.as_ptr(), &mut out) }
            .then(|| CStr::from_bytes_until_nul(&out).unwrap().to_owned())
    };
    let first = open().context("start")?;
    assert!(first.to_bytes().starts_with(b"http://127.0.0.1:"));
    assert!(open().is_none());
    unsafe { funclash_close(first.as_ptr()) };
    let second = open().context("restart")?;
    unsafe { funclash_close(first.as_ptr()) };
    assert!(funclash_alive());
    unsafe { funclash_close(second.as_ptr()) };
    assert!(!funclash_alive());
    assert_ne!(
        first.to_str()?.split_once('#').unwrap().1,
        second.to_str()?.split_once('#').unwrap().1
    );
    assert!(!dir.path().join("owner.token").exists());
    Ok(())
}

#[tokio::test]
async fn handover_does_not_reach_a_later_session() {
    let current = NETWORK_CHANGED.notified();
    funclash_network_changed();
    timeout(Duration::from_secs(1), current).await.unwrap();
    assert!(
        timeout(Duration::from_millis(20), NETWORK_CHANGED.notified())
            .await
            .is_err()
    );
}
