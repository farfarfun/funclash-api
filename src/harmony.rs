use super::*;
use std::{ffi::CStr, os::raw::c_char, sync::Mutex, thread};
use tokio::sync::oneshot;

struct Host {
    stop: oneshot::Sender<()>,
    worker: thread::JoinHandle<()>,
}

static HOST: Mutex<Option<Host>> = Mutex::new(None);

impl Host {
    fn start(root: PathBuf, key: [u8; 32]) -> Result<(Self, String)> {
        let (stop, stopped) = oneshot::channel();
        let (ready, address) = oneshot::channel();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let worker = thread::Builder::new().spawn(move || {
            runtime.block_on(async {
                tokio::select! {
                    _ = managed(root, None, 7890, ready, Some(key)) => (),
                    _ = stopped => (),
                }
            });
        })?;
        let host = Self { stop, worker };
        match address.blocking_recv() {
            Ok((link, _)) => Ok((host, link)),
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
    out: *mut [u8; 128],
) -> bool {
    if root.is_null() || key.is_null() || out.is_null() {
        return false;
    }
    let Ok(path) = unsafe { CStr::from_ptr(root) }.to_str() else {
        return false;
    };
    let Ok(mut slot) = HOST.lock() else {
        return false;
    };
    if slot.as_ref().is_some_and(|h| !h.worker.is_finished()) {
        return false;
    }
    slot.take();
    let Ok((host, link)) = Host::start(path.into(), unsafe { *key }) else {
        return false;
    };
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
extern "C" fn funclash_close() {
    if let Ok(mut slot) = HOST.lock()
        && let Some(host) = slot.take()
    {
        host.shutdown();
    }
}

#[test]
fn local_panel_rotates_credentials_and_releases_directory() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = std::ffi::CString::new(dir.path().as_os_str().as_encoded_bytes())?;
    let open = || {
        let mut out = [0; 128];
        unsafe { funclash_open(root.as_ptr(), &[7; 32], &mut out) }
            .then(|| CStr::from_bytes_until_nul(&out).unwrap().to_owned())
    };
    let first = open().context("start")?;
    assert!(first.to_bytes().starts_with(b"http://127.0.0.1:"));
    assert!(open().is_none());
    funclash_close();
    funclash_close();
    let second = open().context("restart")?;
    funclash_close();
    assert_ne!(
        first.to_str()?.split_once('#').unwrap().1,
        second.to_str()?.split_once('#').unwrap().1
    );
    assert!(!dir.path().join("owner.token").exists());
    Ok(())
}
