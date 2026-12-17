#![cfg(target_os = "android")]

use anyhow::{Result, ensure};
use jni::{
    JNIEnv,
    objects::{JByteArray, JObject, JString, JValue},
};
use std::{
    os::fd::{FromRawFd, OwnedFd},
    sync::{Arc, Mutex},
};
use tokio::sync::oneshot;

static STOP: Mutex<Option<oneshot::Sender<()>>> = Mutex::new(None);

fn run(env: &mut JNIEnv, host: JObject, root: JString, key: JByteArray) -> Result<()> {
    let key = env
        .convert_byte_array(key)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid key"))?;
    let path: String = env.get_string(&root)?.into();
    let vm = env.get_java_vm()?;
    let service = env.new_global_ref(&host)?;
    let tunnel: funclash_api::OpenTunnel = Arc::new(move |engine| {
        let settings = engine
            .mobile_tun()
            .ok_or_else(|| anyhow::anyhow!("missing tunnel"))?;
        let mut thread = vm.attach_current_thread()?;
        let arg = thread.new_string(serde_json::to_string(&settings)?)?;
        let fd = thread
            .call_method(
                &service,
                "establishTunnel",
                "(Ljava/lang/String;)I",
                &[JValue::Object(&arg)],
            )?
            .i()?;
        ensure!(fd >= 0, "VPN unavailable");
        // Kotlin detaches the descriptor and transfers sole ownership to this call.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    });
    let runtime = tokio::runtime::Runtime::new()?;
    let (stop, mut closed) = oneshot::channel();
    {
        let mut owner = STOP.lock().unwrap();
        ensure!(owner.is_none(), "host already started");
        *owner = Some(stop);
    }
    let result = runtime.block_on(async {
        let (ready, rx) = oneshot::channel();
        let api = funclash_api::managed(path.into(), None, 7890, ready, Some(key), tunnel);
        tokio::pin!(api);
        let link = tokio::select! {
           result=&mut api=>return result,
           link=rx=>link?,
           _=&mut closed=>return Ok(()),
        };
        let arg = env.new_string(link.0)?;
        env.call_method(
            &host,
            "onReady",
            "(Ljava/lang/String;)V",
            &[JValue::Object(&arg)],
        )?;
        tokio::select! { result=&mut api=>result, _=closed=>Ok(()) }
    });
    STOP.lock().unwrap().take();
    result
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_farfarfun_funclash_LocalVpn_runHost(
    mut env: JNIEnv,
    host: JObject,
    root: JString,
    key: JByteArray,
) {
    let _ = run(&mut env, host, root, key);
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_farfarfun_funclash_LocalVpn_stopHost(_env: JNIEnv, _host: JObject) {
    if let Some(stop) = STOP.lock().unwrap().take() {
        let _ = stop.send(());
    }
}
