//! [`tunnel_sealed_app`] behind three C functions, for the phone apps, whose
//! own code is Swift and Kotlin (`include/sealed_app.h`).
//!
//! Text goes in and out as JSON, so the functions stay the same whatever is
//! asked for, and nothing but texts and one handle crosses the border.  All of
//! the workspace's `unsafe` for phones is in this file.

use std::{
    ffi::{CStr, CString, c_char, c_void},
    thread::JoinHandle,
};

use tokio::sync::mpsc;
use tunnel_sealed_app::{Answer, App, Call, Config, Failure};

type Done = extern "C" fn(context: *mut c_void, answer: *const c_char);

/// Who asked, to be told once.
struct Reply {
    context: *mut c_void,
    done: Done,
}

// SAFETY: the header asks for a context that may be used on another thread,
// and it is handed back without being looked at.
unsafe impl Send for Reply {}

impl Reply {
    fn send(self, answer: &Answer) {
        let text = serde_json::to_vec(answer).unwrap_or_default();
        // JSON escapes a zero byte.
        let text = CString::new(text).unwrap_or_default();
        (self.done)(self.context, text.as_ptr());
    }
}

pub struct SealedApp {
    calls: mpsc::UnboundedSender<(Call, Reply)>,
    thread: JoinHandle<()>,
}

/// # Safety
/// `text` is null or a text that ends in a zero byte.
unsafe fn read(text: *const c_char) -> Option<Vec<u8>> {
    if text.is_null() {
        return None;
    }
    // SAFETY: not null, and the caller vouches for the rest.
    Some(unsafe { CStr::from_ptr(text) }.to_bytes().to_vec())
}

/// # Safety
/// `config` is null or a text that ends in a zero byte.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sealed_app_start(config: *const c_char) -> *mut SealedApp {
    // SAFETY: as this function's caller vouches.
    let config = unsafe { read(config) };
    start(config).map_or(std::ptr::null_mut(), |app| Box::into_raw(Box::new(app)))
}

fn start(config: Option<Vec<u8>>) -> Option<SealedApp> {
    let config: Config = match config {
        Some(config) => serde_json::from_slice(&config).ok()?,
        None => Config::default(),
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .ok()?;
    let app = {
        let _entered = runtime.enter();
        App::start(&config).ok()?
    };
    let (calls, mut asked) = mpsc::unbounded_channel::<(Call, Reply)>();
    // One thread is enough for what a phone's network carries, and it sleeps
    // while nothing moves.
    let run = move || {
        runtime.block_on(async move {
            let mut answering = tokio::task::JoinSet::new();
            while let Some((call, reply)) = asked.recv().await {
                // In turn: `away` must not overtake what came before it.
                let answer = app.ask(call).await;
                answering.spawn(async move { reply.send(&answer.await) });
                while answering.try_join_next().is_some() {}
            }
            drop(app);
            answering.join_all().await;
        });
    };
    let thread = std::thread::Builder::new()
        .name("sealed-app".into())
        .spawn(run)
        .ok()?;
    Some(SealedApp { calls, thread })
}

/// # Safety
/// `app` is what [`sealed_app_start`] gave and was not stopped, `call` ends in
/// a zero byte, and `context` may be used on another thread until `done` was
/// called.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sealed_app_call(
    app: *const SealedApp,
    call: *const c_char,
    context: *mut c_void,
    done: Done,
) {
    let reply = Reply { context, done };
    let failed = |detail: &str| Answer::Failed {
        failure: Failure::Unreachable,
        detail: detail.to_owned(),
    };
    // SAFETY: as this function's caller vouches.
    let (app, call) = unsafe { (app.as_ref(), read(call)) };
    let call = call.and_then(|call| serde_json::from_slice(&call).ok());
    match (app, call) {
        (Some(app), Some(call)) => {
            if let Err(unsent) = app.calls.send((call, reply)) {
                unsent.0.1.send(&failed("the app ends"));
            }
        }
        // Not what is wrong with it: a call holds secrets.
        _ => reply.send(&failed("this call cannot be read")),
    }
}

/// # Safety
/// `app` is null or what [`sealed_app_start`] gave, and nothing uses it any
/// more.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sealed_app_stop(app: *mut SealedApp) {
    if app.is_null() {
        return;
    }
    // SAFETY: it came from `Box::into_raw`, and the caller gives it up.
    let app = *unsafe { Box::from_raw(app) };
    drop(app.calls);
    let _ = app.thread.join();
}
