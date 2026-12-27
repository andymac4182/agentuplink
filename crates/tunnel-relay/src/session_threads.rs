//! Threads of their own for the task that owns every session and for Redis
//! (M6-C926).
//!
//! That task needs less than 0.1 ms for a device that joins. On the shared
//! workers it waited its turn behind thousands of handshakes, each of which
//! holds a worker for a millisecond, so in a rush a device heard four seconds
//! late that it was admitted and gave up at ten. Devices that were there
//! already waited as long for their calls.

use std::{io, sync::OnceLock};

use tokio::runtime::{Builder, Handle, Runtime};

/// One for the owner of the sessions and one for Redis: neither uses a whole
/// core before the shared workers are full.
const THREADS: usize = 2;

/// The process's one such runtime. It is never dropped, because a runtime
/// can't be dropped inside another.
///
/// # Errors
/// When the system starts no more threads.
pub fn handle() -> io::Result<Handle> {
    watch("main", &Handle::current());
    static RUNTIME: OnceLock<Runtime> = OnceLock::new();
    if let Some(runtime) = RUNTIME.get() {
        return Ok(runtime.handle().clone());
    }
    let runtime = Builder::new_multi_thread()
        .worker_threads(THREADS)
        .thread_name("relay-sessions")
        .enable_all()
        .build()?;
    // Another caller may have been first; its runtime counts then.
    if let Err(late) = RUNTIME.set(runtime) {
        late.shutdown_background();
    }
    watch("sessions", RUNTIME.get().expect("just set").handle());
    Ok(RUNTIME.get().expect("just set").handle().clone())
}

fn watch(name: &'static str, on: &Handle) {
    let handle = on.clone();
    on.spawn(async move {
        let mut seen = Vec::new();
        let started = std::time::Instant::now();
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            let asked = std::time::Instant::now();
            let _ = handle.spawn(async {}).await;
            seen.push(asked.elapsed());
            if seen.len() >= 5 {
                seen.sort();
                eprintln!(
                    "QUEUE {name} {:.1} s median {:?} worst {:?} waiting {} alive {}",
                    started.elapsed().as_secs_f32(),
                    seen[seen.len() / 2],
                    seen[seen.len() - 1],
                    handle.metrics().global_queue_depth(),
                    handle.metrics().num_alive_tasks()
                );
                seen.clear();
            }
        }
    });
}
