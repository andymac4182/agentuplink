use std::error::Error;
#[cfg(feature = "http-observation")]
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use tokio::io::{AsyncBufReadExt, BufReader};
#[cfg(feature = "http-observation")]
use tunnel_exit_node::observation::{Measurement, Operation, Outcome, Recorder};
use tunnel_exit_node::{
    ClientExtensions, ConnectCancellation, ConnectConfig,
    supervisor::{self, Event, Observer, SupervisorIpcMode, SupervisorOptions, TokenStop},
};

#[derive(Default)]
struct Sessions(usize);
impl Observer for Sessions {
    fn event(&mut self, event: Event<'_>) {
        if let Event::Ready { .. } = event {
            self.0 += 1;
            if self.0 == 1 {
                println!("READY");
            }
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let config_path = std::env::args_os()
        .nth(1)
        .ok_or("usage: consumer-smoke-exit-cli <config.toml>")?;
    let options = SupervisorOptions::managed(
        ConnectConfig::load(config_path)?,
        SupervisorIpcMode::Disabled,
    );
    let cancellation = ConnectCancellation::new();
    let stop = TokenStop::new(cancellation.clone());
    let mut sessions = Sessions::default();
    #[cfg(feature = "http-observation")]
    let exchanged = Arc::new(AtomicBool::new(false));
    let extensions = ClientExtensions::default();
    #[cfg(feature = "http-observation")]
    let extensions = {
        let observed = Arc::clone(&exchanged);
        extensions.with_http_measurements(Recorder(move |sample| {
            if matches!(
                sample,
                Measurement::Event(Operation::Http, Outcome::Success, _, bytes) if bytes > 0
            ) {
                observed.store(true, Ordering::Relaxed);
            }
        }))
    };
    {
        let run = supervisor::run_managed(
            options,
            extensions,
            stop,
            std::time::Duration::from_secs(10),
            &mut sessions,
        );
        tokio::pin!(run);
        let mut input = BufReader::new(tokio::io::stdin());
        let mut line = String::new();
        tokio::select! {
            result = &mut run => {
                result?;
                return Err("supervisor exited before stop".into());
            }
            result = input.read_line(&mut line) => {
                result?;
                if line.trim() != "stop" {
                    return Err("missing stop command".into());
                }
            }
        }
        cancellation.cancel();
        run.await?;
    }
    #[cfg(feature = "http-observation")]
    if !exchanged.load(Ordering::Relaxed) {
        return Err("no successful exit HTTP measurement".into());
    }
    if sessions.0 < 2 {
        return Err("no supervised reconnection".into());
    }
    Ok(())
}
