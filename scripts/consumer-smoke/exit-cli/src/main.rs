use std::error::Error;
use tokio::io::{AsyncBufReadExt, BufReader};
use tunnel_exit_node::{
    ClientExtensions, ConnectCancellation, ConnectConfig,
    supervisor::{
        self, Event, Observer, OfflineStop, Resilience, SupervisorIpcMode, SupervisorOptions,
        TokenStop,
    },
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
    let options = SupervisorOptions {
        config: ConnectConfig::load(config_path)?,
        reconnect: true,
        cua_opt_in: false,
        ipc: SupervisorIpcMode::Disabled,
        offline_stop: OfflineStop::Ordered,
        owner_busy_startup_grace: true,
        resilience: Resilience::Published,
        reconnect_now: Default::default(),
    };
    let cancellation = ConnectCancellation::new();
    let mut stop = TokenStop::new(cancellation.clone());
    let mut sessions = Sessions::default();
    {
        let run = supervisor::run_with_extensions(
            options,
            ClientExtensions::default(),
            &mut stop,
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
    if sessions.0 < 2 {
        return Err("no supervised reconnection".into());
    }
    Ok(())
}
