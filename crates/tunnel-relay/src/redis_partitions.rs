//! Several independent catalog partitions on a single stock process.
//! A listener, never a request header or a tenant claim, chooses the
//! authority. Each file is still usable by every one-partition operator CLI.

use std::{
    collections::BTreeSet,
    error::Error,
    ffi::{OsStr, OsString},
    fmt, fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

use futures_util::{StreamExt, future::join_all, stream::FuturesUnordered};
use tunnel_relay::{ServeConfig, ServeFile};

use super::{
    ServeInterrupted, ServePhase, Serving, StopSignal, StopSignals, boxed,
    drain_unless_interrupted, handoff_to_main, start_serving_file, startup,
};

const MAX_PARTITIONS: usize = 16;
const USAGE: &str = "provide --config PATH once per Redis Cluster partition (2 to 16)";

fn paths(args: &[OsString]) -> Result<Vec<&Path>, &'static str> {
    let (pairs, remainder) = args.as_chunks::<2>();
    if !remainder.is_empty() || !(2..=MAX_PARTITIONS).contains(&pairs.len()) {
        return Err(USAGE);
    }
    pairs
        .iter()
        .map(|[flag, path]| {
            if flag != OsStr::new("--config") || path.is_empty() || path == "--config" {
                return Err(USAGE);
            }
            Ok(Path::new(path))
        })
        .collect()
}

struct Profile {
    path: PathBuf,
    file: ServeFile,
    slot: u16,
}

/// The partition command keeps the startup result while it drains any
/// profiles that already started. Store only Send state across that await,
/// but retain the typed stop error so the CLI still exits with 130.
#[derive(Debug)]
enum PartitionServeError {
    Interrupted(ServeInterrupted),
    Message(String),
}

impl fmt::Display for PartitionServeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Interrupted(error) => fmt::Display::fmt(error, formatter),
            Self::Message(message) => formatter.write_str(message),
        }
    }
}

impl Error for PartitionServeError {}

fn partition_serve_error(error: Box<dyn Error>) -> PartitionServeError {
    match error.downcast::<ServeInterrupted>() {
        Ok(error) => PartitionServeError::Interrupted(*error),
        Err(error) => PartitionServeError::Message(error.to_string()),
    }
}

// Validate all files before the first credential read or bind. Retain each
// parsed document so startup sees exactly the choices validated as a group.
fn read_profiles(args: &[OsString]) -> Result<Vec<Profile>, Box<dyn Error>> {
    let mut profiles: Vec<Profile> = Vec::new();
    let mut slots = BTreeSet::new();
    let mut listeners = Vec::new();
    for path in paths(args)? {
        let file = ServeFile::parse(&fs::read_to_string(path)?)?;
        let config = &file.config;
        let cluster = config
            .redis_cluster
            .as_ref()
            .ok_or("repeated --config requires [redis_cluster] in every serving document")?;
        if config.embedded.is_some() || config.cluster.is_some() {
            return Err("a partition group requires single-node serving profiles".into());
        }
        #[cfg(feature = "public")]
        if config.public.is_some() {
            return Err("[public] must run separately from a partition group".into());
        }
        if let Some(first) = profiles.first() {
            same_catalog(&first.file.config, config)?;
        }
        let slot = cluster.slot(&config.redis_namespace);
        if !slots.insert(slot) {
            return Err(
                "a partition group requires distinct partition names and Redis slots".into(),
            );
        }
        if let Some(proxy) = &config.proxy_terminated {
            reserve(&mut listeners, proxy.bind)?;
        } else {
            reserve(&mut listeners, config.consumer_bind)?;
            reserve(&mut listeners, config.device_bind)?;
            if let Some(metrics) = config.metrics_bind {
                reserve(&mut listeners, metrics)?;
            }
        }
        profiles.push(Profile {
            path: path.to_owned(),
            file,
            slot,
        });
    }
    Ok(profiles)
}

fn same_catalog(a: &ServeConfig, b: &ServeConfig) -> Result<(), &'static str> {
    // Never open a secret file during check-serve-config. Compare sources
    // without printing either URL, which can include ACL credentials.
    if a.redis_namespace != b.redis_namespace
        || a.redis_url != b.redis_url
        || a.redis_url_path != b.redis_url_path
    {
        return Err(
            "a partition group requires one Redis namespace and configuration endpoint source",
        );
    }
    Ok(())
}

fn reserve(listeners: &mut Vec<SocketAddr>, bind: SocketAddr) -> Result<(), &'static str> {
    if bind.port() != 0
        && listeners.iter().any(|other| {
            bind.port() == other.port()
                && (bind.ip() == other.ip()
                    || bind.ip().is_unspecified()
                    || other.ip().is_unspecified())
        })
    {
        return Err("a partition group needs separate listener addresses");
    }
    listeners.push(bind);
    Ok(())
}

pub(super) fn check(args: &[OsString]) -> Result<(), Box<dyn Error>> {
    let profiles = read_profiles(args)?;
    for (index, profile) in profiles.iter().enumerate() {
        println!("Redis Cluster profile {} slot={}", index + 1, profile.slot);
    }
    println!(
        "Validated {} independent Redis Cluster partitions. No socket, Redis connection or credential read.",
        profiles.len()
    );
    Ok(())
}

// Join every drain even if an earlier one failed. RunningRelay::shutdown
// closes its listeners and bounds its actor, owner cleanup and task joins.
async fn shutdown(all: Vec<Serving>) -> Result<(), startup::StartupError> {
    let results = join_all(all.into_iter().map(|serving| async move {
        match serving {
            Serving::Single {
                running,
                continuity,
                mut proxy_ingress,
                #[cfg(feature = "public")]
                public,
            } => {
                if let Some(task) = continuity {
                    task.stop();
                }
                let stopped = match &mut proxy_ingress {
                    Some(listener) => listener.stop_accepting().await,
                    None => Ok(()),
                };
                #[cfg(feature = "public")]
                if let Some(service) = public {
                    service.shutdown().await;
                }
                let drained = running
                    .shutdown()
                    .await
                    .map_err(|error| Box::new(error) as startup::StartupError);
                let joined = match proxy_ingress {
                    Some(listener) => listener.finish().await,
                    None => Ok(()),
                };
                stopped.and(drained).and(joined)
            }
            // read_profiles rejects private peer membership for a group.
            Serving::Cluster(_) => Err("unexpected peer cluster in partition group".into()),
        }
    }))
    .await;
    results.into_iter().collect()
}

pub(super) async fn serve(
    args: &[OsString],
    handoff: Option<&AtomicBool>,
) -> Result<(), Box<dyn Error>> {
    let mut stop = StopSignals::install()?;
    eprintln!("{} starting", tunnel_relay::build_identity::line());
    let profiles = read_profiles(args)?;
    let mut running = Vec::with_capacity(profiles.len());
    let mut failures = FuturesUnordered::new();
    let mut first = StopSignal::Terminate;
    let result = async {
        for profile in profiles {
            let started = tokio::select! {
                result = start_serving_file(&profile.path, &profile.file) => result?,
                signal = stop.recv() => {
                    first = signal?;
                    return Err(Box::new(ServeInterrupted {
                        signal: first, phase: ServePhase::PartitionStartup
                    }) as Box<dyn Error>);
                }
                _ = failures.next(), if !failures.is_empty() => {
                    return Err("a serving partition stopped during startup".into());
                }
            };
            if let Serving::Single {
                running: relay,
                proxy_ingress,
                ..
            } = &started
            {
                failures.push(relay.shutdown_requested());
                if let Some(listener) = proxy_ingress {
                    failures.push(listener.ended.clone().cancelled_owned());
                }
            }
            running.push(started);
        }
        eprintln!(
            "tunnel-relay serving {} Redis Cluster partitions",
            running.len()
        );
        handoff_to_main(handoff).await;
        tokio::select! {
            signal = stop.recv() => first = signal?,
            _ = failures.next() => return Err("a serving partition stopped unexpectedly".into()),
        }
        Ok(())
    }
    .await
    .map_err(partition_serve_error);
    drop(failures);
    let drained = drain_unless_interrupted(&mut stop, first, async {
        shutdown(running).await.map_err(boxed)
    })
    .await
    .map_err(partition_serve_error);
    match result.and(drained) {
        Ok(()) => Ok(()),
        Err(PartitionServeError::Interrupted(error)) => Err(Box::new(error)),
        Err(PartitionServeError::Message(message)) => Err(message.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partition_stop_error_keeps_its_interrupt_type_across_the_drain() {
        let converted = partition_serve_error(Box::new(ServeInterrupted {
            signal: StopSignal::Terminate,
            phase: ServePhase::PartitionStartup,
        }));
        assert!(matches!(
            converted,
            PartitionServeError::Interrupted(ServeInterrupted {
                signal: StopSignal::Terminate,
                phase: ServePhase::PartitionStartup,
            })
        ));
    }

    fn profile(partition: &str, index: u16) -> String {
        let base = include_str!("../../../examples/m1-relay.toml")
            .replace(":8443", &format!(":{}", 8443 + index))
            .replace(":9443", &format!(":{}", 9443 + index))
            .replace("m1-local", &format!("incarnation-{index}"))
            .replace(
                r#"redis_url = "rediss://redis.example.internal:6379/0""#,
                r#"redis_url_path = "/unused/redis.url""#,
            );
        format!(
            "{base}\n[redis_cluster]\npartition = \"{partition}\"\nallowed_hosts = [\"redis.example.internal\"]\n"
        )
    }

    #[test]
    fn repeated_configs_pin_separate_realms_before_credentials_or_listeners() {
        let dir = std::env::temp_dir().join(format!("partition-check-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let a = dir.join("east.toml");
        let b = dir.join("west.toml");
        let args = [
            "--config".into(),
            a.clone().into_os_string(),
            "--config".into(),
            b.clone().into_os_string(),
        ];
        fs::write(&a, profile("east", 0)).unwrap();
        let west = profile("west", 1);
        fs::write(&b, &west).unwrap();
        let profiles = read_profiles(&args).unwrap();
        assert_eq!(profiles.len(), 2);
        assert_ne!(profiles[0].slot, profiles[1].slot);
        for rejected in [
            profile("east", 1),
            profile("west", 0),
            west.replace("agent-tunnel-m1", "other"),
            west.replace("/unused/redis.url", "/another/redis.url"),
            west.replace(
                "redis_url_path = \"/unused/redis.url\"",
                "redis_url = \"rediss://redis.example.internal:6379/0\"",
            ),
            include_str!("../../../examples/m1-relay.toml").to_owned(),
        ] {
            fs::write(&b, rejected).unwrap();
            assert!(read_profiles(&args).is_err());
        }
        // Both tags hash to slot 6748 in the example namespace.
        fs::write(&a, profile("part-93", 0)).unwrap();
        fs::write(&b, profile("part-1300", 1)).unwrap();
        assert!(
            read_profiles(&args)
                .err()
                .unwrap()
                .to_string()
                .contains("Redis slots")
        );
        // A stock proxy origin opens just one HTTP listener. The two
        // unused direct TLS defaults must not collide across profiles.
        let proxy = |partition: &str, port: u16| {
            let base = include_str!("../../../examples/proxy-terminated-relay.toml")
                .replace(":8080", &format!(":{port}"));
            format!(
                "{base}\n[redis_cluster]\npartition = '{partition}'\nallowed_hosts = ['redis.example.internal']\n"
            )
        };
        fs::write(&a, proxy("east", 8080)).unwrap();
        fs::write(&b, proxy("west", 8081)).unwrap();
        assert_eq!(read_profiles(&args).unwrap().len(), 2);
        fs::write(&b, proxy("west", 8080)).unwrap();
        assert!(read_profiles(&args).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn config_pairs_are_explicit_and_bounded() {
        let args = |words: &[&str]| words.iter().map(OsString::from).collect::<Vec<_>>();
        let valid = args(&["--config", "a", "--config", "b"]);
        assert_eq!(paths(&valid).unwrap(), [Path::new("a"), Path::new("b")]);
        for bad in [
            args(&[]),
            args(&["--config", "a"]),
            args(&["--config", "a", "--config", ""]),
            args(&["--config", "a", "--foreign", "b"]),
            args(&["--config", "a", "--config", "b", "--flag"]),
            (0..MAX_PARTITIONS + 1)
                .flat_map(|_| args(&["--config", "a"]))
                .collect(),
        ] {
            assert!(paths(&bad).is_err());
        }
    }

    #[test]
    fn a_wildcard_cannot_hide_a_shared_listener() {
        let mut listeners = Vec::new();
        reserve(&mut listeners, "127.0.0.1:8443".parse().unwrap()).unwrap();
        assert!(reserve(&mut listeners, "0.0.0.0:8443".parse().unwrap()).is_err());
        assert!(reserve(&mut listeners, "127.0.0.1:8443".parse().unwrap()).is_err());
        reserve(&mut listeners, "127.0.0.2:8443".parse().unwrap()).unwrap();
    }
}
