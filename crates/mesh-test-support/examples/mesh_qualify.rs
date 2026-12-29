use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use mesh_test_support::qualification::{
    Counts, FixtureState, Load, RunMetadata, Scenario, ScenarioContext, ScenarioDescriptor,
    Verdict, run_scenario,
};

const FAST_OPERATIONS: u64 = 4_096;

fn main() {
    let args = match Args::parse() {
        Ok(args) => args,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(2);
        }
    };
    let metadata = RunMetadata {
        seed: args.seed,
        revision: args.revision,
        toolchain: args.toolchain,
        features: args.features,
        environment: BTreeMap::from([
            ("os".to_owned(), std::env::consts::OS.to_owned()),
            ("arch".to_owned(), std::env::consts::ARCH.to_owned()),
            (
                "ci".to_owned(),
                std::env::var("CI").unwrap_or_else(|_| "false".to_owned()),
            ),
        ]),
    };
    let fixture_states = if args.loopback_available {
        vec![FixtureState::available("loopback_tcp")]
    } else {
        vec![FixtureState::unavailable(
            "loopback_tcp",
            "disabled by the caller",
        )]
    };
    let mut scenario: Box<dyn Scenario> = match args.case.as_str() {
        "fast" => Box::new(FastScenario::new()),
        "socket" => Box::new(SocketScenario::new(false, false)),
        "failure-socket" => Box::new(SocketScenario::new(true, false)),
        "hang" => Box::new(SocketScenario::new(false, true)),
        other => {
            eprintln!("unknown scenario: {other}");
            std::process::exit(2);
        }
    };
    let record = run_scenario(
        scenario.as_mut(),
        &metadata,
        &fixture_states,
        &args.scratch_dir,
    );
    println!("{}", record.to_json_line());
    if record.verdict == Verdict::Failed {
        std::process::exit(1);
    }
}

struct Args {
    case: String,
    seed: u64,
    revision: String,
    toolchain: String,
    features: Vec<String>,
    scratch_dir: std::path::PathBuf,
    loopback_available: bool,
}

impl Args {
    fn parse() -> Result<Self, String> {
        let mut case = None;
        let mut seed = 1;
        let mut revision = "unknown".to_owned();
        let mut toolchain = "unknown".to_owned();
        let mut features = Vec::new();
        let mut scratch_dir = None;
        let mut loopback_available = true;
        let mut args = std::env::args().skip(1);
        while let Some(arg) = args.next() {
            let value = |args: &mut std::iter::Skip<std::env::Args>, name: &str| {
                args.next()
                    .ok_or_else(|| format!("missing value for {name}"))
            };
            match arg.as_str() {
                "--case" => case = Some(value(&mut args, "--case")?),
                "--seed" => {
                    seed = value(&mut args, "--seed")?
                        .parse()
                        .map_err(|_| "--seed must be an unsigned integer".to_owned())?;
                }
                "--revision" => revision = value(&mut args, "--revision")?,
                "--toolchain" => toolchain = value(&mut args, "--toolchain")?,
                "--features" => {
                    features = value(&mut args, "--features")?
                        .split(',')
                        .filter(|feature| !feature.is_empty())
                        .map(str::to_owned)
                        .collect();
                }
                "--scratch-dir" => scratch_dir = Some(value(&mut args, "--scratch-dir")?.into()),
                "--loopback-unavailable" => loopback_available = false,
                other => return Err(format!("unknown argument: {other}")),
            }
        }
        Ok(Self {
            case: case.ok_or_else(|| "--case is required".to_owned())?,
            seed,
            revision,
            toolchain,
            features,
            scratch_dir: scratch_dir.ok_or_else(|| "--scratch-dir is required".to_owned())?,
            loopback_available,
        })
    }
}

struct FastScenario {
    observed: Option<u64>,
}

impl FastScenario {
    fn new() -> Self {
        Self { observed: None }
    }
}

impl Scenario for FastScenario {
    fn descriptor(&self) -> ScenarioDescriptor {
        ScenarioDescriptor::new("fast", Duration::from_secs(2), "operations")
    }

    fn setup(&mut self, context: &ScenarioContext) -> Result<(), String> {
        fs::write(context.scratch_dir.join("seed"), context.seed.to_string())
            .map_err(|error| error.to_string())
    }

    fn run(&mut self, context: &ScenarioContext) -> Result<Load, String> {
        let started = Instant::now();
        let mut state = context.seed ^ 0x9e37_79b9_7f4a_7c15;
        let mut checksum = 0u64;
        for _ in 0..FAST_OPERATIONS {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            checksum = checksum.wrapping_add(state.rotate_left(17));
        }
        self.observed = Some(checksum);
        Ok(Load {
            offered: FAST_OPERATIONS,
            completed: FAST_OPERATIONS,
            concurrency: 1,
            duration_ms: started.elapsed().as_millis().min(u64::MAX as u128) as u64,
        })
    }

    fn check(&mut self, context: &ScenarioContext, _load: &Load) -> Result<Counts, String> {
        let seed = fs::read_to_string(context.scratch_dir.join("seed"))
            .map_err(|error| error.to_string())?
            .parse::<u64>()
            .map_err(|error| error.to_string())?;
        let expected = checksum(seed);
        let successes = u64::from(self.observed == Some(expected));
        Ok(Counts {
            successes,
            failures: u64::from(successes == 0),
        })
    }

    fn teardown(&mut self, _context: &ScenarioContext) -> Result<(), String> {
        self.observed = None;
        Ok(())
    }
}

fn checksum(seed: u64) -> u64 {
    let mut state = seed ^ 0x9e37_79b9_7f4a_7c15;
    let mut checksum = 0u64;
    for _ in 0..FAST_OPERATIONS {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        checksum = checksum.wrapping_add(state.rotate_left(17));
    }
    checksum
}

struct SocketFixture {
    listener: Option<TcpListener>,
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<Result<(), String>>>,
}

struct SocketScenario {
    inject_failure: bool,
    hang: bool,
    fixture: Option<SocketFixture>,
    expected: Vec<u8>,
    received: Vec<u8>,
    cleanup: BTreeMap<String, bool>,
}

impl SocketScenario {
    fn new(inject_failure: bool, hang: bool) -> Self {
        Self {
            inject_failure,
            hang,
            fixture: None,
            expected: Vec::new(),
            received: Vec::new(),
            cleanup: BTreeMap::new(),
        }
    }
}

impl Scenario for SocketScenario {
    fn descriptor(&self) -> ScenarioDescriptor {
        let name = if self.hang {
            "hang"
        } else if self.inject_failure {
            "failure-socket"
        } else {
            "socket"
        };
        let timeout = if self.hang {
            Duration::from_secs(60)
        } else {
            Duration::from_secs(5)
        };
        ScenarioDescriptor::new(name, timeout, "operations").requires("loopback_tcp")
    }

    fn setup(&mut self, context: &ScenarioContext) -> Result<(), String> {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|error| error.to_string())?;
        listener
            .set_nonblocking(true)
            .map_err(|error| error.to_string())?;
        let address = listener.local_addr().map_err(|error| error.to_string())?;
        if self.hang {
            fs::write(
                context.scratch_dir.join("listener.port"),
                address.port().to_string(),
            )
            .map_err(|error| error.to_string())?;
        }
        let server_listener = listener.try_clone().map_err(|error| error.to_string())?;
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = stop.clone();
        let worker = thread::spawn(move || {
            while !worker_stop.load(Ordering::Acquire) {
                match server_listener.accept() {
                    Ok((mut stream, _)) => {
                        stream
                            .set_nonblocking(false)
                            .map_err(|error| error.to_string())?;
                        stream
                            .set_read_timeout(Some(Duration::from_secs(2)))
                            .map_err(|error| error.to_string())?;
                        stream
                            .set_write_timeout(Some(Duration::from_secs(2)))
                            .map_err(|error| error.to_string())?;
                        let mut request = [0; 8];
                        stream
                            .read_exact(&mut request)
                            .map_err(|error| error.to_string())?;
                        stream
                            .write_all(&request)
                            .map_err(|error| error.to_string())?;
                        return Ok(());
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(error) => return Err(error.to_string()),
                }
            }
            Ok(())
        });
        self.expected = context.seed.to_be_bytes().to_vec();
        self.fixture = Some(SocketFixture {
            listener: Some(listener),
            address,
            stop,
            worker: Some(worker),
        });
        Ok(())
    }

    fn run(&mut self, context: &ScenarioContext) -> Result<Load, String> {
        let fixture = self
            .fixture
            .as_ref()
            .ok_or_else(|| "socket fixture was not set up".to_owned())?;
        if self.hang {
            loop {
                thread::sleep(Duration::from_secs(1));
            }
        }
        let started = Instant::now();
        let timeout = context.remaining().min(Duration::from_secs(2));
        if timeout.is_zero() {
            return Err("scenario deadline elapsed before connect".to_owned());
        }
        let mut stream = TcpStream::connect_timeout(&fixture.address, timeout)
            .map_err(|error| error.to_string())?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(|error| error.to_string())?;
        stream
            .write_all(&self.expected)
            .map_err(|error| error.to_string())?;
        self.received.resize(self.expected.len(), 0);
        stream
            .read_exact(&mut self.received)
            .map_err(|error| error.to_string())?;
        Ok(Load {
            offered: 1,
            completed: 1,
            concurrency: 1,
            duration_ms: started.elapsed().as_millis().min(u64::MAX as u128) as u64,
        })
    }

    fn check(&mut self, _context: &ScenarioContext, _load: &Load) -> Result<Counts, String> {
        let echoed = self.received == self.expected;
        let injected = self.inject_failure;
        Ok(Counts {
            successes: u64::from(echoed),
            failures: u64::from(!echoed || injected),
        })
    }

    fn teardown(&mut self, _context: &ScenarioContext) -> Result<(), String> {
        let Some(mut fixture) = self.fixture.take() else {
            return Ok(());
        };
        fixture.stop.store(true, Ordering::Release);
        drop(fixture.listener.take());
        let worker_result = fixture
            .worker
            .take()
            .map_or(Ok(Ok(())), |worker| worker.join());
        let joined = matches!(&worker_result, Ok(Ok(())));
        let worker_error = match worker_result {
            Ok(Err(error)) => Some(error),
            Err(_) => Some("loopback server thread panicked".to_owned()),
            Ok(Ok(())) => None,
        };
        let reusable = TcpListener::bind(fixture.address).is_ok();
        self.cleanup
            .insert("server_thread_joined".to_owned(), joined);
        self.cleanup.insert("socket_reusable".to_owned(), reusable);
        if !joined {
            return Err(format!(
                "loopback server did not stop cleanly: {}",
                worker_error.as_deref().unwrap_or("unknown error")
            ));
        }
        if !reusable {
            return Err("loopback socket could not be rebound after teardown".to_owned());
        }
        Ok(())
    }

    fn cleanup_checks(&self) -> BTreeMap<String, bool> {
        self.cleanup.clone()
    }
}
