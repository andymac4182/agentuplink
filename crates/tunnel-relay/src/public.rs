//! Public addresses in this relay: the `[public]` table and the
//! `tunnel-relay public` commands (docs/public-services.md).
//!
//! `tunnel-public` knows nothing of this crate.  It gets two routers of its
//! own over the one running relay: consumer routes that take only its edge's
//! token and serve only its profile, and device routes that take only key
//! proofs under its device authority.  The relay's own routes know neither,
//! so a relay's consumers and devices and those of its public tenants meet
//! only in the actor and the catalog, as different tenants.

use std::{
    borrow::Cow,
    collections::BTreeMap,
    error::Error,
    ffi::{OsStr, OsString},
    fs,
    io::Write as _,
    path::Path,
    sync::Arc,
};

use chrono::Utc;
use tunnel_catalog::{CatalogFixture, RedisCatalog, SharedCatalog};
use tunnel_http_bridge::BridgeConfig;
use tunnel_http_forward::Profile;
use tunnel_protocol::HttpWindow;
use tunnel_public::{
    Adapter, Operator, RelayAccess, Service, ServiceConfig, State, Store, StoreTls, Whereabouts,
    adapter::BoxFuture, process_name, returning::Returning,
};
use uuid::Uuid;

use crate::{
    DeviceKeyProofConfig, EmbeddedOptions, HTTP_OPEN_SMALL_256_PENDING_OPERATIONS,
    HTTP_OPEN_SMALL_256_PENDING_PER_OWNER, HTTP_OPEN_SMALL_256_STREAMS, HttpForwardExport,
    HttpForwardExports, HttpOpenProfile, PeerRuntime, Relay, RelayLimits, RelayOptions,
    RunningRelay, ServeConfig,
    actor::{Comings, SessionKey},
    config::PublicEdge,
    health::ReadinessChecks,
    http,
    provisioning::{activate_first_incarnation, load_config, tls_material},
    routing::OwnerScope,
    startup::{self, StartupError},
};

/// The routes `serve` never mounts still have a bound.
const UNUSED_CONNECTIONS: usize = 1;

/// What a tenant's `[adapter]` may name.
#[must_use]
pub fn adapters() -> Vec<Arc<dyn Adapter>> {
    vec![
        #[cfg(feature = "t3-connect")]
        Arc::new(t3_connect::T3Connect),
    ]
}

fn service_config(config: &ServeConfig) -> Result<&ServiceConfig, StartupError> {
    config
        .public
        .as_ref()
        .ok_or_else(|| "this configuration has no [public] table".into())
}

fn load_state(config: &ServiceConfig) -> Result<State, StartupError> {
    State::load(&config.state_dir).map_err(|error| {
        format!("{error}; `tunnel-relay public init` creates [public].state_dir").into()
    })
}

async fn open_store(config: &ServeConfig) -> Result<Store, StartupError> {
    let tls = tls_material(config)
        .load()?
        .map(|tls| StoreTls {
            root_cert_pem: tls.root_cert_pem,
            client_identity_pem: tls.client_cert_pem.zip(tls.client_key_pem),
        })
        .unwrap_or_default();
    Ok(Store::connect(&config.redis_endpoint()?, &config.redis_namespace, tls).await?)
}

fn key_proof(config: &ServiceConfig, state: &State) -> Result<DeviceKeyProofConfig, StartupError> {
    Ok(DeviceKeyProofConfig::new(
        state.device_ca_pem().as_bytes(),
        [config.relay_host()],
    )?)
}

type EdgeProfile = (&'static str, Profile, BridgeConfig);

fn exports(
    profiles: impl IntoIterator<Item = Result<EdgeProfile, String>>,
) -> Result<HttpForwardExports, StartupError> {
    profiles
        .into_iter()
        .try_fold(HttpForwardExports::new(), |exports, profile| {
            let (profile_id, profile, bridge) = profile?;
            let export = HttpForwardExport::new(Arc::new(profile), bridge);
            Ok(exports.with_profile(profile_id, export)?)
        })
}

/// What a clustered relay must know of the edge that every relay has.
///
/// # Errors
/// As [`start`].
pub fn public_edge(config: &ServeConfig) -> Result<PublicEdge, StartupError> {
    let state = load_state(service_config(config)?)?;
    Ok(PublicEdge {
        verifier: Arc::new(tunnel_public::edge_verifier(&state)?),
        exports: exports([
            tunnel_public::edge_profile(),
            tunnel_public::proxy_profile(),
        ])?,
    })
}

/// The catalog's owner records, as every request to a peer reads them.
struct Owners(Arc<PeerRuntime>);

impl Whereabouts for Owners {
    fn elsewhere(&self, tenant: Uuid, device: Uuid) -> BoxFuture<'_, Option<String>> {
        Box::pin(async move {
            let scope = OwnerScope::new(tenant, device);
            let route = self.0.resolve(scope, Utc::now()).await.ok()?;
            (!route.is_local()).then(|| process_name(route.node_id(), route.boot_id()))
        })
    }

    fn remote_owner(
        &self,
        tenant: Uuid,
        device: Uuid,
    ) -> BoxFuture<'_, Option<tunnel_catalog::OwnerToken>> {
        Box::pin(async move {
            let scope = OwnerScope::new(tenant, device);
            // A cached route can still point to the ready predecessor.
            let route = self.0.resolve_fresh(scope, Utc::now()).await.ok()?;
            (!route.is_local()).then(|| route.owner_token().clone())
        })
    }
}

struct Returns(Arc<Returning>);

impl Comings for Returns {
    fn came(&self, session: &SessionKey) {
        self.0.came_on(
            session.tenant_id,
            session.device_id,
            session.epoch,
            &session.session_id,
        );
    }

    fn left(&self, tenant_id: Uuid, device_id: Uuid) {
        self.0.left(tenant_id, device_id);
    }
}

/// Start a relay that has no listener of its own, for public addresses alone.
///
/// # Errors
/// As [`start`], and any error of the relay's start.
pub async fn start_relay(
    config: &ServeConfig,
    catalog: SharedCatalog,
) -> Result<RunningRelay, StartupError> {
    let public = service_config(config)?;
    let state = load_state(public)?;
    let mut options = RelayOptions::new(Arc::new(tunnel_public::edge_verifier(&state)?));
    config.apply_to(&mut options);
    use_wide_windows(&mut options.limits);
    let running = Relay::start_embedded(
        options,
        catalog,
        None,
        config.listener_options()?,
        EmbeddedOptions {
            device_key_proof: key_proof(public, &state)?,
            path_prefix: None,
            max_connections: UNUSED_CONNECTIONS,
            drop_request_headers: Vec::new(),
        },
    )
    .await?;
    Ok(running)
}

/// A relay with nothing but public addresses uses the relay's profile for many
/// streams, which has the largest windows, unless its file chose limits.
fn use_wide_windows(limits: &mut RelayLimits) {
    let usual = RelayLimits::default();
    // Each tenant's settings say how many an account may have, and a host
    // cannot join past that.
    limits.max_devices_per_user = limits.max_devices;
    if limits.http_open_profile != HttpOpenProfile::Standard
        || limits.http_open_reservations != usual.http_open_reservations
        || limits.http_window_kib != usual.http_window_kib
        || limits.max_streams_per_device != usual.max_streams_per_device
        || limits.max_pending_operations != usual.max_pending_operations
        || limits.max_pending_operations_per_owner != usual.max_pending_operations_per_owner
        || limits.max_queue_messages != usual.max_queue_messages
        || limits.max_queue_bytes != usual.max_queue_bytes
    {
        return;
    }
    limits.http_open_profile = HttpOpenProfile::Small256;
    limits.http_open_reservations = true;
    limits.http_window_kib = HttpWindow::MiB1;
    limits.http_window_large_pool = true;
    limits.max_streams_per_device = HTTP_OPEN_SMALL_256_STREAMS;
    limits.max_pending_operations = HTTP_OPEN_SMALL_256_PENDING_OPERATIONS;
    limits.max_pending_operations_per_owner = HTTP_OPEN_SMALL_256_PENDING_PER_OWNER;
    limits.max_queue_messages = 512;
    limits.max_queue_bytes = HttpWindow::RELAY_QUEUE_BYTES;
}

/// The public listener decides itself which client may have how many streams.
/// These are its own routes' semaphores, so what it holds is nothing the
/// relay's own consumers wait for.
///
/// It gives clients three quarters of them. So enough permits stay free here
/// that the share of one exit never refuses a call which the edge let in.
fn admit_what_the_edge_does(limits: &mut RelayLimits, streams: usize) {
    limits.max_pending_operations = streams;
    // Here all clients are one caller, and the edge shares places between them.
    limits.share_exit_between_callers = Some(false);
    limits.max_pending_operations_per_owner = HTTP_OPEN_SMALL_256_PENDING_PER_OWNER;
}

/// Serve public addresses from a running relay.  Shut it down before the relay.
///
/// # Errors
/// No `[public]` table, or files, keys, Redis or an address that cannot
/// be used.
pub async fn start(
    config: &ServeConfig,
    running: &RunningRelay,
    catalog: Arc<RedisCatalog>,
) -> Result<Service, StartupError> {
    let store = open_store(config).await?;
    start_with_store(config, running, catalog, store).await
}

/// [`start`] with the tenants' records behind a connection already made.
///
/// # Errors
/// As [`start`].
pub async fn start_with_store(
    config: &ServeConfig,
    running: &RunningRelay,
    catalog: Arc<RedisCatalog>,
    store: Store,
) -> Result<Service, StartupError> {
    let public = service_config(config)?;
    let state = load_state(public)?;
    let peer = running.peer_runtime();
    // Body compression is as for the relay's own consumers. It never touches a
    // byte stream, which carries whole connections, credentials included:
    // only the profile of the HTTP proxy can have it.
    let mut limits = RelayLimits::default();
    config.apply_limits(&mut limits);
    admit_what_the_edge_does(&mut limits, public.max_streams(config.max_devices));
    // The byte streams, and the same HTTP proxy that a relay's own consumers
    // call when it serves nothing else.
    let verifier = Arc::new(tunnel_public::edge_verifier(&state)?);
    let routes = |profile| -> Result<_, StartupError> {
        Ok(http::consumer_router_with_peer_and_barriers(
            running.handle.clone(),
            catalog.clone(),
            verifier.clone(),
            limits.clone(),
            peer.clone(),
            None,
            None,
            Some(exports([profile])?),
            ReadinessChecks::default(),
        ))
    };
    let consumer = routes(tunnel_public::edge_profile())?;
    let proxy = routes(tunnel_public::proxy_profile())?;
    let devices = http::device_router_with_key_proof(
        running.handle.clone(),
        Some(catalog.clone()),
        limits,
        peer,
        None,
        Some(key_proof(public, &state)?),
    )?;
    let returning = public.http_forward.returning(config.max_devices);
    if let Some(returning) = &returning {
        // Before a device can connect: the public listener is not there yet.
        let watch = Arc::new(Returns(returning.clone()));
        running.handle.watch_devices(watch);
    }
    let relay = RelayAccess {
        catalog,
        returning,
        consumer,
        proxy,
        devices,
        cluster: running.peer_runtime().map(|peer| {
            // Cluster configuration leaves boot_id empty. Advertise the same
            // process that actually claims ownership and signs peer requests.
            let source = peer.source();
            let name = process_name(&source.node_id, &source.boot_id);
            (name, Arc::new(Owners(peer)) as Arc<dyn Whereabouts>)
        }),
        // A relay's other devices keep a quarter of the places.
        max_devices: if config.has_own_listeners() {
            config.max_devices - config.max_devices / 4
        } else {
            config.max_devices
        },
        max_streams: public.max_streams(config.max_devices),
    };
    Ok(Service::start(public.clone(), state, store, relay, adapters()).await?)
}

/// What `tunnel-relay public` does.
pub const USAGE: &str = "public init|list --config PATH | public check --config PATH [--tenant PATH] | public add|update --config PATH --tenant PATH | public suspend|resume|take-back|remove|addresses|people --config PATH --label NAME | public export --config PATH --label NAME --out PATH | public import --config PATH --in PATH | public remove-address --config PATH --label NAME --name ADDRESS | public invite --config PATH --label NAME --person NAME [--email ADDRESS] | public remove-person --config PATH --label NAME --person NAME | public remove-passkey --config PATH --label NAME --person NAME --passkey ID | public device-tokens --config PATH --label NAME (--device NAME | --devices PATH) | public devices --config PATH --label NAME | public remove-device --config PATH --label NAME --device NAME";

/// What follows a command, each flag at most once.
#[derive(Default)]
struct Arguments {
    given: BTreeMap<&'static str, OsString>,
}

impl Arguments {
    /// `None` for a flag that is not the command's, or one it needs.
    fn read(options: &[OsString], needs: &[&'static str], may: &[&'static str]) -> Option<Self> {
        let mut given = BTreeMap::new();
        let mut rest = options.iter();
        while let Some(flag) = rest.next() {
            let known = needs.iter().chain(may).find(|known| flag == **known)?;
            if given.insert(*known, rest.next()?.clone()).is_some() {
                return None;
            }
        }
        needs
            .iter()
            .all(|flag| given.contains_key(flag))
            .then_some(Self { given })
    }

    fn path(&self, flag: &str) -> &Path {
        Path::new(self.given.get(flag).map_or(OsStr::new(""), |path| path))
    }

    fn text(&self, flag: &str) -> Cow<'_, str> {
        let text = self.given.get(flag).map(|text| text.to_string_lossy());
        text.unwrap_or_default()
    }
}

/// `tunnel-relay public COMMAND …`.  Returns what to print.
///
/// # Errors
/// Arguments, a configuration, a tenant's file or Redis.
pub async fn command(args: &[OsString]) -> Result<String, Box<dyn Error>> {
    let usage = || format!("usage: tunnel-relay {USAGE}");
    let [command, options @ ..] = args else {
        return Err(usage().into());
    };
    let command = command.to_str().ok_or_else(usage)?;
    let (needs, may): (&[&str], &[&str]) = match command {
        "init" | "list" => (&["--config"], &[]),
        "check" => (&["--config"], &["--tenant"]),
        "add" | "update" => (&["--config", "--tenant"], &[]),
        "suspend" | "resume" | "take-back" | "remove" | "addresses" | "people" | "devices" => {
            (&["--config", "--label"], &[])
        }
        "export" => (&["--config", "--label", "--out"], &[]),
        "import" => (&["--config", "--in"], &[]),
        "remove-address" => (&["--config", "--label", "--name"], &[]),
        "invite" => (&["--config", "--label", "--person"], &["--email"]),
        "remove-person" => (&["--config", "--label", "--person"], &[]),
        "device-tokens" => (&["--config", "--label"], &["--device", "--devices"]),
        "remove-device" => (&["--config", "--label", "--device"], &[]),
        "remove-passkey" => (&["--config", "--label", "--person", "--passkey"], &[]),
        _ => return Err(usage().into()),
    };
    let arguments = Arguments::read(options, needs, may).ok_or_else(usage)?;
    let config_path = arguments.path("--config");
    let config = load_config(config_path)?;
    let public = service_config(&config).map_err(plain)?;
    if command == "init" {
        return init(config_path, &config).await;
    }
    let devices = if command == "device-tokens" {
        device_names(&arguments)?
    } else {
        Vec::new()
    };
    let mut tenant = String::new();
    if arguments.given.contains_key("--tenant") {
        let path = arguments.path("--tenant");
        tenant = fs::read_to_string(path)
            .map_err(|error| format!("could not read {}: {error}", path.display()))?;
        let settings = Operator::check(public, &adapters(), &tenant)?;
        has_room(&config, settings.max_tunnels_per_user.into())?;
        if command == "check" {
            return Ok(format!("The settings of {} are valid.", settings.label));
        }
    }
    if command == "import" {
        let path = arguments.path("--in");
        tenant = fs::read_to_string(path)
            .map_err(|error| format!("could not read {}: {error}", path.display()))?;
        let file: serde_json::Value = serde_json::from_str(&tenant).unwrap_or_default();
        let wanted = file["settings"]["max_tunnels_per_user"].as_u64();
        has_room(&config, wanted.unwrap_or(0))?;
    }
    change(public, &config, command, &tenant, &devices, &arguments)
        .await
        .map_err(plain)
}

/// Whether a relay with devices of its own lets an account have so many.
fn has_room(config: &ServeConfig, wanted: u64) -> Result<(), String> {
    let most = config.max_devices_per_user;
    if config.has_own_listeners() && usize::try_from(wanted).map_or(true, |wanted| wanted > most) {
        return Err(format!(
            "max_tunnels_per_user is over max_devices_per_user = {most} in the relay's configuration"
        ));
    }
    Ok(())
}

/// Write a file that only its owner can read, in place of none.
fn write_secret(path: &Path, text: &str) -> Result<(), String> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
        .open(path)
        .and_then(|mut file| {
            file.write_all(text.as_bytes())?;
            file.sync_all()
        })
        .map_err(|error| format!("could not write {}: {error}", path.display()))
}

fn plain(error: StartupError) -> Box<dyn Error> {
    error
}

/// The one device, or a file with one on each line.
fn device_names(arguments: &Arguments) -> Result<Vec<String>, String> {
    let given = |flag| arguments.given.contains_key(flag);
    match (given("--device"), given("--devices")) {
        (true, false) => Ok(vec![arguments.text("--device").into_owned()]),
        (false, true) => {
            let path = arguments.path("--devices");
            let text = fs::read_to_string(path)
                .map_err(|error| format!("could not read {}: {error}", path.display()))?;
            Ok(text
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(str::to_owned)
                .collect())
        }
        _ => Err("name one device with --device, or a file of them with --devices".into()),
    }
}

/// Do what needs the relay's Redis.  `tenant` is what a tenant's file says.
async fn change(
    public: &ServiceConfig,
    config: &ServeConfig,
    command: &str,
    tenant: &str,
    devices: &[String],
    arguments: &Arguments,
) -> Result<String, StartupError> {
    let catalog = startup::open_catalog(config).await?;
    let store = open_store(config).await?;
    let operator = Operator::new(public.clone(), store, catalog, adapters());
    let _changing = match command {
        "list" | "check" | "addresses" | "people" | "devices" => None,
        _ => Some(startup::forget_restart_witness(config)?),
    };
    let (label, person) = (arguments.text("--label"), arguments.text("--person"));
    let done = match command {
        "add" => operator.add(tenant).await,
        "update" => operator.update(tenant).await,
        "suspend" => operator.suspend(&label).await,
        "resume" => operator.resume(&label).await,
        "take-back" => operator.take_back(&label).await,
        "export" => {
            let path = arguments.path("--out");
            if path.exists() {
                return Err(format!("{} exists already", path.display()).into());
            }
            let file = operator.export(&label).await?;
            write_secret(path, &file)?;
            Ok(format!(
                "{label} is in {}. Whoever has this file can sign in as its people: move it over a safe way and delete it afterwards.\n\
                 Import it at every relay of the other server, send its names there, resume it there, and then remove it here. \
                 If the import fails for good, take-back serves it here again.",
                path.display()
            ))
        }
        "import" => operator.import(tenant).await,
        "remove" => operator.remove(&label).await,
        "addresses" => operator.addresses(&label).await,
        "remove-address" => {
            let name = arguments.text("--name");
            operator.end_address(&label, &name).await
        }
        "people" => operator.list_people(&label).await,
        "invite" => {
            let email = arguments.text("--email");
            let email = Some(email.as_ref()).filter(|email| !email.is_empty());
            operator.invite(&label, &person, email).await
        }
        "remove-person" => operator.remove_person(&label, &person).await,
        "device-tokens" => operator.issue_device_tokens(&label, devices).await,
        "devices" => operator.list_devices(&label).await,
        "remove-device" => {
            let device = arguments.text("--device");
            operator.remove_device(&label, &device).await
        }
        "remove-passkey" => {
            let passkey = arguments.text("--passkey");
            operator.remove_passkey(&label, &person, &passkey).await
        }
        "check" => operator.check_stored().await,
        _ => operator.list().await.map(|(lines, left_out)| {
            // Beside the table, which scripts read.
            for line in left_out {
                eprintln!("tunnel-relay: {line}");
            }
            lines
        }),
    };
    Ok(done?)
}

/// Whether nothing was set up here yet.
fn is_new(error: &StartupError) -> bool {
    use crate::redis_connection::RedisConnectionError::CatalogConnectionFailed;
    use tunnel_catalog::CatalogConnectionFailure::{Unbound, Unprovisioned};
    matches!(
        error.downcast_ref(),
        Some(CatalogConnectionFailed {
            failure: Unbound | Unprovisioned,
            ..
        })
    )
}

/// Create what `serve` needs.  A relay with listeners of its own has its
/// namespace provisioned already; one for public addresses alone gets an empty one.
async fn init(path: &Path, config: &ServeConfig) -> Result<String, Box<dyn Error>> {
    let public = service_config(config).map_err(plain)?;
    let directory = public.state_dir.display();
    let mut lines = if State::exists(&public.state_dir) {
        State::load(&public.state_dir)?;
        format!("{directory} holds the keys already.")
    } else {
        State::create(&public.state_dir)?;
        format!(
            "Created the keys in {directory}. Keep a copy: without it every address and sign-in ends."
        )
    };
    if config.has_own_listeners() {
        return Ok(lines);
    }
    match startup::open_catalog(config).await {
        Ok(_) => return Ok(lines),
        Err(error) if !is_new(&error) => return Err(plain(error)),
        Err(_) => {}
    }
    lines.push('\n');
    lines += &activate_first_incarnation(path).await?;
    crate::redis_connection::connect(
        &config.redis_endpoint()?,
        &config.redis_namespace,
        &config.deployment_incarnation,
        &tls_material(config),
    )
    .await?
    .provision_initial_catalog(&CatalogFixture::default())
    .await?;
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(options: &[&str]) -> Option<Arguments> {
        let options: Vec<OsString> = options.iter().map(OsString::from).collect();
        Arguments::read(&options, &["--config", "--person"], &["--email"])
    }

    /// The edge with the relay's admission behind it, as [`start_with_store`]
    /// builds them.
    struct BothLimits {
        edge: tunnel_public::share::Shares,
        relay: Arc<tokio::sync::Semaphore>,
        slots: Arc<http::ScopedAdmission>,
        tenant: Uuid,
    }

    impl BothLimits {
        fn new() -> Self {
            let streams = tunnel_public::share::DEFAULT_STREAMS;
            let mut limits = RelayLimits::default();
            admit_what_the_edge_does(&mut limits, streams);
            let relay = Arc::new(tokio::sync::Semaphore::new(limits.max_pending_operations));
            Self {
                edge: tunnel_public::share::Shares::new(100, streams),
                slots: http::ScopedAdmission::for_limits(&limits, relay.clone()),
                relay,
                tenant: Uuid::new_v4(),
            }
        }

        /// What the relay takes for a call that has its place at the edge.
        async fn admit<Place>(&self, place: Place, exit: Uuid) -> impl Sized + use<Place> {
            let permit = self.relay.clone().try_acquire_owned().expect("a permit");
            let slot = self
                .slots
                .try_acquire(OwnerScope::new(self.tenant, exit), Uuid::nil());
            (place, permit, slot.await.expect("a slot"))
        }
    }

    /// LOSS-08 beside M6-C896: whatever the edge lets in has a slot at once,
    /// also from the exit with the most calls when the edge is full.
    #[tokio::test]
    async fn the_share_of_an_exit_refuses_no_call_that_the_edge_let_in() {
        let both = BothLimits::new();
        let mut held = Vec::new();
        for exit in 0_u8..=255 {
            let (tunnel, account) = (Uuid::new_v4(), format!("account {exit}"));
            let before = held.len();
            for client in 0_u8..=255 {
                let client = [198, 51, exit, client].into();
                let Some(place) = both.edge.stream(client, both.tenant, &account, tunnel) else {
                    break;
                };
                held.push(both.admit(place, tunnel).await);
            }
            if held.len() == before {
                break;
            }
        }
        let streams = tunnel_public::share::DEFAULT_STREAMS;
        assert_eq!(held.len(), streams - streams / 4, "the edge is full");
    }

    /// Three silent exits hold all that their account may have. A call to a
    /// healthy one waits in the edge's line, gets the first place that comes
    /// back, and then has a slot, though the silent ones keep theirs.
    #[tokio::test]
    async fn a_call_in_the_edges_line_gets_a_slot_beside_silent_exits() {
        let both = BothLimits::new();
        let mut silent = Vec::new();
        for exit in 0_u8..3 {
            let tunnel = Uuid::new_v4();
            for client in 0_u8..=255 {
                let client = [198, 51, exit, client].into();
                let Some(place) = both.edge.stream(client, both.tenant, "ann", tunnel) else {
                    break;
                };
                silent.push(both.admit(place, tunnel).await);
            }
        }
        let healthy = Uuid::new_v4();
        let client = [203, 0, 113, 9].into();
        let call = both
            .edge
            .stream_soon(client, both.tenant, "ann", healthy, None);
        tokio::pin!(call);
        let moment = std::time::Duration::from_millis(50);
        assert!(tokio::time::timeout(moment, &mut call).await.is_err());
        // One of the callers has had enough.
        drop(silent.pop());
        let place = tokio::time::timeout(moment, call).await.expect("at once");
        both.admit(place.expect("a place"), healthy).await;
        assert!(silent.len() > 100);
    }

    #[test]
    fn wait06_reservations_that_the_file_turns_off_stay_off() {
        let mut limits = RelayLimits::default();
        use_wide_windows(&mut limits);
        assert_eq!(limits.http_open_profile, HttpOpenProfile::Small256);
        assert!(limits.http_open_reservations);
        limits.validate().expect("the wide profile");

        let mut limits = RelayLimits {
            http_open_reservations: false,
            ..RelayLimits::default()
        };
        use_wide_windows(&mut limits);
        assert_eq!(limits.http_open_profile, HttpOpenProfile::Standard);
        assert!(!limits.http_open_reservations);
        limits.validate().expect("the ordinary profile");
    }

    #[test]
    fn a_command_takes_its_own_flags_once_each() {
        let read_well = read(&["--person", "Ann O'Neil", "--config", "a.toml"]).unwrap();
        assert_eq!(read_well.path("--config"), Path::new("a.toml"));
        assert_eq!(read_well.text("--person"), "Ann O'Neil");
        assert_eq!(read_well.text("--email"), "");
        for wrong in [
            &["--config", "a.toml"][..],
            &["--config", "a.toml", "--person"],
            &["--config", "a", "--person", "ann", "--config", "b"],
            &["--config", "a", "--person", "ann", "--label", "home"],
            &["--config", "a", "--person", "ann", "more"],
        ] {
            assert!(read(wrong).is_none(), "{wrong:?}");
        }
    }

    #[test]
    fn devices_are_named_one_way() {
        let names = |options: &[&str]| {
            let options: Vec<OsString> = options.iter().map(OsString::from).collect();
            let read = Arguments::read(&options, &[], &["--device", "--devices"]);
            device_names(&read.expect("flags"))
        };
        assert_eq!(names(&["--device", "C39X 1"]).unwrap(), ["C39X 1"]);
        assert!(names(&[]).is_err());
        assert!(names(&["--device", "a", "--devices", "b"]).is_err());
        assert!(names(&["--devices", "/nowhere/devices"]).is_err());
        let file = std::env::temp_dir().join(format!("devices-{}", uuid::Uuid::new_v4()));
        fs::write(&file, "one\r\n\n  two \n").unwrap();
        let read = names(&["--devices", file.to_str().unwrap()]);
        fs::remove_file(&file).unwrap();
        assert_eq!(read.unwrap(), ["one", "two"]);
    }
}
