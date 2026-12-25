//! T3 Connect in this relay: the `[t3_connect]` table and the
//! `tunnel-relay t3-connect` commands (docs/t3-connect.md).
//!
//! `t3-connect-server` knows nothing of this crate.  It gets two routers of
//! its own over the one running relay: consumer routes that take only its
//! edge's token and serve only its profile, and device routes that take only
//! key proofs under its device authority.  The relay's own routes know
//! neither, so a relay's consumers and devices and T3 Connect's meet only in
//! the actor and the catalog, as different tenants.

use std::{
    borrow::Cow,
    collections::BTreeMap,
    error::Error,
    ffi::{OsStr, OsString},
    fs,
    path::Path,
    sync::Arc,
};

use t3_connect_server::{Operator, RelayAccess, Service, ServiceConfig, State, Store, StoreTls};
use tunnel_catalog::{CatalogFixture, RedisCatalog, SharedCatalog};
use tunnel_protocol::HttpWindow;

use crate::{
    DeviceKeyProofConfig, EmbeddedOptions, HTTP_OPEN_SMALL_256_PENDING_OPERATIONS,
    HTTP_OPEN_SMALL_256_PENDING_PER_OWNER, HTTP_OPEN_SMALL_256_STREAMS, HttpForwardExport,
    HttpForwardExports, HttpOpenProfile, Relay, RelayLimits, RelayOptions, RunningRelay,
    ServeConfig,
    config::PublicEdge,
    health::ReadinessChecks,
    http,
    provisioning::{activate_first_incarnation, load_config, tls_material},
    startup::{self, StartupError},
};

/// The routes `serve` never mounts still have a bound.
const UNUSED_CONNECTIONS: usize = 1;
/// The most hosts a tenant's settings can give one account.
const MAX_DEVICES_PER_USER: usize = 64;

fn service_config(config: &ServeConfig) -> Result<&ServiceConfig, StartupError> {
    config
        .t3_connect
        .as_ref()
        .ok_or_else(|| "this configuration has no [t3_connect] table".into())
}

fn load_state(config: &ServiceConfig) -> Result<State, StartupError> {
    State::load(&config.state_dir).map_err(|error| {
        format!("{error}; `tunnel-relay t3-connect init` creates [t3_connect].state_dir").into()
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

fn edge_exports() -> Result<HttpForwardExports, StartupError> {
    let (profile_id, profile, bridge) = t3_connect_server::edge_profile()?;
    Ok(HttpForwardExports::new().with_profile(
        profile_id,
        HttpForwardExport::new(Arc::new(profile), bridge),
    )?)
}

/// What a clustered relay must know of the edge that every relay has.
///
/// # Errors
/// As [`start`].
pub fn public_edge(config: &ServeConfig) -> Result<PublicEdge, StartupError> {
    let state = load_state(service_config(config)?)?;
    Ok(PublicEdge {
        verifier: Arc::new(t3_connect_server::edge_verifier(&state)?),
        exports: edge_exports()?,
    })
}

/// Start a relay that has no listener of its own, for T3 Connect alone.
///
/// # Errors
/// As [`start`], and any error of the relay's start.
pub async fn start_relay(
    config: &ServeConfig,
    catalog: SharedCatalog,
) -> Result<RunningRelay, StartupError> {
    let t3_connect = service_config(config)?;
    let state = load_state(t3_connect)?;
    let mut options = RelayOptions::new(Arc::new(t3_connect_server::edge_verifier(&state)?));
    config.apply_to(&mut options);
    use_wide_windows(&mut options.limits);
    let running = Relay::start_embedded(
        options,
        catalog,
        None,
        config.listener_options()?,
        EmbeddedOptions {
            device_key_proof: key_proof(t3_connect, &state)?,
            path_prefix: None,
            max_connections: UNUSED_CONNECTIONS,
            drop_request_headers: Vec::new(),
        },
    )
    .await?;
    Ok(running)
}

/// A relay with nothing but T3 Connect uses the relay's profile for many
/// streams, which has the largest windows, unless its file chose limits.
fn use_wide_windows(limits: &mut RelayLimits) {
    let usual = RelayLimits::default();
    limits.max_devices_per_user = MAX_DEVICES_PER_USER;
    if limits.http_open_profile != HttpOpenProfile::Standard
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

/// Serve T3 Connect from a running relay.  Shut it down before the relay.
///
/// # Errors
/// No `[t3_connect]` table, or files, keys, Redis or an address that cannot
/// be used.
pub async fn start(
    config: &ServeConfig,
    running: &RunningRelay,
    catalog: Arc<RedisCatalog>,
) -> Result<Service, StartupError> {
    let store = open_store(config).await?;
    start_with_store(config, running, catalog, store).await
}

/// [`start`] with T3 Connect's records behind a connection already made.
///
/// # Errors
/// As [`start`].
pub async fn start_with_store(
    config: &ServeConfig,
    running: &RunningRelay,
    catalog: Arc<RedisCatalog>,
    store: Store,
) -> Result<Service, StartupError> {
    let t3_connect = service_config(config)?;
    let state = load_state(t3_connect)?;
    let peer = running.peer_runtime();
    let mut limits = RelayLimits::default();
    config.apply_limits(&mut limits);
    // T3 Connect decides itself which client may have how many streams.
    // These are its own routes' semaphores, so what it holds is nothing the
    // relay's own consumers wait for.
    limits.max_pending_operations = HTTP_OPEN_SMALL_256_PENDING_OPERATIONS;
    limits.max_pending_operations_per_owner = HTTP_OPEN_SMALL_256_PENDING_PER_OWNER;
    let consumer = http::consumer_router_with_peer_and_barriers(
        running.handle.clone(),
        catalog.clone(),
        Arc::new(t3_connect_server::edge_verifier(&state)?),
        limits.clone(),
        peer.clone(),
        None,
        None,
        Some(edge_exports()?),
        ReadinessChecks::default(),
    );
    let devices = http::device_router_with_key_proof(
        running.handle.clone(),
        Some(catalog.clone()),
        limits,
        peer,
        None,
        Some(key_proof(t3_connect, &state)?),
    )?;
    let relay = RelayAccess {
        catalog,
        consumer,
        devices,
        // A relay's other devices keep a quarter of the places.
        max_devices: if config.has_own_listeners() {
            config.max_devices - config.max_devices / 4
        } else {
            config.max_devices
        },
    };
    Ok(Service::start(t3_connect.clone(), state, store, relay).await?)
}

/// What `tunnel-relay t3-connect` does.
pub const USAGE: &str = "t3-connect init|list --config PATH | t3-connect check|add|update --config PATH --tenant PATH | t3-connect suspend|resume|remove|people --config PATH --label NAME | t3-connect invite --config PATH --label NAME --person NAME [--email ADDRESS] | t3-connect remove-person --config PATH --label NAME --person NAME | t3-connect remove-passkey --config PATH --label NAME --person NAME --passkey ID";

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

/// `tunnel-relay t3-connect COMMAND …`.  Returns what to print.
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
        "check" | "add" | "update" => (&["--config", "--tenant"], &[]),
        "suspend" | "resume" | "remove" | "people" => (&["--config", "--label"], &[]),
        "invite" => (&["--config", "--label", "--person"], &["--email"]),
        "remove-person" => (&["--config", "--label", "--person"], &[]),
        "remove-passkey" => (&["--config", "--label", "--person", "--passkey"], &[]),
        _ => return Err(usage().into()),
    };
    let arguments = Arguments::read(options, needs, may).ok_or_else(usage)?;
    let config_path = arguments.path("--config");
    let config = load_config(config_path)?;
    let t3_connect = service_config(&config).map_err(plain)?;
    if command == "init" {
        return init(config_path, &config).await;
    }
    let mut tenant = String::new();
    if needs.contains(&"--tenant") {
        let path = arguments.path("--tenant");
        tenant = fs::read_to_string(path)
            .map_err(|error| format!("could not read {}: {error}", path.display()))?;
        let settings = Operator::check(t3_connect, &tenant)?;
        let most = config.max_devices_per_user;
        if config.has_own_listeners()
            && usize::try_from(settings.max_tunnels_per_user).is_ok_and(|wanted| wanted > most)
        {
            return Err(format!(
                "max_tunnels_per_user is over max_devices_per_user = {most} in the relay's configuration"
            )
            .into());
        }
        if command == "check" {
            return Ok(format!("The settings of {} are valid.", settings.label));
        }
    }
    change(t3_connect, &config, command, &tenant, &arguments)
        .await
        .map_err(plain)
}

fn plain(error: StartupError) -> Box<dyn Error> {
    error
}

/// Do what needs the relay's Redis.  `tenant` is what a tenant's file says.
async fn change(
    t3_connect: &ServiceConfig,
    config: &ServeConfig,
    command: &str,
    tenant: &str,
    arguments: &Arguments,
) -> Result<String, StartupError> {
    let catalog = startup::open_catalog(config).await?;
    let store = open_store(config).await?;
    let operator = Operator::new(t3_connect.clone(), store, catalog);
    let (label, person) = (arguments.text("--label"), arguments.text("--person"));
    let done = match command {
        "add" => operator.add(tenant).await,
        "update" => operator.update(tenant).await,
        "suspend" => operator.suspend(&label).await,
        "resume" => operator.resume(&label).await,
        "remove" => operator.remove(&label).await,
        "people" => operator.list_people(&label).await,
        "invite" => {
            let email = arguments.text("--email");
            let email = Some(email.as_ref()).filter(|email| !email.is_empty());
            operator.invite(&label, &person, email).await
        }
        "remove-person" => operator.remove_person(&label, &person).await,
        "remove-passkey" => {
            let passkey = arguments.text("--passkey");
            operator.remove_passkey(&label, &person, &passkey).await
        }
        _ => operator.list().await,
    };
    Ok(done?)
}

/// Create what `serve` needs.  A relay with listeners of its own has its
/// namespace provisioned already; one for T3 Connect alone gets an empty one.
async fn init(path: &Path, config: &ServeConfig) -> Result<String, Box<dyn Error>> {
    let t3_connect = service_config(config).map_err(plain)?;
    let directory = t3_connect.state_dir.display();
    let mut lines = if State::exists(&t3_connect.state_dir) {
        State::load(&t3_connect.state_dir)?;
        format!("{directory} holds T3 Connect's keys already.")
    } else {
        State::create(&t3_connect.state_dir)?;
        format!(
            "Created T3 Connect's keys in {directory}. Keep a copy: without it every host has to be linked again."
        )
    };
    if config.has_own_listeners() || startup::open_catalog(config).await.is_ok() {
        return Ok(lines);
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
}
