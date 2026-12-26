//! Machines with T3 Code: a customer, an address for each machine as linking
//! it makes one, and the connector that T3 Code starts there.

use std::{fs, path::Path, sync::Arc, time::Instant};

use chrono::Utc;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tunnel_catalog::{AddressAccess, AddressAddition, PublicAddress};
use tunnel_connector::ConnectorToken;
use tunnel_exit_node::connector::{self, ConnectorOptions, Event, Observer};
use tunnel_public::{Operator, State, Store, StoreTls, identity::Person};
use tunnel_relay::{ServeConfig, public};
use uuid::Uuid;

use super::{
    exits::Exit,
    group::{Group, Shared, private_directory},
    run::Outcome,
};

/// Below which every machine's name is.  T3's connector looks names up, so
/// this computer has to know `relay.groups.test` and `home.groups.test`.
pub const DOMAIN: &str = "groups.test";
pub const TENANT: &str = "home";
const PEOPLE: &str = "https://people.groups.test";
const OF_A_PERSON: usize = 40;

fn text(error: impl std::fmt::Display) -> String {
    error.to_string()
}

/// The certificate of the public names, which every group shares.
pub fn write_certificate(shared: &Shared) -> Outcome {
    let (ca_key, key) = (
        rcgen::KeyPair::generate().map_err(text)?,
        rcgen::KeyPair::generate().map_err(text)?,
    );
    let mut ca = rcgen::CertificateParams::default();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = ca.self_signed(&ca_key).map_err(text)?;
    let issuer = rcgen::Issuer::from_ca_cert_der(ca.der(), &ca_key).map_err(text)?;
    let leaf = rcgen::CertificateParams::new(vec![format!("*.{DOMAIN}")]).map_err(text)?;
    let leaf = leaf.signed_by(&key, &issuer).map_err(text)?;
    shared.write("public-ca.pem", ca.pem().as_bytes())?;
    shared.write("public.pem", leaf.pem().as_bytes())?;
    shared.write("public.key", key.serialize_pem().as_bytes())?;
    Ok(())
}

/// The `[public]` table of one relay.
pub fn table(shared: &Shared, bind: std::net::SocketAddr, port: u16, state: &Path) -> String {
    let directory = shared.directory.display();
    format!(
        r#"
[public]
domain = "{DOMAIN}"
bind = "{bind}"
public_port = {port}
tls_cert_chain = "{directory}/public.pem"
tls_private_key = "{directory}/public.key"
state_dir = "{state}"
"#,
        state = state.display()
    )
}

/// Make the keys of all public names, before any relay starts, and give them
/// to each.
pub fn prepare(group: &Group) -> Outcome {
    group.run_relay(0, &["public", "init"])?;
    private_directory(&group.public_state(0).join("secrets"))?;
    for relay in 1..group.relays.len() {
        copy(&group.public_state(0), &group.public_state(relay))?;
    }
    Ok(())
}

/// Add the customer and `count` machines.  What comes back is each machine's name and token.
pub async fn register(
    shared: &Shared,
    group: &Group,
    count: usize,
    origin: u16,
) -> Outcome<Vec<(String, String)>> {
    let config = fs::read_to_string(group.config(0)).map_err(text)?;
    let table = ServeConfig::parse(&config).map_err(text)?;
    let table = table.public.ok_or("no [public] table")?;
    let state = State::load(&table.state_dir).map_err(text)?;
    let ca = fs::read(shared.path("redis-ca.pem")).map_err(text)?;
    let tls = StoreTls {
        root_cert_pem: Some(ca),
        client_identity_pem: None,
    };
    let store = Store::connect(&group.redis_url(), group.namespace(), tls).await;
    let store = store.map_err(text)?;
    let catalog = group.catalog.as_ref().clone();
    let operator = Operator::new(table.clone(), store.clone(), catalog, public::adapters());
    let customer = format!(
        "label = \"{TENANT}\"\nname = \"Groups\"\nmax_tunnels_per_user = 64\n\
         [provider]\nissuer = \"{PEOPLE}\"\nclient_id = \"groups\"\n[access]\nany_user = true\n\
         [adapter]\nkind = \"t3-connect\"\nweb_origins = [\"https://app.example.test\"]\n"
    );
    operator.add(&customer).await.map_err(text)?;
    let directory = store.directory().await.map_err(text)?;
    let tenant = directory.tenants.get(TENANT).ok_or("no customer")?.id;
    let keys = state.tenant(tenant, 1, None).map_err(text)?;
    let people = store.of_tenant(tenant);
    let mut machines = Vec::new();
    for index in 0..count {
        let account = format!("person-{}", index / OF_A_PERSON);
        if index % OF_A_PERSON == 0 {
            let person = Person {
                issuer: PEOPLE.to_owned(),
                subject: account.clone(),
                verified: Vec::new(),
                unverified: None,
                email: None,
                name: None,
                picture: None,
                seen_at: Utc::now().timestamp(),
                signed_out_at: 0,
            };
            people.save(&account, &person, None).await.map_err(text)?;
        }
        let address = PublicAddress {
            tenant_id: tenant,
            device_id: Uuid::new_v4(),
            name: format!("m{index}"),
            account,
            origin_host: "127.0.0.1".to_owned(),
            origin_port: origin,
            access: AddressAccess::Service,
            hold: String::new(),
            generation: 1,
        };
        let added = group.catalog.add_public_address(&address, 64).await;
        if added.map_err(text)? != AddressAddition::Added {
            return Err(format!("{} was not added", address.name));
        }
        let token = ConnectorToken {
            server: table.origin(TENANT),
            tunnel_id: address.device_id,
            secret: keys.connector_secret(address.device_id),
        };
        machines.push((
            format!("{}--{TENANT}.{DOMAIN}", address.name),
            token.encode(),
        ));
    }
    Ok(machines)
}

fn copy(from: &Path, to: &Path) -> Outcome {
    private_directory(to)?;
    for entry in fs::read_dir(from).map_err(text)? {
        let entry = entry.map_err(text)?;
        let to = to.join(entry.file_name());
        if entry.file_type().map_err(text)?.is_dir() {
            copy(&entry.path(), &to)?;
        } else {
            // With the same mode, which the relay checks.
            fs::copy(entry.path(), to).map_err(text)?;
        }
    }
    Ok(())
}

struct Told(mpsc::UnboundedSender<Result<bool, String>>);

impl Observer for Told {
    fn event(&self, event: &Event) {
        let _ = match event {
            Event::Connected { .. } => self.0.send(Ok(true)),
            Event::Disconnected { .. } => self.0.send(Ok(false)),
            Event::Rejected { code } => self.0.send(Err(format!("rejected: {code:?}"))),
            _ => Ok(()),
        };
    }

    fn note(&self, text: &str) {
        let _ = self.0.send(Err(text.to_owned()));
    }
}

/// Hold one machine's connection until `stop`, as T3 Code's connector does.
pub async fn hold(
    exit: Arc<Exit>,
    token: String,
    directory: std::path::PathBuf,
    ca: std::path::PathBuf,
    start: Instant,
    stop: CancellationToken,
) {
    let options = options(token, directory, ca);
    let (told, mut hears) = mpsc::unbounded_channel();
    let running = connector::run(options, Arc::new(Told(told)), stop);
    tokio::pin!(running);
    loop {
        tokio::select! {
            ended = &mut running => {
                eprintln!("a machine ended for good: {ended:?}");
                exit.is_ready(false, start);
                return;
            }
            Some(told) = hears.recv() => match told {
                Ok(ready) => exit.is_ready(ready, start),
                Err(text) => {
                    exit.failed();
                    eprintln!("a machine: {text}");
                }
            },
        }
    }
}

fn options(
    token: String,
    state_dir: std::path::PathBuf,
    ca: std::path::PathBuf,
) -> ConnectorOptions {
    ConnectorOptions {
        token,
        state_dir,
        extra_ca_file: Some(ca),
        proxy: None,
        allow_file: None,
        sealing: None,
    }
}
