//! Writes a fleet's credentials and configuration, and fills its catalog.
//!
//! Twice: `--step files` before Redis starts, `--step catalog` after.

use std::{collections::BTreeSet, net::Ipv4Addr, path::Path, sync::Arc, time::Duration};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use futures_util::{StreamExt, TryStreamExt, stream};
use serde_json::json;
use tunnel_catalog::{
    AddressAccess, CatalogFixture, CredentialRecord, FixtureDevice, GrantSpec, MembershipRecord,
    MembershipRole, PermissionSet, PrincipalIdentity, PublicAddress, RedisCatalog, RedisTlsOptions,
    ServiceSpec, TenantRecord, UserRecord,
};
use tunnel_connector::ConnectorToken;
use tunnel_public::{Operator, State, Store, StoreTls, identity::Person};
use tunnel_relay::{HTTP_FORWARD_OPERATION, HTTP_FORWARD_SERVICE_TYPE, ServeConfig, public};
use tunnel_test_harness::{
    CertificateProfile, FixturePki, OidcFixture, OidcTokenOptions, Validity,
};
use uuid::Uuid;

use crate::{Arguments, DOMAIN, Exit, Failure, Fleet, Kind, TENANT, exits_file};

const ISSUER: &str = "https://issuer.fleet.test/";
const AUDIENCE: &str = "agent-tunnel";
const CALLER: &str = "fleet-caller";
const OTHER: &str = "other-caller";
/// Who vouches for the people with T3 machines.  Nobody signs in.
const PEOPLE: &str = "https://people.fleet.test";
/// Also what the catalog's fleet page takes.
const DEVICES_PER_OWNER: usize = 16;
const MACHINES_PER_PERSON: usize = 40;

/// What the second step needs of the first.
#[derive(serde::Deserialize, serde::Serialize)]
struct Plan {
    redis_port: u16,
    namespace: String,
    incarnation: String,
}

pub async fn run(arguments: &Arguments) -> Result<(), Failure> {
    match arguments.get("step", String::new())?.as_str() {
        "files" => files(arguments),
        "catalog" => catalog(arguments).await,
        _ => Err("--step files or --step catalog".into()),
    }
}

/// A CA with a server certificate for these names, as PEM: CA, chain, key.
fn server(names: &[&str]) -> Result<[String; 3], Failure> {
    let (ca_key, key) = (rcgen::KeyPair::generate()?, rcgen::KeyPair::generate()?);
    let mut ca = rcgen::CertificateParams::default();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca.distinguished_name
        .push(rcgen::DnType::CommonName, "fleet CA");
    let ca = ca.self_signed(&ca_key)?;
    let issuer = rcgen::Issuer::from_ca_cert_der(ca.der(), &ca_key)?;
    let names: Vec<String> = names.iter().map(|&name| name.to_owned()).collect();
    let leaf = rcgen::CertificateParams::new(names)?.signed_by(&key, &issuer)?;
    Ok([ca.pem(), leaf.pem(), key.serialize_pem()])
}

/// During a crash run keep listeners below Linux's usual ephemeral range.
/// Otherwise an exit can take a relay port while the relay is down.
fn free_port(host: Ipv4Addr, crash: bool, used: &mut BTreeSet<u16>) -> Result<u16, Failure> {
    for _ in 0..100 {
        let port = if crash {
            20_000 + (Uuid::new_v4().as_u128() % 10_000) as u16
        } else {
            0
        };
        let Ok(listener) = std::net::TcpListener::bind((host, port)) else {
            continue;
        };
        let port = listener.local_addr()?.port();
        if used.insert(port) {
            return Ok(port);
        }
    }
    Err("no free port".into())
}

/// A named device listener can be reached on another interface. The wildcard
/// is only a bind address. Keep both the selected address and the name on the leaf.
fn device_listener(host: Ipv4Addr, device_host: &str) -> (Ipv4Addr, CertificateProfile) {
    let mut profile = CertificateProfile {
        validity: Validity::one_day(),
        ..CertificateProfile::server_with_loopback_ip("localhost")
    };
    if host != Ipv4Addr::LOCALHOST {
        profile.dns_names.push(host.to_string());
    }
    if device_host.is_empty() {
        return (host, profile);
    }
    if !profile.dns_names.iter().any(|name| name == device_host) {
        profile.dns_names.push(device_host.to_owned());
    }
    (Ipv4Addr::UNSPECIFIED, profile)
}

fn files(arguments: &Arguments) -> Result<(), Failure> {
    let directory = &arguments.directory;
    std::fs::create_dir_all(directory.join("redis"))?;
    std::fs::create_dir_all(directory.join("machines"))?;
    let write = |name: &str, text: &str| std::fs::write(directory.join(name), text);

    let host: Ipv4Addr = arguments.get("host", Ipv4Addr::LOCALHOST)?;
    if !host.is_loopback() && !host.is_private() {
        return Err("expected a private or loopback fleet address".into());
    }
    let device_host: String = arguments.get("device-host", String::new())?;
    let (device_ip, _) = device_listener(host, &device_host);
    let crash = arguments.get("mark", false)?;
    let mut used = BTreeSet::new();
    let mut port = |address| free_port(address, crash, &mut used);

    let [ca, chain, key] = server(&["localhost", "127.0.0.1", &format!("*.{DOMAIN}")])?;
    write("public-ca.pem", &ca)?;
    write("public.pem", &chain)?;
    write("public-key.pem", &key)?;

    let suffix = Uuid::new_v4().simple().to_string();
    let plan = Plan {
        redis_port: port(Ipv4Addr::LOCALHOST)?,
        namespace: format!("test-http-fleet-{suffix}"),
        incarnation: format!("fleet-{suffix}"),
    };
    let oidc = OidcFixture::new(ISSUER, AUDIENCE)?;
    write(
        "jwks.json",
        &json!({"keys": [{
            "kty": "RSA", "use": "sig", "alg": "RS256", "kid": oidc.key_id,
            "n": URL_SAFE_NO_PAD.encode(oidc.public_modulus()),
            "e": URL_SAFE_NO_PAD.encode(oidc.public_exponent()),
        }]})
        .to_string(),
    )?;
    let sign = |subject| {
        oidc.issue_with(
            subject,
            OidcTokenOptions {
                expires_in: Duration::from_secs(12 * 60 * 60),
                scope: Some("http:invoke".to_owned()),
                ..OidcTokenOptions::default()
            },
        )
    };
    let fleet = Fleet {
        host,
        consumer_port: port(host)?,
        device_port: port(device_ip)?,
        public_port: port(host)?,
        origin_port: port(Ipv4Addr::LOCALHOST)?,
        token: sign(CALLER)?,
        other_token: arguments
            .get("beside", false)?
            .then(|| sign(OTHER))
            .transpose()?,
    };
    write("fleet.json", &serde_json::to_string(&fleet)?)?;
    write("plan.json", &serde_json::to_string(&plan)?)?;
    let here = directory.display();
    write(
        "redis/redis.conf",
        &format!(
            "bind 127.0.0.1\nport 0\ntls-port {port}\ntls-cert-file {here}/public.pem\n\
             tls-key-file {here}/public-key.pem\ntls-ca-cert-file {here}/public-ca.pem\n\
             tls-auth-clients no\ntls-protocols \"TLSv1.3\"\nappendonly yes\n\
             appendfsync always\nno-appendfsync-on-rewrite no\nmaxmemory-policy noeviction\n\
             save \"\"\ndir {here}/redis\n",
            port = plan.redis_port,
        ),
    )?;
    let settings: String = arguments.get("settings", String::new())?;
    write(
        "relay.toml",
        &format!(
            r#"{settings}
consumer_bind = "{host}:{consumer}"
device_bind = "{device_ip}:{device}"
device_masque = true
oidc_issuer = "{ISSUER}"
oidc_audience = ["{AUDIENCE}"]
oidc_jwks_path = "{here}/jwks.json"
redis_url = "rediss://localhost:{redis}/0"
redis_tls_root_ca_path = "{here}/public-ca.pem"
redis_namespace = "{namespace}"
deployment_incarnation = "{incarnation}"
redis_restart_continuity_seconds = 5
node_id = "relay-fleet"
device_tls_cert_chain = "{here}/device-server.pem"
device_tls_private_key = "{here}/device-server-key.pem"
device_tls_client_ca = "{here}/device-ca.pem"
consumer_tls_cert_chain = "{here}/public.pem"
consumer_tls_private_key = "{here}/public-key.pem"
[http_forward]
profiles = ["http-proxy-v1"]
[public]
domain = "{DOMAIN}"
bind = "{host}:{public}"
public_port = {public}
tls_cert_chain = "{here}/public.pem"
tls_private_key = "{here}/public-key.pem"
state_dir = "{here}/state"
"#,
            consumer = fleet.consumer_port,
            device = fleet.device_port,
            public = fleet.public_port,
            redis = plan.redis_port,
            namespace = plan.namespace,
            incarnation = plan.incarnation,
        ),
    )?;
    Ok(())
}

fn at(time: time::OffsetDateTime) -> Result<DateTime<Utc>, Failure> {
    DateTime::from_timestamp(time.unix_timestamp(), 0).ok_or_else(|| "a time".into())
}

fn lines(directory: &Path, kind: Kind, exits: &[Exit]) -> Result<(), Failure> {
    let mut text = String::new();
    for exit in exits {
        text += &serde_json::to_string(exit)?;
        text.push('\n');
    }
    Ok(std::fs::write(directory.join(exits_file(kind)), text)?)
}

async fn catalog(arguments: &Arguments) -> Result<(), Failure> {
    let directory = arguments.directory.clone();
    let plan: Plan = serde_json::from_slice(&std::fs::read(directory.join("plan.json"))?)?;
    let ca = std::fs::read(directory.join("public-ca.pem"))?;
    let url = format!("rediss://localhost:{}/0", plan.redis_port);
    let tls = || RedisTlsOptions::with_root_cert_pem(ca.clone());

    let tenant_id = Uuid::new_v4();
    let caller = UserRecord {
        user_id: Uuid::new_v4(),
        display_name: "Fleet caller".into(),
    };
    let fleet = arguments.fleet()?;
    let mut first = RedisCatalog::connect_with_tls(&url, &plan.namespace, tls()).await?;
    first.configure_deployment_incarnation(&plan.incarnation)?;
    first.activate_first_deployment_incarnation().await?;
    first
        .provision_initial_catalog(&CatalogFixture {
            tenants: vec![TenantRecord {
                tenant_id,
                display_name: "Fleet".into(),
                active: true,
            }],
            // --beside uses two sign-ins of the same user with the same grants.
            identities: std::iter::once(CALLER)
                .chain(fleet.other_token.as_ref().map(|_| OTHER))
                .map(|subject| PrincipalIdentity {
                    issuer: ISSUER.into(),
                    subject: subject.into(),
                    user_id: caller.user_id,
                })
                .collect(),
            memberships: vec![MembershipRecord {
                tenant_id,
                user_id: caller.user_id,
                role: MembershipRole::Member,
                active: true,
            }],
            users: vec![caller.clone()],
            ..CatalogFixture::default()
        })
        .await?;
    let catalog = RedisCatalog::connect_with_tls_and_deployment_incarnation(
        &url,
        &plan.namespace,
        &plan.incarnation,
        tls(),
    )
    .await?;

    let pki = Arc::new(FixturePki::new()?);
    let device_host: String = arguments.get("device-host", String::new())?;
    let (_, profile) = device_listener(fleet.host, &device_host);
    let server = pki.issue(profile)?;
    let write = |name: &str, text: &str| std::fs::write(directory.join(name), text);
    write("device-server-ca.pem", &pki.server_ca.certificate_pem)?;
    write("device-ca.pem", &pki.device_ca.certificate_pem)?;
    write(
        "device-server.pem",
        &(server.certificate_pem + &pki.server_ca.certificate_pem),
    )?;
    write("device-server-key.pem", &server.private_key_pem)?;

    for kind in [Kind::WebSocket, Kind::MasqueH2, Kind::Masque] {
        let count = arguments.get(kind.name(), 0)?;
        let exits = own(&catalog, &pki, (tenant_id, caller.user_id), count).await?;
        lines(&directory, kind, &exits)?;
        eprintln!("prepared {} {}", exits.len(), kind.name());
    }

    let config = ServeConfig::parse(&std::fs::read_to_string(directory.join("relay.toml"))?)
        .map_err(|error| error.to_string())?;
    let table = config.public.clone().ok_or("no [public] table")?;
    State::create(&table.state_dir).map_err(|error| error.to_string())?;
    std::fs::create_dir_all(directory.join("state/secrets"))?;
    let state = State::load(&table.state_dir).map_err(|error| error.to_string())?;
    let store = Store::connect(
        &url,
        &plan.namespace,
        StoreTls {
            root_cert_pem: Some(ca.clone()),
            client_identity_pem: None,
        },
    )
    .await
    .map_err(|error| error.to_string())?;
    let operator = Operator::new(
        table.clone(),
        store.clone(),
        catalog.clone(),
        public::adapters(),
    );
    operator
        .add(&format!(
            "label = \"{TENANT}\"\nname = \"Fleet\"\nmax_tunnels_per_user = 64\n\
             [provider]\nissuer = \"{PEOPLE}\"\nclient_id = \"fleet\"\n[access]\nany_user = true\n\
             [adapter]\nkind = \"t3-connect\"\nweb_origins = [\"https://app.example.test\"]\n"
        ))
        .await?;
    let count: usize = arguments.get(Kind::T3.name(), 0)?;
    let exits = machines(&catalog, &store, &state, &table, count, arguments).await?;
    lines(&directory, Kind::T3, &exits)?;
    eprintln!("prepared {} t3", exits.len());
    Ok(())
}

/// Exits with certificates, sixteen of a person, which the caller may use.
async fn own(
    catalog: &RedisCatalog,
    pki: &Arc<FixturePki>,
    (tenant_id, caller): (Uuid, Uuid),
    count: usize,
) -> Result<Vec<Exit>, Failure> {
    let mut exits = Vec::with_capacity(count);
    let mut left = count;
    while left > 0 {
        let page = left.min(DEVICES_PER_OWNER);
        left -= page;
        let owner = Uuid::new_v4();
        let issued: Vec<_> = stream::iter(0..page)
            .map(|_| {
                let pki = pki.clone();
                async move {
                    let device = Uuid::new_v4();
                    let material = tokio::task::spawn_blocking(move || {
                        pki.issue(CertificateProfile {
                            validity: Validity::one_day(),
                            ..CertificateProfile::device(tenant_id, device)
                        })
                    })
                    .await??;
                    Ok::<_, Failure>((device, material))
                }
            })
            .buffered(page)
            .try_collect()
            .await?;
        let mut rows = Vec::with_capacity(page);
        for (device_id, material) in issued {
            let service_id = Uuid::new_v4();
            rows.push((
                FixtureDevice {
                    tenant_id,
                    device_id,
                    owner_user_id: owner,
                    display_name: "Fleet exit".into(),
                    active: true,
                    last_seen_at: None,
                },
                CredentialRecord {
                    tenant_id,
                    device_id,
                    credential_id: Uuid::new_v4(),
                    spki_fingerprint: material.spki_fingerprint_sha256()?,
                    serial: None,
                    not_before: at(material.not_before)?,
                    expires_at: at(material.not_after)?,
                    revoked_at: None,
                    active: true,
                },
                ServiceSpec {
                    tenant_id,
                    device_id,
                    service_id,
                    service_type: HTTP_FORWARD_SERVICE_TYPE.into(),
                    display_name: "Fleet proxy".into(),
                    capabilities: json!({
                        "operations": [HTTP_FORWARD_OPERATION],
                        "http_forward_profile": "http-proxy-v1",
                    }),
                    version: 1,
                    active: true,
                },
                GrantSpec {
                    tenant_id,
                    principal_id: caller,
                    device_id,
                    service_id,
                    permissions: PermissionSet {
                        operations: BTreeSet::from([HTTP_FORWARD_OPERATION.to_owned()]),
                    },
                    constraints: json!({}),
                    expires_at: None,
                    active: true,
                },
            ));
            exits.push(Exit::Own {
                device: device_id,
                service: service_id,
                certificate: material.certificate_pem + &pki.device_ca.certificate_pem,
                key: material.private_key_pem,
            });
        }
        catalog
            .add_fleet_fixture_page(
                &UserRecord {
                    user_id: owner,
                    display_name: "Fleet owner".into(),
                },
                &PrincipalIdentity {
                    issuer: "urn:relay-fleet".into(),
                    subject: owner.to_string(),
                    user_id: owner,
                },
                &MembershipRecord {
                    tenant_id,
                    user_id: owner,
                    role: MembershipRole::Member,
                    active: true,
                },
                &rows,
            )
            .await?;
    }
    Ok(exits)
}

/// Addresses for T3 Code, as linking a machine makes them, and what its
/// connector joins with.
async fn machines(
    catalog: &RedisCatalog,
    store: &Store,
    state: &State,
    table: &tunnel_public::ServiceConfig,
    count: usize,
    arguments: &Arguments,
) -> Result<Vec<Exit>, Failure> {
    let origin_port = arguments.fleet()?.origin_port;
    let directory = store.directory().await.map_err(|error| error.to_string())?;
    let tenant = directory.tenants.get(TENANT).ok_or("no tenant")?.id;
    let keys = state
        .tenant(tenant, 1, None)
        .map_err(|error| error.to_string())?;
    let mut exits = Vec::with_capacity(count);
    let people = store.of_tenant(tenant);
    for index in 0..count {
        let account = format!("person-{}", index / MACHINES_PER_PERSON);
        if index % MACHINES_PER_PERSON == 0 {
            let person = Person {
                issuer: PEOPLE.into(),
                subject: account.clone(),
                verified: Vec::new(),
                unverified: None,
                email: None,
                name: None,
                picture: None,
                seen_at: Utc::now().timestamp(),
                signed_out_at: 0,
            };
            people
                .save(&account, &person, None)
                .await
                .map_err(|error| error.to_string())?;
        }
        let address = PublicAddress {
            tenant_id: tenant,
            device_id: Uuid::new_v4(),
            name: format!("m{index}"),
            account,
            origin_host: "127.0.0.1".into(),
            origin_port,
            access: AddressAccess::Service,
            hold: String::new(),
            generation: 1,
        };
        let added = catalog.add_public_address(&address, 64).await?;
        if added != tunnel_catalog::AddressAddition::Added {
            return Err(format!("{}: {added:?}", address.name).into());
        }
        let token = ConnectorToken {
            server: table.origin(TENANT),
            tunnel_id: address.device_id,
            secret: keys.connector_secret(address.device_id),
        };
        exits.push(Exit::T3 {
            name: address.name,
            token: token.encode(),
        });
    }
    Ok(exits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_bind_and_certificate_agree_for_named_and_selected_addresses() {
        let local = Ipv4Addr::LOCALHOST;
        let private = Ipv4Addr::new(10, 1, 2, 3);
        let any = Ipv4Addr::UNSPECIFIED;
        for (host, name, bind, extra) in [
            (local, "", local, vec![]),
            (local, "device.test", any, vec!["device.test"]),
            (private, "", private, vec!["10.1.2.3"]),
            (private, "device.test", any, vec!["10.1.2.3", "device.test"]),
            (private, "10.1.2.3", any, vec!["10.1.2.3"]),
        ] {
            let (address, profile) = device_listener(host, name);
            let mut names = vec!["localhost", "127.0.0.1"];
            names.extend(extra);
            assert_eq!(address, bind, "{host} {name}");
            assert_eq!(profile.dns_names, names, "{host} {name}");
        }
    }
}
