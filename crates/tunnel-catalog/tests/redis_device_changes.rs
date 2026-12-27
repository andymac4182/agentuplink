//! M6-C900: what a relay that asks for changed devices hears of each writer.
//!
//! For every operation the test compares the raw records of the devices that
//! were there before with those after it.  If one differs, the answer has to
//! name it or say that it may be any; if none does, the answer has to be
//! empty, or an idle relay would read all its devices for nothing.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use chrono::{Duration, Utc};
use tunnel_catalog::{
    AddressAccess, Catalog, CatalogFixture, CredentialRecord, DeviceChangeMark, DeviceChanges,
    FixtureDevice, GrantSpec, MembershipRecord, MembershipRole, OwnerClaimRequest, PermissionSet,
    PrincipalIdentity, PublicAddress, RedisCatalog, ServiceSpec, TenantRecord, UserRecord,
};
use uuid::Uuid;

const INCARNATION: &str = "device-changes";

/// The operation below that runs each script which says that it left known
/// devices alone, or names the one that it changed.
const RUN_BY: &[(&str, &str)] = &[
    ("SCRIPT_CLAIM_OWNER_BODY", "claim_owner"),
    ("SCRIPT_UPSERT_GRANT_BODY", "upsert_grant"),
    ("SCRIPT_REVOKE_GRANT_BODY", "revoke_grant"),
    ("SCRIPT_ADD_USER_BODY", "add_user"),
    ("SCRIPT_ADD_DEVICE_BODY", "add_device"),
    ("SCRIPT_ADD_SERVICE_BODY", "add_service"),
    (
        "SCRIPT_REPLACE_SERVICE_CAPABILITIES_BODY",
        "replace_service_capabilities",
    ),
    ("SCRIPT_ADD_ADDRESS_BODY", "add_public_address"),
    ("SCRIPT_MOVE_ADDRESS_BODY", "move_public_address"),
    ("SCRIPT_BEGIN_REBUILD", "rebuild_exit_node_group_index"),
    ("SCRIPT_REVOKE_DEVICE_BODY", "revoke_device"),
    ("SCRIPT_REVOKE_CREDENTIAL_BODY", "revoke_credential"),
    ("SCRIPT_ADD_CREDENTIAL_BODY", "add_credential"),
    ("SCRIPT_REPLACE_DEVICE_KEY_BODY", "replace_device_key"),
];

/// A script that writes fails a test of `device_changes.rs` until it is in
/// `WRITERS` there, and one that is there as `Kept` or `Named` fails this one
/// until it runs below, where the records themselves are compared. So nobody's
/// word is taken for what a script changes.
#[test]
fn every_script_that_says_what_it_changes_is_run_against_redis() {
    let source = include_str!("../src/redis/device_changes.rs");
    let claims: BTreeSet<_> = source
        .lines()
        .filter_map(|line| {
            let line = line.trim().strip_prefix("(\"SCRIPT")?;
            let (name, writes) = line.split_once("\", ")?;
            ["Kept),", "Named),"].contains(&writes).then_some(name)
        })
        .map(|name| format!("SCRIPT{name}"))
        .collect();
    let run: BTreeSet<_> = RUN_BY.iter().map(|(name, _)| name.to_string()).collect();
    assert!(claims.len() > 10);
    assert_eq!(claims, run);
}

fn url() -> String {
    std::env::var("TUNNEL_CATALOG_REDIS_URL").expect("TUNNEL_CATALOG_REDIS_URL")
}

fn credential(tenant_id: Uuid, device_id: Uuid) -> CredentialRecord {
    let credential_id = Uuid::new_v4();
    let simple = credential_id.simple();
    CredentialRecord {
        tenant_id,
        device_id,
        credential_id,
        spki_fingerprint: format!("{simple}{simple}"),
        serial: Some("serial".into()),
        not_before: Utc::now() - Duration::minutes(1),
        expires_at: Utc::now() + Duration::hours(2),
        revoked_at: None,
        active: true,
    }
}

/// A catalog with four devices of one tenant.
struct Bed {
    catalog: Arc<RedisCatalog>,
    connection: redis::aio::MultiplexedConnection,
    prefix: String,
    tenant: Uuid,
    user: Uuid,
    credentials: Vec<CredentialRecord>,
    services: Vec<ServiceSpec>,
    mark: Option<DeviceChangeMark>,
    /// The operations that were compared.
    compared: BTreeSet<String>,
}

type Records = BTreeMap<String, BTreeMap<String, String>>;

impl Bed {
    async fn new() -> Self {
        let (tenant, user) = (Uuid::new_v4(), Uuid::new_v4());
        let devices: Vec<_> = (0..4).map(|_| Uuid::new_v4()).collect();
        let credentials: Vec<_> = devices.iter().map(|&id| credential(tenant, id)).collect();
        let service = |device_id| ServiceSpec {
            tenant_id: tenant,
            device_id,
            service_id: Uuid::new_v4(),
            service_type: "echo".into(),
            display_name: "Echo".into(),
            capabilities: serde_json::json!({"operations":["echo:invoke"]}),
            version: 1,
            active: true,
        };
        let services: Vec<_> = devices.iter().map(|&device| service(device)).collect();
        let namespace = format!("test-changes-{}", Uuid::new_v4().simple());
        let catalog = RedisCatalog::connect_for_recovery(&url(), &namespace, INCARNATION)
            .await
            .expect("connect to Redis");
        let activated = catalog.activate_deployment_incarnation().await;
        activated.expect("activate");
        let fixture = CatalogFixture {
            tenants: vec![TenantRecord {
                tenant_id: tenant,
                display_name: "tenant".into(),
                active: true,
            }],
            users: vec![UserRecord {
                user_id: user,
                display_name: "owner".into(),
            }],
            identities: vec![PrincipalIdentity {
                issuer: "https://changes.invalid/".into(),
                subject: "owner".into(),
                user_id: user,
            }],
            memberships: vec![MembershipRecord {
                tenant_id: tenant,
                user_id: user,
                role: MembershipRole::Member,
                active: true,
            }],
            devices: devices
                .iter()
                .map(|&device_id| FixtureDevice {
                    tenant_id: tenant,
                    device_id,
                    owner_user_id: user,
                    display_name: "device".into(),
                    active: true,
                    last_seen_at: None,
                })
                .collect(),
            credentials: credentials.clone(),
            services: services.clone(),
            grants: Vec::new(),
        };
        catalog.seed_fixture(&fixture).await.expect("seed");
        let client = redis::Client::open(url()).expect("open Redis");
        let connection = client.get_multiplexed_async_connection().await;
        let mut bed = Self {
            catalog: Arc::new(catalog),
            connection: connection.expect("connect to Redis"),
            prefix: format!("tunnel-catalog:{namespace}:"),
            tenant,
            user,
            credentials,
            services,
            mark: None,
            compared: BTreeSet::new(),
        };
        // The first answer of all can say nothing of what changed.
        assert_eq!(bed.ask().await.devices, None);
        assert_eq!(bed.ask().await.devices, Some(vec![]));
        bed
    }

    fn device(&self, index: usize) -> Uuid {
        self.credentials[index].device_id
    }

    async fn ask(&mut self) -> DeviceChanges {
        let answer = self.catalog.device_changes(self.mark.as_ref()).await;
        let answer = answer.expect("an answer").expect("a number");
        self.mark = Some(answer.mark.clone());
        answer
    }

    async fn raw<T: redis::FromRedisValue>(&mut self, command: &str, args: &[&str]) -> T {
        let mut line = redis::cmd(command);
        line.arg(args);
        line.query_async(&mut self.connection).await.expect(command)
    }

    /// What a relay's admission of each device rests on.  When a device was
    /// last seen and its owner epoch are not part of it.
    async fn records(&mut self) -> Records {
        let mut records = Records::new();
        for kind in ["device", "credential"] {
            let pattern = format!("{}{kind}:*", self.prefix);
            let keys: Vec<String> = self.raw("KEYS", &[&pattern]).await;
            for key in keys {
                if self.raw::<String>("TYPE", &[&key]).await != "hash" {
                    continue;
                }
                let mut fields: BTreeMap<String, String> = self.raw("HGETALL", &[&key]).await;
                fields.remove("last_seen_at_us");
                fields.remove("owner_epoch");
                records.insert(key, fields);
            }
        }
        records
    }

    async fn generation(&mut self) -> String {
        let key = format!("{}meta:catalog_generation", self.prefix);
        self.raw("GET", &[&key]).await
    }

    /// Compare what the operation did with what a relay hears of it.
    async fn check(&mut self, before: &Records, what: &str) -> DeviceChanges {
        self.compared.insert(what.to_owned());
        let number = self.generation().await;
        let value: u64 = number.parse().expect("a generation");
        assert_eq!(number, value.to_string(), "{what}");
        let after = self.records().await;
        let known: BTreeSet<_> = before
            .iter()
            .filter(|(key, fields)| after.get(*key) != Some(*fields))
            .map(|(key, _)| key)
            .collect();
        let answer = self.ask().await;
        assert!(!answer.more);
        if let Some(named) = &answer.devices {
            for key in &known {
                let named = named.iter().any(|(tenant, device)| {
                    key.contains(&tenant.to_string()) && key.contains(&device.to_string())
                });
                assert!(named, "{what} changed {key} and does not say so");
            }
            assert_eq!(named.is_empty(), known.is_empty(), "{what}: {named:?}");
        }
        // Nothing is said twice.
        assert_eq!(self.ask().await.devices, Some(vec![]), "{what}");
        answer
    }

    async fn end(self) {
        let cleaned = self.catalog.cleanup_fixture_namespace().await;
        cleaned.expect("clean up");
    }
}

/// Run an operation and give back what the relay hears.
macro_rules! hears {
    ($bed:ident, $what:literal, $operation:expr) => {{
        let before = $bed.records().await;
        $operation.await.expect($what);
        $bed.check(&before, $what).await.devices
    }};
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL"]
async fn every_writer_names_the_devices_it_changed_and_no_other_moves_the_number() {
    let mut bed = Bed::new().await;
    let catalog = Arc::clone(&bed.catalog);
    let (tenant, user) = (bed.tenant, bed.user);
    let now = Utc::now();
    let nothing = Some(vec![]);
    let only = |device| Some(vec![(tenant, device)]);

    // What a join, a renewal, a permission and a new record do.
    let claim = OwnerClaimRequest {
        deployment_incarnation: INCARNATION.into(),
        tenant_id: tenant,
        device_id: bed.device(0),
        node_id: "node".into(),
        boot_id: "boot".into(),
        session_id: "session".into(),
        lease_expires_at: now + Duration::seconds(20),
    };
    let before = bed.records().await;
    let token = catalog.claim_owner(&claim).await.expect("claim").token;
    assert_eq!(bed.check(&before, "claim_owner").await.devices, nothing);
    let until = now + Duration::seconds(28);
    assert_eq!(
        hears!(bed, "renew_owner", catalog.renew_owner(&token, until)),
        nothing
    );
    assert_eq!(
        hears!(bed, "release_owner", catalog.release_owner(&token)),
        nothing
    );
    let grant = GrantSpec {
        tenant_id: tenant,
        principal_id: user,
        device_id: bed.device(0),
        service_id: bed.services[0].service_id,
        permissions: PermissionSet {
            operations: BTreeSet::from(["echo:invoke".into()]),
        },
        constraints: serde_json::json!({}),
        expires_at: None,
        active: true,
    };
    assert_eq!(
        hears!(bed, "upsert_grant", catalog.upsert_grant(&grant)),
        nothing
    );
    let (device, service) = (grant.device_id, grant.service_id);
    let revoked = catalog.revoke_grant(tenant, user, device, service, now);
    assert_eq!(hears!(bed, "revoke_grant", revoked), nothing);
    let mut service = bed.services[0].clone();
    service.service_id = Uuid::new_v4();
    assert_eq!(
        hears!(bed, "add_service", catalog.add_service(&service)),
        nothing
    );
    let quiet = serde_json::json!({"operations":["echo:invoke"],"quiet":true});
    let replaced = catalog.replace_service_capabilities(&service, &quiet);
    assert_eq!(
        hears!(bed, "replace_service_capabilities", replaced),
        nothing
    );
    let person = UserRecord {
        user_id: Uuid::new_v4(),
        display_name: "another".into(),
    };
    let identity = |subject: &str| PrincipalIdentity {
        issuer: "https://changes.invalid/".into(),
        subject: subject.into(),
        user_id: person.user_id,
    };
    let member = |tenant_id| MembershipRecord {
        tenant_id,
        user_id: person.user_id,
        role: MembershipRole::Member,
        active: true,
    };
    let (known, member_here) = (identity("another"), member(tenant));
    let added = catalog.add_user(&person, &known, &member_here);
    assert_eq!(hears!(bed, "add_user", added), nothing);
    let new = credential(tenant, Uuid::new_v4());
    let new_device = FixtureDevice {
        tenant_id: tenant,
        device_id: new.device_id,
        owner_user_id: user,
        display_name: "new".into(),
        active: true,
        last_seen_at: None,
    };
    let added = catalog.add_device(&new_device, &new);
    assert_eq!(hears!(bed, "add_device", added), nothing);
    let address = PublicAddress {
        tenant_id: tenant,
        // One that has not joined.
        device_id: Uuid::new_v4(),
        name: "laptop".into(),
        account: "someone@example.test".into(),
        origin_host: "127.0.0.1".into(),
        origin_port: 3773,
        access: AddressAccess::Service,
        hold: String::new(),
        generation: 1,
    };
    let added = catalog.add_public_address(&address, 2);
    assert_eq!(hears!(bed, "add_public_address", added), nothing);
    let to = ("127.0.0.1", 4000);
    let moved = catalog.move_public_address(tenant, address.device_id, to);
    assert_eq!(hears!(bed, "move_public_address", moved), nothing);
    let built = catalog.rebuild_exit_node_group_index();
    assert_eq!(hears!(bed, "rebuild_exit_node_group_index", built), nothing);

    // What ends or changes an identity.
    let first = bed.credentials[0].clone();
    let ended = catalog.revoke_credential(tenant, device, first.credential_id, now);
    assert_eq!(hears!(bed, "revoke_credential", ended), only(device));
    let device = bed.device(1);
    assert_eq!(
        hears!(
            bed,
            "revoke_device",
            catalog.revoke_device(tenant, device, now)
        ),
        only(device)
    );
    let old = bed.credentials[2].clone();
    let next = credential(tenant, old.device_id);
    let until = now + Duration::minutes(5);
    let handed = catalog.add_credential(user, old.credential_id, &next, until);
    assert_eq!(hears!(bed, "add_credential", handed), only(old.device_id));
    let device = bed.device(3);
    let next = credential(tenant, device);
    let replaced = catalog.replace_device_key(&next);
    assert_eq!(hears!(bed, "replace_device_key", replaced), only(device));
    for (script, operation) in RUN_BY {
        assert!(bed.compared.contains(*operation), "{script} did not run");
    }
    bed.end().await;
}

/// A restarted Redis is refused by comparing generations as text, the shorter
/// one first: a zero in front would pass an older copy for a newer one.
#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL"]
async fn the_number_is_written_without_a_zero_in_front() {
    let mut bed = Bed::new().await;
    let catalog = Arc::clone(&bed.catalog);
    let key = format!("{}meta:catalog_generation", bed.prefix);
    let mut service = bed.services[0].clone();
    for (from, to) in [
        ("9", "10"),
        ("99", "100"),
        ("0009", "10"),
        ("00", "1"),
        ("999999999999999", "1000000000000000"),
        ("18446744073709551614", "18446744073709551615"),
    ] {
        let _: String = bed.raw("SET", &[&key, from]).await;
        service.service_id = Uuid::new_v4();
        catalog.add_service(&service).await.expect("add_service");
        assert_eq!(bed.generation().await, to);
    }
    // At the end of its range it stands still instead of going back.
    service.service_id = Uuid::new_v4();
    assert!(catalog.add_service(&service).await.is_err());
    assert_eq!(bed.generation().await, "18446744073709551615");
    bed.end().await;
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL"]
async fn a_change_that_was_not_noted_may_be_any_device() {
    let mut bed = Bed::new().await;
    let generation = format!("{}meta:catalog_generation", bed.prefix);
    let kept = format!("{}coord:device_changes:kept", bed.prefix);
    let entries = format!("{}coord:device_changes", bed.prefix);
    let device = format!("{}device:{}:{}", bed.prefix, bed.tenant, bed.device(0));
    let grant = |bed: &Bed, at: usize| GrantSpec {
        tenant_id: bed.tenant,
        principal_id: bed.user,
        device_id: bed.device(at),
        service_id: bed.services[at].service_id,
        permissions: PermissionSet {
            operations: BTreeSet::from(["echo:invoke".into()]),
        },
        constraints: serde_json::json!({}),
        expires_at: None,
        active: true,
    };
    // An older relay or tool, whose scripts advance the generation alone.
    let before = bed.records().await;
    let _: () = bed.raw("HSET", &[&device, "active", "0"]).await;
    let _: () = bed.raw("INCR", &[&generation]).await;
    assert_eq!(bed.check(&before, "an older writer").await.devices, None);
    // The operator's word that one was changed by hand.
    bed.catalog.recheck_devices().await.expect("recheck");
    assert_eq!(bed.ask().await.devices, None);
    // One between two that say what they changed.
    let now = Utc::now();
    let revoke = async |bed: &Bed, at| {
        let revoked = bed.catalog.revoke_device(bed.tenant, bed.device(at), now);
        revoked.await.expect("revoke");
    };
    revoke(&bed, 1).await;
    let _: () = bed.raw("INCR", &[&generation]).await;
    revoke(&bed, 2).await;
    assert_eq!(bed.ask().await.devices, None);
    // The count lapses, and so do entries that a reader still needs.
    bed.catalog
        .upsert_grant(&grant(&bed, 3))
        .await
        .expect("grant");
    assert_eq!(bed.ask().await.devices, Some(vec![]));
    let _: () = bed.raw("DEL", &[&kept]).await;
    assert_eq!(bed.ask().await.devices, None);
    revoke(&bed, 3).await;
    let _: () = bed.raw("DEL", &[&entries]).await;
    assert_eq!(bed.ask().await.devices, None);
    // An old copy of Redis, under a relay that has seen more.
    let _: () = bed.raw("SET", &[&generation, "3"]).await;
    let _: () = bed.raw("DEL", &[&kept]).await;
    assert_eq!(bed.ask().await.devices, None);
    // Another run of Redis, whose number happens to be the same.
    bed.mark.as_mut().unwrap().redis_run = "another".into();
    assert_eq!(bed.ask().await.devices, None);
    // Records of the wrong kind stop no writer, and give no answer to trust.
    let _: () = bed.raw("DEL", &[&entries]).await;
    let _: () = bed.raw("SET", &[&entries, "x"]).await;
    let _: () = bed.raw("DEL", &[&kept]).await;
    let _: () = bed.raw("HSET", &[&kept, "x", "y"]).await;
    bed.catalog.upsert_grant(&grant(&bed, 0)).await.ok();
    assert!(bed.catalog.device_changes(bed.mark.as_ref()).await.is_err());
    bed.end().await;
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL"]
async fn a_reader_catches_up_in_order_and_one_too_far_behind_reads_all() {
    let mut bed = Bed::new().await;
    let start = bed.mark.clone();
    // As the scripts write it: a revocation for each step, and joins between.
    let script = redis::Script::new(
        r"
for i = 1, tonumber(ARGV[1]) do
  local number = redis.call('INCR', KEYS[1]) - tonumber(redis.call('GET', KEYS[3]) or '0')
  redis.call('ZADD', KEYS[2], number, number .. ':' .. ARGV[2] .. string.format('%012d', number))
  redis.call('INCR', KEYS[1])
  redis.call('INCR', KEYS[3])
end
redis.call('ZREMRANGEBYRANK', KEYS[2], 0, -4097)
",
    );
    let device = format!("{}:00000000-0000-4000-8000-", Uuid::from_u128(1));
    // Up to a page, over it, up to what is kept, and over it.
    let cases = [
        (1, 1, true),
        (256, 1, true),
        (257, 2, true),
        (4_096, 16, true),
        (4_097, 1, false),
        (5_000, 1, false),
    ];
    for (steps, pages, whole) in cases {
        let mut call = script.key(format!("{}meta:catalog_generation", bed.prefix));
        call.key(format!("{}coord:device_changes", bed.prefix));
        call.key(format!("{}coord:device_changes:kept", bed.prefix));
        call.arg(steps).arg(&device);
        let _: () = call
            .invoke_async(&mut bed.connection)
            .await
            .expect("changes");
        let mut named = Vec::new();
        let mut asked = 0;
        loop {
            asked += 1;
            let answer = bed.ask().await;
            let Some(devices) = answer.devices else {
                assert!(!whole && named.is_empty());
                break;
            };
            assert!(devices.len() <= 256);
            named.extend(devices.iter().map(|(_, device)| device.to_string()));
            if !answer.more {
                break;
            }
        }
        assert_eq!(asked, pages, "{steps}");
        if whole {
            assert_eq!(named.len(), steps);
            assert!(named.is_sorted());
        }
        assert_eq!(bed.ask().await.devices, Some(vec![]));
    }
    assert!(bed.mark.as_ref().unwrap().number >= start.unwrap().number + 13_000);
    bed.end().await;
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL"]
async fn a_full_backlog_is_read_beside_renewals_and_another_writer() {
    let mut bed = Bed::new().await;
    let (tenant, user) = (bed.tenant, bed.user);
    let device = bed.device(0);
    let now = Utc::now();
    let claim = OwnerClaimRequest {
        deployment_incarnation: INCARNATION.into(),
        tenant_id: tenant,
        device_id: device,
        node_id: "node".into(),
        boot_id: "boot".into(),
        session_id: "session".into(),
        lease_expires_at: now + Duration::seconds(20),
    };
    let token = bed.catalog.claim_owner(&claim).await.expect("claim").token;
    bed.ask().await;
    let script = redis::Script::new(
        r"
for i = 1, 4096 do
  local number = redis.call('INCR', KEYS[1]) - tonumber(redis.call('GET', KEYS[3]) or '0')
  redis.call('ZADD', KEYS[2], number, number .. ':' .. ARGV[1])
end
",
    );
    let mut call = script.key(format!("{}meta:catalog_generation", bed.prefix));
    call.key(format!("{}coord:device_changes", bed.prefix));
    call.key(format!("{}coord:device_changes:kept", bed.prefix));
    call.arg(format!("{tenant}:{}", bed.device(1)));
    let _: () = call
        .invoke_async(&mut bed.connection)
        .await
        .expect("changes");

    let grant = GrantSpec {
        tenant_id: tenant,
        principal_id: user,
        device_id: device,
        service_id: bed.services[0].service_id,
        permissions: PermissionSet {
            operations: BTreeSet::from(["echo:invoke".into()]),
        },
        constraints: serde_json::json!({}),
        expires_at: None,
        active: true,
    };
    let catalog = Arc::clone(&bed.catalog);
    let writes = async {
        for _ in 0..20 {
            catalog.upsert_grant(&grant).await.expect("a writer");
        }
    };
    let catalog = Arc::clone(&bed.catalog);
    let renewals = async {
        for step in 1..=20 {
            let until = now + Duration::seconds(20) + Duration::milliseconds(step);
            assert!(catalog.renew_owner(&token, until).await.expect("renew"));
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    };
    let reads = async {
        let mut named = 0;
        for page in 1.. {
            let answer = bed.ask().await;
            named += answer.devices.expect("no gap").len();
            if !answer.more {
                return (page, named);
            }
        }
        unreachable!()
    };
    let (read, (), ()) = tokio::join!(reads, writes, renewals);
    assert_eq!(read, (16, 4_096));
    assert_eq!(bed.ask().await.devices, Some(vec![]));
    bed.end().await;
}

/// The read of many devices says of each what the two reads of one say.
#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn many_devices_are_read_as_each_alone() {
    use tunnel_catalog::{DeviceQuery, MAX_DEVICE_STANDINGS, OwnerClaimRequest};
    let bed = Bed::new().await;
    for index in 0..3 {
        let claim = OwnerClaimRequest {
            deployment_incarnation: INCARNATION.into(),
            tenant_id: bed.tenant,
            device_id: bed.device(index),
            node_id: "node".into(),
            boot_id: "boot".into(),
            session_id: format!("session-{index}"),
            lease_expires_at: Utc::now() + Duration::seconds(30),
        };
        bed.catalog.claim_owner(&claim).await.expect("claim");
    }
    // 0 is well, 1 is revoked, 2 has lost its credential, 3 has no owner.
    let revoked = bed
        .catalog
        .revoke_device(bed.tenant, bed.device(1), Utc::now());
    revoked.await.expect("revoke the device");
    let lost = &bed.credentials[2];
    let lost =
        bed.catalog
            .revoke_credential(bed.tenant, bed.device(2), lost.credential_id, Utc::now());
    lost.await.expect("revoke the credential");
    let query = |index: usize| DeviceQuery {
        tenant_id: bed.tenant,
        device_id: bed.device(index),
        spki_fingerprint: bed.credentials[index].spki_fingerprint.clone(),
    };
    let mut queries: Vec<_> = (0..4).map(query).collect();
    // One that Redis has never heard of, and one that is asked for twice.
    queries.push(DeviceQuery {
        tenant_id: bed.tenant,
        device_id: Uuid::new_v4(),
        spki_fingerprint: "ab".repeat(32),
    });
    queries.push(query(0));
    let at = Utc::now();
    let standings = bed
        .catalog
        .device_standings(&queries, at)
        .await
        .expect("read");
    assert_eq!(standings.len(), queries.len());
    let mut seen = Vec::new();
    for (query, standing) in queries.iter().zip(standings) {
        let standing = standing.expect("a standing");
        let alone = bed.catalog.resolve_device(&query.spki_fingerprint, at);
        let alone = alone.await.expect("resolve");
        let same = |device: &tunnel_catalog::DeviceIdentity| {
            // Redis moves both ends of the validity by the time that passed.
            let mut device = device.clone();
            device.expires_at -= device.credential_not_before - at;
            device.credential_not_before = at;
            device
        };
        assert_eq!(
            standing.identity.as_ref().map(same),
            alone.as_ref().map(same)
        );
        let owner = bed
            .catalog
            .current_owner(query.tenant_id, query.device_id, at);
        assert_eq!(standing.owner, owner.await.expect("owner"));
        seen.push((standing.identity.is_some(), standing.owner.is_some()));
    }
    assert_eq!(seen[0], (true, true));
    assert_eq!(seen[1], (false, false));
    assert!(!seen[2].0);
    assert_eq!(seen[3], (true, false));
    assert_eq!(seen[4], (false, false));
    assert_eq!(seen[5], seen[0]);

    let many = vec![query(0); MAX_DEVICE_STANDINGS];
    let standings = bed.catalog.device_standings(&many, at).await.expect("read");
    assert!(
        standings
            .iter()
            .all(|one| one.as_ref().unwrap().owner.is_some())
    );
    let many = vec![query(0); MAX_DEVICE_STANDINGS + 1];
    assert!(bed.catalog.device_standings(&many, at).await.is_err());
    assert!(
        bed.catalog
            .device_standings(&[], at)
            .await
            .unwrap()
            .is_empty()
    );
}
