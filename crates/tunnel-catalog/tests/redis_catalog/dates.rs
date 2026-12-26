//! A stored date that is not whole microseconds never lets anything through
//! (task row M6-C953).
use super::*;
use tunnel_catalog::{
    AttachmentTicketConsumeRequest, AttachmentTicketIssueRequest, CatalogError, ServiceQuery,
    ServiceRead,
};

const INCARNATION: &str = "dates";
const OPERATION: &str = "echo:invoke";

/// Nothing here is a date, though Lua reads most of it as a number and some
/// of those numbers never end.
const NO_DATES: [&str; 17] = [
    "nan",
    "-nan",
    "inf",
    "infinity",
    " ",
    "x",
    "1e300",
    "4e15",
    "0x7fffffffffffff",
    " 4000000000000000",
    "4000000000000000 ",
    "+4000000000000000",
    "4000000000000000.5",
    "4000000000000000\n",
    "99999999999999999999",
    "-",
    "--4000000000000000",
];

struct Damage {
    connection: redis::aio::MultiplexedConnection,
}

impl Damage {
    async fn set(&mut self, key: &str, field: &str, value: &str) {
        redis::cmd("HSET")
            .arg(key)
            .arg(field)
            .arg(value)
            .query_async::<()>(&mut self.connection)
            .await
            .expect("write a date");
    }

    async fn get(&mut self, key: &str, field: &str) -> String {
        redis::cmd("HGET")
            .arg(key)
            .arg(field)
            .query_async(&mut self.connection)
            .await
            .expect("read a date")
    }
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn redis_dates_that_are_none_permit_nothing() {
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL").expect("TUNNEL_CATALOG_REDIS_URL");
    let namespace = format!("test-dates-{}", Uuid::new_v4());
    let catalog = RedisCatalog::connect_for_recovery(&url, &namespace, INCARNATION)
        .await
        .expect("connect");
    catalog
        .activate_deployment_incarnation()
        .await
        .expect("activate");
    let records = fixture();
    catalog.seed_fixture(&records).await.expect("seed");
    let mut damage = Damage {
        connection: redis::Client::open(url.as_str())
            .expect("client")
            .get_multiplexed_async_connection()
            .await
            .expect("connect"),
    };
    let who = AuthenticatedConsumer {
        tenant_id: records.tenants[0].tenant_id,
        principal_id: records.users[0].user_id,
    };
    let (device, service) = (records.devices[0].device_id, records.services[0].service_id);
    let credential = &records.credentials[0];
    let spki = credential.spki_fingerprint.clone();
    let key = |rest: String| format!("tunnel-catalog:{namespace}:{rest}");
    let route = format!("{}:{device}", who.tenant_id);
    let owner = catalog
        .claim_owner(&OwnerClaimRequest {
            deployment_incarnation: INCARNATION.into(),
            tenant_id: who.tenant_id,
            device_id: device,
            node_id: "node-a".into(),
            boot_id: "boot-a".into(),
            session_id: "session-a".into(),
            lease_expires_at: Utc::now() + Duration::seconds(10),
        })
        .await
        .expect("claim");

    // Whether each read lets the caller, the owner and the exit through.
    let read = async || {
        let now = Utc::now();
        let grant = catalog
            .authorize(&who, device, service, now, now)
            .await
            .expect("authorize")
            .is_some();
        let listed = !catalog
            .list_devices_filtered(&who, &DeviceListFilter::default(), now)
            .await
            .expect("list")
            .is_empty();
        let identity = &records.identities[0];
        let query = ServiceQuery::Device {
            device_id: device,
            service_id: service,
            operation: OPERATION,
            owner: true,
        };
        let Some((_, Some(ServiceRead::Device(pinned)))) = catalog
            .resolve_consumer_for_service(&identity.issuer, &identity.subject, None, query, now)
            .await
            .expect("pinned")
        else {
            panic!("the person is known");
        };
        let challenge = catalog
            .authorize_device_challenge(&who, device, service, &spki, now, now)
            .await
            .expect("challenge");
        let owned = catalog
            .current_owner(who.tenant_id, device, now)
            .await
            .expect("owner")
            .is_some();
        let resolved = catalog
            .resolve_device(&spki, now)
            .await
            .expect("credential")
            .is_some();
        assert_eq!(pinned.device.is_some(), pinned.grant.is_some());
        assert_eq!(pinned.grant.is_some(), grant);
        assert_eq!(listed, grant);
        assert_eq!(challenge.is_some(), grant);
        if let Some(challenge) = &challenge {
            assert_eq!(challenge.owner.is_some(), owned);
            assert_eq!(challenge.identity.is_some(), resolved);
            assert_eq!(pinned.owner.and_then(|owner| owner.0).is_some(), owned);
        }
        (grant, owned, resolved)
    };
    let issue = AttachmentTicketIssueRequest {
        tenant_id: who.tenant_id,
        device_id: device,
        spki_fingerprint: spki.clone(),
        owner: owner.token.clone(),
        generation: 1,
        connection_id: "connection".into(),
        purpose: "initial".into(),
        binding_digest: "binding".into(),
        expires_at: Utc::now() + Duration::seconds(5),
    };
    let consume = |ticket: String| AttachmentTicketConsumeRequest {
        ticket,
        tenant_id: who.tenant_id,
        device_id: device,
        spki_fingerprint: spki.clone(),
        owner: owner.token.clone(),
        generation: 1,
        connection_id: "connection".into(),
        purpose: "initial".into(),
        binding_digest: "binding".into(),
    };

    let grant_key = key(format!(
        "grant:{}:{}:{device}:{service}",
        who.tenant_id, who.principal_id
    ));
    let owner_key: String = {
        let found: Vec<String> = redis::cmd("KEYS")
            .arg(key("coord:owner:*".into()))
            .query_async(&mut damage.connection)
            .await
            .expect("owner key");
        assert!(found.len() == 1 && found[0].ends_with(&route), "{found:?}");
        found[0].clone()
    };
    let credential_key = key(format!("credential:{route}:{}", credential.credential_id));

    let kept = damage.get(&credential_key, "expires_at_us").await;
    assert_eq!(read().await, (true, true, true));
    // Dates as we write them, near and far, the last one of 19 digits.
    for value in ["", "4000000000000000", "9223372036854775807"] {
        damage.set(&grant_key, "expires_at_us", value).await;
        assert_eq!(read().await, (true, true, true), "{value:?}");
    }
    for value in ["-1", "0", "1700000000000000"] {
        damage.set(&grant_key, "expires_at_us", value).await;
        assert!(!read().await.0, "{value:?}");
    }
    for value in NO_DATES {
        damage.set(&grant_key, "expires_at_us", value).await;
        assert_eq!(read().await, (false, true, true), "grant {value:?}");
    }
    damage.set(&grant_key, "expires_at_us", "").await;

    // From here on the empty text is no date either.
    for value in NO_DATES.into_iter().chain([""]) {
        for field in ["expires_at_us", "not_before_us"] {
            let before = damage.get(&credential_key, field).await;
            damage.set(&credential_key, field, value).await;
            assert_eq!(read().await, (true, true, false), "{field} {value:?}");
            assert!(
                catalog.issue_attachment_ticket(&issue).await.is_err(),
                "{field} {value:?}"
            );
            damage.set(&credential_key, field, &before).await;
        }

        let before = damage.get(&owner_key, "lease_expires_at_us").await;
        damage.set(&owner_key, "lease_expires_at_us", value).await;
        assert_eq!(read().await, (true, false, true), "lease {value:?}");
        let later = Utc::now() + Duration::seconds(10);
        assert!(
            !catalog
                .renew_owner(&owner.token, later)
                .await
                .expect("renew"),
            "lease {value:?}"
        );
        assert!(
            !catalog.release_owner(&owner.token).await.expect("release"),
            "lease {value:?}"
        );
        assert!(
            catalog.issue_attachment_ticket(&issue).await.is_err(),
            "lease {value:?}"
        );
        damage.set(&owner_key, "lease_expires_at_us", &before).await;

        let ticket = catalog
            .issue_attachment_ticket(&issue)
            .await
            .expect("ticket");
        let keys: Vec<String> = redis::cmd("KEYS")
            .arg(key("coord:ticket:*".into()))
            .query_async(&mut damage.connection)
            .await
            .expect("ticket keys");
        let mut damaged = 0;
        for one in keys {
            let kind: String = redis::cmd("TYPE")
                .arg(&one)
                .query_async(&mut damage.connection)
                .await
                .expect("type");
            if kind == "hash" {
                damage.set(&one, "expires_at_us", value).await;
                damaged += 1;
            }
        }
        assert!(damaged > 0);
        assert!(
            matches!(
                catalog
                    .consume_attachment_ticket(&consume(ticket.ticket))
                    .await,
                Err(CatalogError::Unauthorized)
            ),
            "ticket {value:?}"
        );
    }
    assert_eq!(damage.get(&credential_key, "expires_at_us").await, kept);
    assert_eq!(read().await, (true, true, true));
    catalog.cleanup_fixture_namespace().await.expect("clean");
}
