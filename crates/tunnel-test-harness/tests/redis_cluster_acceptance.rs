//! Opt-in acceptance coverage for the native TLS Redis Cluster fixture.
//!
//! `scripts/verify-redis-cluster.py` owns six loopback-only Redis processes,
//! provisions them with stock `redis-cli`, and sets the TLS inputs before it
//! invokes this test. The test keeps its own namespace and catalog handles so
//! slot movement and failover exercise live production catalog connections.

use chrono::{Duration, Utc};
use std::{
    env,
    process::Stdio,
    time::{Duration as StdDuration, Instant},
};
use tokio::{io::AsyncWriteExt, process::Command, time::timeout};
use tunnel_catalog::{
    AttachmentTicketConsumeRequest, AttachmentTicketIssueRequest, Catalog, OwnerClaimRequest,
    RecoveryApproval, RecoveryApprovalIssuer, RecoveryApprovalVerifier, RecoveryPolicy,
    RedisCatalog, RedisClusterConfig, RedisMembershipPublisher, SignedMembershipRecord,
    TrustedRecoveryKey, VerifiedRecoveryApproval,
};
use tunnel_test_harness::{
    DeviceFixture, FixturePki, FixtureTopology, OidcFixture, acceptance, redis_cluster_local,
};
use uuid::Uuid;

const INCARNATION: &str = "redis-cluster-acceptance";
const RECOVERED: &str = "approved-recovery";
const COMMAND_TIMEOUT: StdDuration = StdDuration::from_secs(8);
const TOPOLOGY_TIMEOUT: StdDuration = StdDuration::from_secs(25);

#[derive(Clone, Debug)]
struct ClusterNode {
    id: String,
    host: String,
    port: u16,
    role: String,
    upstream_id: String,
    slots: Vec<(u16, u16)>,
}

#[tokio::test]
#[ignore = "requires scripts/verify-redis-cluster.py and its owned native TLS Redis Cluster"]
async fn real_tls_cluster_shards_transfer_and_failover() {
    // This is the existing authenticated M1 relay/exit acceptance path. The
    // Python driver has already checked that `localhost` matches the synthetic
    // Redis certificate and that an incorrect TLS name is rejected.
    acceptance::verify()
        .await
        .expect("real relay, stock exit CLI and authenticated echo on TLS Redis Cluster");

    let profile = redis_cluster_local::profile_from_env()
        .expect("load native Redis Cluster fixture profile")
        .expect("fixture driver sets the opt-in Redis Cluster profile");
    assert_eq!(profile.cluster.partition, "east");
    let redis_url = env::var("TEST_REDIS_URL").expect("fixture driver sets TEST_REDIS_URL");
    let redis_cli = env::var("TUNNEL_TEST_REDIS_CLI").unwrap_or_else(|_| "redis-cli".into());
    let cli_tls = CliTls::from_env();
    let bootstrap_port = redis_url_port(&redis_url);
    let expected_ports = env::var("TUNNEL_TEST_REDIS_CLUSTER_PORTS")
        .expect("fixture driver sets all six client ports")
        .split(',')
        .map(|port| port.parse::<u16>().expect("fixture node port is valid"))
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        expected_ports.len(),
        6,
        "fixture owns six distinct client ports"
    );

    // The issue's concrete namespace keeps the shard-tag expectation legible:
    // all tenant and coordination keys for each partition share one Redis slot.
    let namespace = "acme";
    let pki = FixturePki::new_classical().expect("build synthetic catalog identities");
    let oidc = OidcFixture::new("https://redis-cluster.fixture.invalid", "agent-tunnel")
        .expect("build synthetic OIDC fixture");
    let topology = FixtureTopology::new(&pki).expect("build synthetic two-tenant topology");
    let records = topology
        .catalog_fixture(&oidc)
        .expect("build catalog fixture records");
    let device = topology
        .devices_a
        .first()
        .expect("fixture has tenant A device");
    let credential = records
        .credentials
        .iter()
        .find(|credential| credential.device_id == device.id)
        .expect("fixture has the device credential");

    let east = connect_partition(
        &redis_url,
        namespace,
        &profile.tls,
        RedisClusterConfig {
            partition: "east".into(),
            allowed_hosts: profile.cluster.allowed_hosts.clone(),
        },
    )
    .await;
    east.provision_initial_catalog(&records)
        .await
        .expect("provision east partition");
    assert!(
        east.provision_initial_catalog(&records).await.is_err(),
        "repeated provisioning must refuse rather than silently reseed"
    );

    let west = connect_partition(
        &redis_url,
        namespace,
        &profile.tls,
        RedisClusterConfig {
            partition: "west".into(),
            allowed_hosts: profile.cluster.allowed_hosts.clone(),
        },
    )
    .await;
    west.provision_initial_catalog(&records)
        .await
        .expect("provision west partition in the same catalog namespace");
    east.check_authority()
        .await
        .expect("east catalog authority is live");
    west.check_authority()
        .await
        .expect("west catalog authority is live");

    // The standalone managed transport does not select cluster nodes.
    // Cluster lanes start on their verified partition and must never record
    // that choice as a failure of the managed transport.
    for catalog in [&east, &west] {
        let diagnostics = catalog.transport_diagnostics();
        assert_eq!(diagnostics.returned_to_redis_rs, 0);
        for lane in diagnostics
            .maintenance
            .iter()
            .chain(&diagnostics.authorization)
        {
            assert_eq!(lane.carrier, tunnel_catalog::RedisLaneCarrier::RedisRs);
            assert!(lane.connected && !lane.reconnecting);
            assert!(lane.connection.is_none());
        }
    }

    // A separate operator ACL must still bind to the independently approved
    // authority before publishing into the selected partition.
    let directory = RedisClusterConfig {
        partition: "west".into(),
        allowed_hosts: profile.cluster.allowed_hosts.clone(),
    };
    let record = SignedMembershipRecord {
        version: 1,
        bytes: br#"{"node_id":"west-relay","signed":"opaque fixture"}"#.to_vec(),
    };
    for incarnation in ["obsolete", INCARNATION] {
        let mut publisher = RedisMembershipPublisher::connect_cluster_staged(
            &redis_url,
            namespace,
            Some(profile.tls.clone()),
            &directory,
        )
        .await
        .expect("connect west publisher");
        assert!(
            publisher
                .publish_signed_membership_for_node("west-relay", &record)
                .await
                .is_err()
        );
        assert!(
            publisher
                .bind_cluster_authority(incarnation, &east.bound_redis_run_id())
                .is_err()
        );
        publisher
            .bind_cluster_authority(incarnation, &west.bound_redis_run_id())
            .unwrap();
        let published = publisher
            .publish_signed_membership_for_node("west-relay", &record)
            .await;
        if incarnation == INCARNATION {
            published.expect("the approved west publisher can write");
        } else {
            assert!(published.is_err());
            assert!(west.read_signed_memberships().await.unwrap().is_empty());
        }
    }
    assert_eq!(west.read_signed_memberships().await.unwrap(), [record]);
    assert!(east.read_signed_memberships().await.unwrap().is_empty());

    for (partition, catalog) in [("east", &east), ("west", &west)] {
        let identity = catalog
            .resolve_device(&credential.spki_fingerprint, Utc::now())
            .await
            .expect("resolve the provisioned device")
            .expect("device is admitted from its own partition");
        assert_eq!(identity.device_id, device.id);
        assert_eq!(identity.tenant_id, device.tenant_id);

        let key = tenant_key(namespace, partition, device.tenant_id);
        assert_eq!(
            cli(&redis_cli, &cli_tls, bootstrap_port, &["EXISTS", &key]).await,
            "1",
            "the same namespace writes the {partition} tenant key"
        );
    }

    let east_key = tenant_key(namespace, "east", device.tenant_id);
    let west_key = tenant_key(namespace, "west", device.tenant_id);
    let east_slot = cli(
        &redis_cli,
        &cli_tls,
        bootstrap_port,
        &["CLUSTER", "KEYSLOT", &east_key],
    )
    .await
    .parse::<u16>()
    .expect("east key slot");
    let west_slot = cli(
        &redis_cli,
        &cli_tls,
        bootstrap_port,
        &["CLUSTER", "KEYSLOT", &west_key],
    )
    .await
    .parse::<u16>()
    .expect("west key slot");
    assert_ne!(
        east_slot, west_slot,
        "partitions use independent hash slots"
    );
    let original_nodes = cluster_nodes(&redis_cli, &cli_tls, bootstrap_port).await;
    assert_eq!(
        original_nodes.len(),
        6,
        "Redis Cluster has three primaries and replicas"
    );
    assert_eq!(
        original_nodes
            .iter()
            .map(|node| node.port)
            .collect::<std::collections::BTreeSet<_>>(),
        expected_ports,
        "every Redis topology endpoint is one of the driver's loopback ports"
    );
    assert!(
        original_nodes.iter().all(|node| node.host == "localhost"),
        "every advertised topology endpoint matches the TLS allowlist"
    );
    let original_east_owner = slot_owner(&original_nodes, east_slot).expect("east slot owner");
    let original_west_owner = slot_owner(&original_nodes, west_slot).expect("west slot owner");
    assert_ne!(
        original_east_owner.id, original_west_owner.id,
        "same-namespace partition writes land on two primaries"
    );

    // A third partition cannot turn the existing namespace into a fresh
    // authority just because its selected hash slot is empty.
    let mut changed_partition = RedisCatalog::connect_cluster_staged(
        &redis_url,
        namespace,
        Some(profile.tls.clone()),
        &RedisClusterConfig {
            partition: "north".into(),
            allowed_hosts: profile.cluster.allowed_hosts.clone(),
        },
    )
    .await
    .expect("staged connection to a different, empty partition");
    changed_partition
        .configure_deployment_incarnation(INCARNATION)
        .expect("configure changed partition incarnation");
    assert!(
        changed_partition.check_authority().await.is_err(),
        "partition changes have no authority until explicitly provisioned"
    );
    assert!(
        changed_partition
            .provision_initial_catalog(&records)
            .await
            .is_err(),
        "ordinary use cannot silently reseed a changed partition"
    );
    let north_key = tenant_key(namespace, "north", device.tenant_id);
    assert_eq!(
        cli(
            &redis_cli,
            &cli_tls,
            bootstrap_port,
            &["EXISTS", &north_key]
        )
        .await,
        "0",
        "the refused partition change wrote no tenant key"
    );

    // Leave one spent ticket and one revocation-fenced ticket on the moving
    // slot. The persistent `east` handle is used again after failover.
    let owner = east
        .claim_owner(&OwnerClaimRequest {
            deployment_incarnation: INCARNATION.into(),
            tenant_id: device.tenant_id,
            device_id: device.id,
            node_id: "cluster-acceptance-node".into(),
            boot_id: "cluster-acceptance-boot".into(),
            session_id: Uuid::new_v4().to_string(),
            lease_expires_at: Utc::now() + Duration::seconds(25),
        })
        .await
        .expect("claim the fixture device owner");
    let spent = issue_ticket(device, &credential.spki_fingerprint, &owner.token, "spent");
    let spent_ticket = east
        .issue_attachment_ticket(&spent)
        .await
        .expect("issue one-use attachment ticket");
    let spent_consume = consume_ticket(&spent_ticket.ticket, &spent);
    east.consume_attachment_ticket(&spent_consume)
        .await
        .expect("consume attachment ticket once before failover");

    assert!(
        east.consume_attachment_ticket(&spent_consume)
            .await
            .is_err(),
        "a ticket is single use even before its deadline"
    );
    let revoke = issue_ticket(
        device,
        &credential.spki_fingerprint,
        &owner.token,
        "revoked",
    );
    let revoke_ticket = east
        .issue_attachment_ticket(&revoke)
        .await
        .expect("issue ticket that will be fenced by credential revocation");
    let revoke_consume = consume_ticket(&revoke_ticket.ticket, &revoke);

    east.revoke_credential(
        device.tenant_id,
        device.id,
        credential.credential_id,
        Utc::now(),
    )
    .await
    .expect("revoke the east credential before resharding");
    assert!(Utc::now() < revoke.expires_at);
    assert!(
        east.consume_attachment_ticket(&revoke_consume)
            .await
            .is_err(),
        "revocation fences an unspent ticket while still within its lifetime"
    );
    east.release_owner(&owner.token)
        .await
        .expect("quiesce the east owner");
    let before = east
        .observe_durable_catalog()
        .await
        .expect("observe the revoked catalog");

    let destination = original_nodes
        .iter()
        .filter(|node| node.role == "master")
        .find(|node| node.id != original_east_owner.id && node.id != original_west_owner.id)
        .expect("third primary is available for an online slot move")
        .clone();
    migrate_slot_keys(
        &redis_cli,
        &cli_tls,
        east_slot,
        &original_east_owner,
        &destination,
    )
    .await;
    // All keys are on the importing node, but the old primary still owns
    // the slot. A read must not follow the ASK and admit anyone there.
    let other = records
        .credentials
        .iter()
        .find(|entry| entry.device_id != device.id)
        .expect("independent unrevoked credential");
    assert_redirect(
        east.resolve_device(&other.spki_fingerprint, Utc::now())
            .await,
        "ASK",
    );
    assign_slot(
        &redis_cli,
        &cli_tls,
        east_slot,
        &destination,
        &original_nodes,
    )
    .await;
    // The authority check uses a separate lane from the preceding read.
    assert_redirect(east.check_authority().await, "MOVED");
    assert!(!matches!(
        east.renew_owner(&owner.token, Utc::now() + Duration::seconds(20))
            .await,
        Ok(true)
    ));
    assert!(east.issue_attachment_ticket(&spent).await.is_err());
    let mut moved = RedisCatalog::connect_cluster_staged(
        &redis_url,
        namespace,
        Some(profile.tls.clone()),
        &profile.cluster,
    )
    .await
    .expect("discover the new primary");
    moved
        .configure_deployment_incarnation(INCARNATION)
        .expect("configure prior incarnation");
    assert_ne!(moved.bound_redis_run_id(), east.bound_redis_run_id());
    assert!(moved.verify_authority_staged().await.is_err());
    assert!(
        moved
            .resolve_device(&other.spki_fingerprint, Utc::now())
            .await
            .is_err(),
        "an unapproved primary cannot admit even an unrevoked credential"
    );
    assert!(moved.activate_first_deployment_incarnation().await.is_err());
    assert!(moved.enable_run_rebinding().is_err());
    assert!(moved.rebind_restarted_redis_run().await.is_err());
    west.check_authority()
        .await
        .expect("west remains available through east migration");

    let destination_replica = original_nodes
        .iter()
        .find(|node| node.role == "slave" && node.upstream_id == destination.id)
        .expect("destination primary has a replica")
        .clone();
    let failover_reply = cli(
        &redis_cli,
        &cli_tls,
        destination_replica.port,
        &["CLUSTER", "FAILOVER"],
    )
    .await;
    assert_eq!(failover_reply, "OK", "request replica-led primary failover");
    let promoted = wait_for_slot_owner(
        &redis_cli,
        &cli_tls,
        bootstrap_port,
        east_slot,
        &destination_replica.id,
    )
    .await;
    assert_eq!(promoted.role, "master");

    assert!(east.check_authority().await.is_err());
    assert!(moved.check_authority().await.is_err());
    west.check_authority()
        .await
        .expect("west remains available after east failover");
    assert!(
        east.consume_attachment_ticket(&spent_consume)
            .await
            .is_err()
    );
    assert!(
        east.consume_attachment_ticket(&revoke_consume)
            .await
            .is_err()
    );

    let mut recovered = RedisCatalog::connect_cluster_staged(
        &redis_url,
        namespace,
        Some(profile.tls.clone()),
        &profile.cluster,
    )
    .await
    .expect("discover the promoted primary");
    recovered
        .configure_deployment_incarnation(RECOVERED)
        .expect("configure fresh incarnation");
    assert!(recovered.verify_authority_staged().await.is_err());
    assert!(
        recovered
            .resolve_device(&other.spki_fingerprint, Utc::now())
            .await
            .is_err()
    );
    assert!(
        recovered
            .activate_first_deployment_incarnation()
            .await
            .is_err()
    );
    assert!(recovered.activate_deployment_incarnation().await.is_err());
    let after = recovered
        .observe_durable_catalog()
        .await
        .expect("observe the promoted primary");
    assert_eq!(before.catalog_digest(), after.catalog_digest());
    assert_ne!(before.redis_run_id(), after.redis_run_id());
    assert_ne!(moved.bound_redis_run_id(), after.redis_run_id());
    let approval = |scope| signed_approval(scope, after.redis_run_id(), after.catalog_digest());
    assert!(
        recovered
            .activate_deployment_incarnation_with_approval(&approval(west.recovery_scope()))
            .await
            .is_err(),
        "an approval scoped to west cannot authorize east"
    );
    recovered
        .activate_deployment_incarnation_with_approval(&approval(recovered.recovery_scope()))
        .await
        .expect("activate only after verifying the reviewed digest and scope");
    recovered
        .verify_authority_staged()
        .await
        .expect("approved authority is active");
    assert!(east.check_authority().await.is_err());
    assert!(moved.check_authority().await.is_err());
    assert!(
        recovered
            .consume_attachment_ticket(&spent_consume)
            .await
            .is_err()
    );
    assert!(
        recovered
            .consume_attachment_ticket(&revoke_consume)
            .await
            .is_err()
    );
    assert!(
        !recovered
            .renew_owner(&owner.token, Utc::now() + Duration::seconds(20))
            .await
            .expect("old owner is fenced")
    );
    assert!(
        recovered
            .resolve_device(&credential.spki_fingerprint, Utc::now())
            .await
            .expect("read revoked credential after recovery")
            .is_none(),
        "revocation survives resharding and failover"
    );
    assert!(
        recovered
            .resolve_device(&other.spki_fingerprint, Utc::now())
            .await
            .expect("read surviving grant")
            .is_some()
    );
    assert!(
        west.resolve_device(&credential.spki_fingerprint, Utc::now())
            .await
            .expect("read independent west credential")
            .is_some(),
        "east revocation does not corrupt the independent west partition"
    );
    assert!(
        recovered.provision_initial_catalog(&records).await.is_err(),
        "failover did not cause silent reseeding"
    );
}

fn signed_approval(scope: &str, run_id: &str, digest: &str) -> VerifiedRecoveryApproval {
    const DEPLOYMENT: &str = "cluster-fixture";
    let (issuer, _) =
        RecoveryApprovalIssuer::generate("recovery-publisher").expect("generate fixture publisher");
    let key = TrustedRecoveryKey::new(
        "recovery-publisher",
        issuer.public_key().expect("public key"),
    )
    .expect("trust fixture key");
    let policy =
        RecoveryPolicy::new(DEPLOYMENT, scope, run_id, RECOVERED).expect("scope recovery approval");
    let verifier = RecoveryApprovalVerifier::new(policy, [key]).expect("construct verifier");
    let nonce = Uuid::new_v4().to_string();
    let now = Utc::now();
    let approval = RecoveryApproval {
        schema_version: 1,
        deployment_id: DEPLOYMENT.into(),
        redis_namespace: scope.into(),
        redis_run_id: run_id.into(),
        deployment_incarnation: RECOVERED.into(),
        approval_version: 1,
        nonce: nonce.clone(),
        catalog_digest: digest.into(),
        issued_at: now - Duration::seconds(1),
        not_before: now - Duration::milliseconds(500),
        expires_at: now + Duration::seconds(20),
    };
    let signed = issuer
        .sign_approval_bytes(approval)
        .expect("sign approved observation");
    verifier
        .verify(&signed, &nonce, now, None)
        .expect("verify approval")
}

async fn connect_partition(
    redis_url: &str,
    namespace: &str,
    tls: &tunnel_catalog::RedisTlsOptions,
    profile: RedisClusterConfig,
) -> RedisCatalog {
    let mut catalog =
        RedisCatalog::connect_cluster_staged(redis_url, namespace, Some(tls.clone()), &profile)
            .await
            .expect("connect staged catalog partition");
    catalog
        .configure_deployment_incarnation(INCARNATION)
        .expect("configure catalog incarnation");
    catalog
        .activate_first_deployment_incarnation()
        .await
        .expect("activate first partition incarnation");
    catalog
}

fn tenant_key(namespace: &str, partition: &str, tenant: Uuid) -> String {
    format!("tunnel-catalog:{namespace}:{{{namespace}:{partition}}}:tenant:{tenant}")
}

fn issue_ticket(
    device: &DeviceFixture,
    fingerprint: &str,
    owner: &tunnel_catalog::OwnerToken,
    suffix: &str,
) -> AttachmentTicketIssueRequest {
    AttachmentTicketIssueRequest {
        tenant_id: device.tenant_id,
        device_id: device.id,
        spki_fingerprint: fingerprint.to_owned(),
        owner: owner.clone(),
        generation: 1,
        connection_id: format!("cluster-acceptance-{suffix}"),
        purpose: "initial".into(),
        binding_digest: format!("binding-{suffix}"),
        expires_at: Utc::now() + Duration::seconds(5),
    }
}

fn consume_ticket(
    ticket: &str,
    issue: &AttachmentTicketIssueRequest,
) -> AttachmentTicketConsumeRequest {
    AttachmentTicketConsumeRequest {
        ticket: ticket.to_owned(),
        tenant_id: issue.tenant_id,
        device_id: issue.device_id,
        spki_fingerprint: issue.spki_fingerprint.clone(),
        owner: issue.owner.clone(),
        generation: issue.generation,
        connection_id: issue.connection_id.clone(),
        purpose: issue.purpose.clone(),
        binding_digest: issue.binding_digest.clone(),
    }
}

#[derive(Clone)]
struct CliTls {
    ca: String,
    cert: String,
    key: String,
    username: String,
    password: String,
}

impl CliTls {
    fn from_env() -> Self {
        Self {
            ca: env::var("TUNNEL_TEST_REDIS_TLS_ROOT_CA_PATH")
                .expect("fixture driver sets Redis TLS CA path"),
            cert: env::var("TUNNEL_TEST_REDIS_TLS_CLIENT_CERT_PATH")
                .expect("fixture driver sets Redis TLS client certificate path"),
            key: env::var("TUNNEL_TEST_REDIS_TLS_CLIENT_KEY_PATH")
                .expect("fixture driver sets Redis TLS client key path"),
            username: env::var("TUNNEL_TEST_REDIS_USERNAME")
                .expect("fixture driver sets Redis AUTH username"),
            password: env::var("TUNNEL_TEST_REDIS_PASSWORD")
                .expect("fixture driver sets Redis AUTH password"),
        }
    }
}

async fn cli(redis_cli: &str, tls: &CliTls, port: u16, command: &[&str]) -> String {
    cli_owned(
        redis_cli,
        tls,
        port,
        command.iter().map(|part| (*part).to_owned()).collect(),
    )
    .await
}

async fn cli_owned(redis_cli: &str, tls: &CliTls, port: u16, command: Vec<String>) -> String {
    // MIGRATE must authenticate to the destination as well as the source.
    // Never place the fixture password in argv, even for the remote AUTH2.
    let migrating = command.first().is_some_and(|name| name == "MIGRATE");
    let output = timeout(COMMAND_TIMEOUT, async {
        let mut cmd = Command::new(redis_cli);
        cmd.env("REDISCLI_AUTH", &tls.password).args([
            "--tls",
            "--cacert",
            &tls.ca,
            "--cert",
            &tls.cert,
            "--key",
            &tls.key,
            "--user",
            &tls.username,
            "-h",
            "localhost",
            "-p",
            &port.to_string(),
            "--raw",
            "-e",
        ]);
        if migrating {
            cmd.args(["-X", "__fixture_auth__"]).stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
            if command.first().is_some_and(|name| name == "EXISTS") {
                cmd.arg("-c");
            }
        }
        let mut child = cmd
            .args(command)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        if let Some(mut input) = child.stdin.take() {
            input.write_all(tls.password.as_bytes()).await?;
        }
        child.wait_with_output().await
    })
    .await
    .expect("redis-cli command deadline")
    .expect("launch stock redis-cli");
    assert!(
        output.status.success(),
        "stock redis-cli command failed with status {}",
        output.status
    );
    String::from_utf8(output.stdout)
        .expect("redis-cli output is UTF-8")
        .trim()
        .to_owned()
}

fn redis_url_port(redis_url: &str) -> u16 {
    redis_url
        .strip_prefix("rediss://")
        .and_then(|authority| authority.split_once('@').map(|(_, host)| host))
        .and_then(|host| host.strip_prefix("localhost:"))
        .and_then(|rest| rest.split('/').next())
        .and_then(|port| port.parse().ok())
        .expect("fixture TEST_REDIS_URL is a loopback localhost rediss URL")
}

async fn cluster_nodes(redis_cli: &str, tls: &CliTls, port: u16) -> Vec<ClusterNode> {
    let output = cli(redis_cli, tls, port, &["CLUSTER", "NODES"]).await;
    parse_cluster_nodes(&output)
}

fn parse_cluster_nodes(output: &str) -> Vec<ClusterNode> {
    output
        .lines()
        .filter_map(|line| {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            if fields.len() < 8 {
                return None;
            }
            let mut address_parts = fields[1].split(',');
            let host_port = address_parts.next()?.split('@').next()?;
            let advertised_hostname = address_parts.next();
            let (host, port) = host_port.rsplit_once(':')?;
            let port = port.parse().ok()?;
            let host = advertised_hostname.unwrap_or(host);
            let role = fields[2]
                .split(',')
                .find(|flag| *flag == "master" || *flag == "slave")?
                .to_owned();
            let upstream_id = fields[3].to_owned();
            let slots = fields[8..]
                .iter()
                .filter_map(|range| {
                    if range.starts_with('[') {
                        return None;
                    }
                    let (start, end) = range
                        .split_once('-')
                        .map_or((*range, *range), |(start, end)| (start, end));
                    Some((start.parse::<u16>().ok()?, end.parse::<u16>().ok()?))
                })
                .collect();
            Some(ClusterNode {
                id: fields[0].to_owned(),
                host: host.to_owned(),
                port,
                role,
                upstream_id,
                slots,
            })
        })
        .collect()
}

fn slot_owner(nodes: &[ClusterNode], slot: u16) -> Option<&ClusterNode> {
    nodes.iter().find(|node| {
        node.role == "master"
            && node
                .slots
                .iter()
                .any(|(start, end)| (*start..=*end).contains(&slot))
    })
}

fn assert_redirect<T>(result: Result<T, tunnel_catalog::CatalogError>, code: &str) {
    match result {
        Err(tunnel_catalog::CatalogError::Database(error)) => assert_eq!(error.code(), Some(code)),
        Err(_) => panic!("expected a {code} refusal on the original primary"),
        Ok(_) => panic!("must not follow {code} and replay a catalog operation"),
    }
}

async fn migrate_slot_keys(
    redis_cli: &str,
    tls: &CliTls,
    slot: u16,
    source: &ClusterNode,
    destination: &ClusterNode,
) {
    cli_owned(
        redis_cli,
        tls,
        source.port,
        vec![
            "CLUSTER".into(),
            "SETSLOT".into(),
            slot.to_string(),
            "MIGRATING".into(),
            destination.id.clone(),
        ],
    )
    .await;
    cli_owned(
        redis_cli,
        tls,
        destination.port,
        vec![
            "CLUSTER".into(),
            "SETSLOT".into(),
            slot.to_string(),
            "IMPORTING".into(),
            source.id.clone(),
        ],
    )
    .await;
    let keys = cli_owned(
        redis_cli,
        tls,
        source.port,
        vec![
            "CLUSTER".into(),
            "GETKEYSINSLOT".into(),
            slot.to_string(),
            "10000".into(),
        ],
    )
    .await
    .lines()
    .map(str::to_owned)
    .filter(|key| !key.is_empty())
    .collect::<Vec<_>>();
    assert!(!keys.is_empty(), "the east slot has real catalog records");
    let mut migrate = vec![
        "MIGRATE".into(),
        "localhost".into(),
        destination.port.to_string(),
        String::new(),
        "0".into(),
        "10000".into(),
        "AUTH2".into(),
        tls.username.clone(),
        "__fixture_auth__".into(),
        "KEYS".into(),
    ];
    migrate.extend(keys);
    assert_eq!(cli_owned(redis_cli, tls, source.port, migrate).await, "OK");
}

async fn assign_slot(
    redis_cli: &str,
    tls: &CliTls,
    slot: u16,
    destination: &ClusterNode,
    nodes: &[ClusterNode],
) {
    for master in std::iter::once(destination).chain(
        nodes
            .iter()
            .filter(|node| node.role == "master" && node.id != destination.id),
    ) {
        cli_owned(
            redis_cli,
            tls,
            master.port,
            vec![
                "CLUSTER".into(),
                "SETSLOT".into(),
                slot.to_string(),
                "NODE".into(),
                destination.id.clone(),
            ],
        )
        .await;
    }
    for node in nodes
        .iter()
        .filter(|node| node.role == "master" || node.upstream_id == destination.id)
    {
        wait_for_slot_owner(redis_cli, tls, node.port, slot, &destination.id).await;
    }
}

async fn wait_for_slot_owner(
    redis_cli: &str,
    tls: &CliTls,
    port: u16,
    slot: u16,
    expected_id: &str,
) -> ClusterNode {
    let deadline = Instant::now() + TOPOLOGY_TIMEOUT;
    loop {
        if let Some(owner) = slot_owner(&cluster_nodes(redis_cli, tls, port).await, slot) {
            if owner.id == expected_id {
                return owner.clone();
            }
        }
        assert!(
            Instant::now() < deadline,
            "Redis Cluster topology did not converge"
        );
        tokio::time::sleep(StdDuration::from_millis(100)).await;
    }
}

#[cfg(test)]
mod parser_tests {
    use super::{parse_cluster_nodes, slot_owner};

    #[test]
    fn parses_hostname_advertisements_and_slot_ranges() {
        let output = concat!(
            "primary-a localhost:7001@17001,localhost master - 0 1 1 connected 0-5460\n",
            "primary-b localhost:7002@17002,localhost master - 0 1 2 connected 5461-10922\n",
            "replica-a localhost:7004@17004,localhost slave primary-a 0 1 1 connected\n",
        );
        let nodes = parse_cluster_nodes(output);
        assert_eq!(nodes.len(), 3);
        assert!(nodes.iter().all(|node| node.host == "localhost"));
        assert_eq!(
            slot_owner(&nodes, 0).map(|node| node.id.as_str()),
            Some("primary-a")
        );
        assert_eq!(slot_owner(&nodes, 9000).map(|node| node.port), Some(7002));
        assert!(slot_owner(&nodes, 15000).is_none());
    }

    #[test]
    fn ignores_transient_migration_tokens() {
        let output = "primary localhost:7001@17001,localhost master - 0 1 1 connected 100-200 [150->-other]\n";
        let nodes = parse_cluster_nodes(output);
        assert_eq!(
            slot_owner(&nodes, 150).map(|node| node.id.as_str()),
            Some("primary")
        );
    }
}
