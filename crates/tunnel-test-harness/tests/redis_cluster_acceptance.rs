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
use tokio::{process::Command, time::timeout};
use tunnel_catalog::{
    AttachmentTicketConsumeRequest, AttachmentTicketIssueRequest, Catalog, FixtureDevice,
    OwnerClaimRequest, RedisCatalog, RedisClusterConfig,
};
use tunnel_test_harness::{
    FixturePki, FixtureTopology, OidcFixture, acceptance, redis_cluster_local,
};
use uuid::Uuid;

const INCARNATION: &str = "redis-cluster-acceptance";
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
            lease_expires_at: Utc::now() + Duration::minutes(2),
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

    let destination = original_nodes
        .iter()
        .filter(|node| node.role == "master")
        .find(|node| node.id != original_east_owner.id && node.id != original_west_owner.id)
        .expect("third primary is available for an online slot move")
        .clone();
    move_slot(
        &redis_cli,
        &cli_tls,
        east_slot,
        &original_east_owner,
        &destination,
        &original_nodes,
    )
    .await;
    assert!(
        destination.port != original_east_owner.port,
        "the slot actually moved to another primary"
    );
    assert!(
        east.renew_owner(&owner.token, Utc::now() + Duration::minutes(2),)
            .await
            .expect("existing catalog connection follows the moved slot"),
        "the catalog command routed through the new primary"
    );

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

    east.check_authority()
        .await
        .expect("existing east catalog refreshes through primary failover");
    west.check_authority()
        .await
        .expect("west authority remains available after east failover");
    assert!(
        east.consume_attachment_ticket(&spent_consume)
            .await
            .is_err(),
        "a previously spent ticket cannot admit a second attachment after failover"
    );
    east.revoke_credential(
        device.tenant_id,
        device.id,
        credential.credential_id,
        Utc::now(),
    )
    .await
    .expect("revoke the east credential after failover");
    assert!(
        east.consume_attachment_ticket(&revoke_consume)
            .await
            .is_err(),
        "revocation fences an unspent ticket after failover"
    );
    assert!(
        east.resolve_device(&credential.spki_fingerprint, Utc::now())
            .await
            .expect("read revoked credential after failover")
            .is_none(),
        "stale admission is refused after credential revocation"
    );
    assert!(
        west.resolve_device(&credential.spki_fingerprint, Utc::now())
            .await
            .expect("read independent west credential")
            .is_some(),
        "east revocation does not corrupt the independent west partition"
    );
    assert!(
        east.provision_initial_catalog(&records).await.is_err(),
        "failover did not cause silent reseeding"
    );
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
    device: &FixtureDevice,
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
        expires_at: Utc::now() + Duration::minutes(1),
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
    let output = timeout(
        COMMAND_TIMEOUT,
        Command::new(redis_cli)
            .args([
                "--tls",
                "--cacert",
                &tls.ca,
                "--cert",
                &tls.cert,
                "--key",
                &tls.key,
                "--user",
                &tls.username,
                "--pass",
                &tls.password,
                "-h",
                "localhost",
                "-p",
                &port.to_string(),
                "--raw",
                "-c",
            ])
            .args(command)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output(),
    )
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
            let advertised = fields[1].split('@').next()?;
            let mut address_parts = advertised.split(',');
            let host_port = address_parts.next()?;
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

async fn move_slot(
    redis_cli: &str,
    tls: &CliTls,
    slot: u16,
    source: &ClusterNode,
    destination: &ClusterNode,
    nodes: &[ClusterNode],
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
        "KEYS".into(),
    ];
    migrate.extend(keys);
    cli_owned(redis_cli, tls, source.port, migrate).await;

    for master in nodes.iter().filter(|node| node.role == "master") {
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
    let updated = wait_for_slot_owner(redis_cli, tls, source.port, slot, &destination.id).await;
    assert_eq!(updated.id, destination.id);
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
