//! EC-014 / EC-020 lost-reply evidence for committed Redis owner mutations.
//!
//! A bounded RESP-aware loopback proxy forwards the selected `EVAL` to Redis,
//! reads the committed response, and drops it before it reaches the catalog
//! client.  A fresh direct observer then checks the durable owner epoch and
//! generation.  The selected command count proves this path did not retry or
//! replay through a generic pool.  The catalog reports the lost reply as the
//! typed `CatalogError::WriteOutcomeUnknown` (M7-C63): the caller learns the
//! write *may* have committed, and only the next authoritative owner read
//! reconciles it.

use std::{
    collections::BTreeSet,
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration as StdDuration,
};

use chrono::{Duration, Utc};
use redis::{AsyncCommands, IntoConnectionInfo};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Notify, oneshot},
    task::{JoinHandle, JoinSet},
    time::timeout,
};
use tunnel_catalog::{
    Catalog, CatalogError, CatalogFixture, CredentialRecord, FixtureDevice, GrantSpec,
    MembershipRecord, MembershipRole, OwnerClaimRequest, PermissionSet, PrincipalIdentity,
    RedisCatalog, RedisMembershipPublisher, RedisTransport, ServiceSpec, SignedMembershipRecord,
    TenantRecord, UnknownWriteCause, UserRecord,
};
use uuid::Uuid;

const INCARNATION: &str = "m7-ec014-lost-reply";
const MAX_RESP_FRAME: usize = 8 * 1024 * 1024;
const MAX_RESP_ITEMS: usize = 16_384;
const MAX_PROXY_CONNECTIONS: usize = 2 * (1 + tunnel_catalog::LANE_CONNECTIONS);
const PROXY_IO_DEADLINE: StdDuration = StdDuration::from_secs(5);

#[derive(Clone)]
struct ProxyControl {
    armed: Arc<AtomicBool>,
    malformed: Arc<AtomicBool>,
    /// Select scripts that come by hash, and cut after this many of them have
    /// run.  0 selects the first that comes by source.
    cut_after_hashed: Arc<AtomicUsize>,
    selected_seen: Arc<Notify>,
    selected_count: Arc<AtomicUsize>,
}

impl ProxyControl {
    fn new() -> Self {
        Self {
            armed: Arc::new(AtomicBool::new(false)),
            malformed: Arc::new(AtomicBool::new(false)),
            cut_after_hashed: Arc::new(AtomicUsize::new(0)),
            selected_seen: Arc::new(Notify::new()),
            selected_count: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn arm_selected_mutation(&self) {
        self.armed.store(true, Ordering::Release);
    }

    async fn wait_selected_mutation(&self) {
        timeout(PROXY_IO_DEADLINE, self.selected_seen.notified())
            .await
            .expect("proxy did not observe selected mutation")
    }

    fn selected_count(&self) -> usize {
        self.selected_count.load(Ordering::Acquire)
    }
}

struct LoopbackProxy {
    url: String,
    control: ProxyControl,
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl Drop for LoopbackProxy {
    fn drop(&mut self) {
        if let Some(task) = self.task.as_ref() {
            task.abort();
        }
    }
}

impl LoopbackProxy {
    async fn start(upstream_url: &str) -> Self {
        let upstream = upstream_address(upstream_url);
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind lost-reply Redis loopback proxy");
        let address = listener
            .local_addr()
            .expect("read lost-reply proxy address");
        let control = ProxyControl::new();
        let (stop, stop_rx) = oneshot::channel();
        let task = tokio::spawn(run_proxy(listener, upstream, control.clone(), stop_rx));
        Self {
            url: format!("redis://127.0.0.1:{}", address.port()),
            control,
            stop: Some(stop),
            task: Some(task),
        }
    }

    async fn shutdown(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let Some(mut task) = self.task.take() else {
            return;
        };
        match timeout(PROXY_IO_DEADLINE, &mut task).await {
            Ok(result) => result.expect("lost-reply proxy task"),
            Err(_) => {
                task.abort();
                let _ = task.await;
                panic!("lost-reply proxy shutdown deadline");
            }
        }
    }
}

fn upstream_address(url: &str) -> String {
    let info = url
        .into_connection_info()
        .expect("parse Redis URL for lost-reply proxy");
    let settings = info.redis_settings();
    assert!(
        settings.username().is_none() && settings.password().is_none() && settings.db() == 0,
        "lost-reply proxy requires an unauthenticated Redis database 0 URL"
    );
    match info.addr() {
        redis::ConnectionAddr::Tcp(host, port) => {
            if host.contains(':') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            }
        }
        redis::ConnectionAddr::TcpTls { .. } => {
            panic!("lost-reply proxy requires a plaintext Redis URL")
        }
        redis::ConnectionAddr::Unix(path) => {
            panic!("lost-reply proxy does not support Unix Redis socket {path:?}")
        }
        _ => panic!("unsupported Redis address for lost-reply proxy"),
    }
}

async fn run_proxy(
    listener: TcpListener,
    upstream: String,
    control: ProxyControl,
    mut stop: oneshot::Receiver<()>,
) {
    let mut connections = JoinSet::new();
    loop {
        while connections.try_join_next().is_some() {}
        tokio::select! {
            _ = &mut stop => break,
            accepted = listener.accept() => {
                let Ok((client, _peer)) = accepted else { break };
                if connections.len() >= MAX_PROXY_CONNECTIONS {
                    // Keep accepted connection tasks bounded. Completed
                    // tasks are drained at the top of every loop iteration.
                    drop(client);
                    continue;
                }
                connections.spawn(proxy_connection(client, upstream.clone(), control.clone()));
            }
        }
    }
    connections.abort_all();
    while connections.join_next().await.is_some() {}
}

const NOSCRIPT: &[u8] = b"-NOSCRIPT No matching script.\r\n";

async fn proxy_connection(mut client: TcpStream, upstream: String, control: ProxyControl) {
    let Ok(Ok(mut server)) = timeout(PROXY_IO_DEADLINE, TcpStream::connect(upstream)).await else {
        return;
    };
    loop {
        let request = match timeout(PROXY_IO_DEADLINE, read_resp_frame(&mut client)).await {
            Ok(Ok(request)) => request,
            Ok(Err(_)) | Err(_) => return,
        };
        let command = command_name(&request);
        // The selected script comes by its source, whatever Redis has cached.
        let cut_after = control.cut_after_hashed.load(Ordering::Acquire);
        if cut_after == 0
            && command.as_deref() == Some("EVALSHA")
            && control.armed.load(Ordering::Acquire)
        {
            match timeout(PROXY_IO_DEADLINE, client.write_all(NOSCRIPT)).await {
                Ok(Ok(())) => continue,
                Ok(Err(_)) | Err(_) => return,
            }
        }
        match timeout(PROXY_IO_DEADLINE, server.write_all(&request)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) | Err(_) => return,
        }
        let response = match timeout(PROXY_IO_DEADLINE, read_resp_frame(&mut server)).await {
            Ok(Ok(response)) => response,
            Ok(Err(_)) | Err(_) => return,
        };
        if cut_after > 0
            && command.as_deref() == Some("EVALSHA")
            && control.armed.load(Ordering::Acquire)
        {
            // Redis has run it, and nobody hears of it.
            if control.selected_count.fetch_add(1, Ordering::AcqRel) + 1 == cut_after {
                control.selected_seen.notify_one();
                return;
            }
            continue;
        }
        if command.as_deref() == Some("EVAL") && control.armed.load(Ordering::Acquire) {
            control.selected_count.fetch_add(1, Ordering::AcqRel);
            control.selected_seen.notify_one();
            // Redis has already executed the script and returned its reply.
            if control.malformed.load(Ordering::Acquire) {
                // Invalid RESP type after a confirmed upstream mutation.
                let _ = timeout(PROXY_IO_DEADLINE, client.write_all(b"?bad\r\n")).await;
            }
            return;
        }
        match timeout(PROXY_IO_DEADLINE, client.write_all(&response)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) | Err(_) => return,
        }
    }
}

fn read_resp_frame<'a, R>(
    reader: &'a mut R,
) -> Pin<Box<dyn Future<Output = io::Result<Vec<u8>>> + Send + 'a>>
where
    R: AsyncRead + Unpin + Send + 'a,
{
    Box::pin(async move {
        let mut raw = Vec::new();
        let mut marker = [0_u8; 1];
        reader.read_exact(&mut marker).await?;
        raw.push(marker[0]);
        match marker[0] {
            b'+' | b'-' | b':' | b',' | b'#' | b'_' | b'(' => {
                read_resp_line(reader, &mut raw).await?;
            }
            b'$' | b'!' | b'=' => {
                let line = read_resp_line(reader, &mut raw).await?;
                let length = parse_resp_integer(&line)?;
                if length < -1 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid RESP bulk length",
                    ));
                }
                if length >= 0 {
                    let length = usize::try_from(length).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "RESP bulk length overflow")
                    })?;
                    if length > MAX_RESP_FRAME {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "RESP bulk frame bound",
                        ));
                    }
                    let mut payload = vec![0_u8; length.saturating_add(2)];
                    reader.read_exact(&mut payload).await?;
                    if payload[length..] != *b"\r\n" {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "RESP bulk terminator",
                        ));
                    }
                    raw.extend(payload);
                }
            }
            b'*' | b'~' | b'>' => {
                let line = read_resp_line(reader, &mut raw).await?;
                let count = parse_resp_integer(&line)?;
                if count < -1 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid RESP array count",
                    ));
                }
                if count == -1 {
                    return Ok(raw);
                }
                let count = usize::try_from(count).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "RESP array count overflow")
                })?;
                if count > MAX_RESP_ITEMS {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "RESP array bound",
                    ));
                }
                for _ in 0..count {
                    raw.extend(read_resp_frame(reader).await?);
                    if raw.len() > MAX_RESP_FRAME {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "RESP frame bound",
                        ));
                    }
                }
            }
            b'%' => {
                let line = read_resp_line(reader, &mut raw).await?;
                let count = parse_resp_integer(&line)?;
                if count < -1 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid RESP map count",
                    ));
                }
                if count == -1 {
                    return Ok(raw);
                }
                let count = usize::try_from(count)
                    .ok()
                    .and_then(|count| count.checked_mul(2))
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "RESP map count overflow")
                    })?;
                if count > MAX_RESP_ITEMS {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "RESP map bound"));
                }
                for _ in 0..count {
                    raw.extend(read_resp_frame(reader).await?);
                    if raw.len() > MAX_RESP_FRAME {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "RESP frame bound",
                        ));
                    }
                }
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unsupported RESP marker",
                ));
            }
        }
        if raw.len() > MAX_RESP_FRAME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "RESP frame bound",
            ));
        }
        Ok(raw)
    })
}

async fn read_resp_line<R>(reader: &mut R, raw: &mut Vec<u8>) -> io::Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    let mut line = Vec::new();
    loop {
        let mut byte = [0_u8; 1];
        reader.read_exact(&mut byte).await?;
        raw.push(byte[0]);
        line.push(byte[0]);
        if line.len() > 128 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "RESP line bound",
            ));
        }
        if line.ends_with(b"\r\n") {
            return Ok(line);
        }
    }
}

fn parse_resp_integer(line: &[u8]) -> io::Result<i64> {
    let line = line
        .strip_suffix(b"\r\n")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "RESP line terminator"))?;
    std::str::from_utf8(line)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "RESP integer encoding"))?
        .parse::<i64>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "RESP integer"))
}

fn command_name(request: &[u8]) -> Option<String> {
    let mut cursor = 0;
    if request.get(cursor).copied()? != b'*' {
        return None;
    }
    cursor += 1;
    let (_, next) = raw_line(request, cursor)?;
    cursor = next;
    if request.get(cursor).copied()? != b'$' {
        return None;
    }
    cursor += 1;
    let (length, next) = raw_line(request, cursor)?;
    cursor = next;
    let length = std::str::from_utf8(length).ok()?.parse::<usize>().ok()?;
    let end = cursor.checked_add(length)?;
    let command = request.get(cursor..end)?;
    if request.get(end..end.checked_add(2)?)? != b"\r\n" {
        return None;
    }
    Some(std::str::from_utf8(command).ok()?.to_ascii_uppercase())
}

fn raw_line(bytes: &[u8], start: usize) -> Option<(&[u8], usize)> {
    let relative_end = bytes
        .get(start..)?
        .windows(2)
        .position(|pair| pair == b"\r\n")?;
    let end = start.checked_add(relative_end)?;
    Some((&bytes[start..end], end.checked_add(2)?))
}

fn fixture_values() -> (CatalogFixture, Uuid, Uuid, Uuid, Uuid) {
    let tenant_id = Uuid::new_v4();
    let user_id = Uuid::new_v4();
    let device_id = Uuid::new_v4();
    let service_id = Uuid::new_v4();
    let now = Utc::now();
    (
        CatalogFixture {
            tenants: vec![TenantRecord {
                tenant_id,
                display_name: "EC-014 lost-reply tenant".into(),
                active: true,
            }],
            users: vec![UserRecord {
                user_id,
                display_name: "EC-014 lost-reply user".into(),
            }],
            identities: vec![PrincipalIdentity {
                issuer: "https://issuer.ec014-lost-reply.fixture.invalid".into(),
                subject: format!("subject-{user_id}"),
                user_id,
            }],
            memberships: vec![MembershipRecord {
                tenant_id,
                user_id,
                role: MembershipRole::Member,
                active: true,
            }],
            devices: vec![FixtureDevice {
                tenant_id,
                device_id,
                owner_user_id: user_id,
                display_name: "EC-014 lost-reply device".into(),
                active: true,
                last_seen_at: Some(now),
            }],
            credentials: vec![CredentialRecord {
                tenant_id,
                device_id,
                credential_id: Uuid::new_v4(),
                spki_fingerprint: format!("{:064x}", user_id.as_u128()),
                serial: Some(format!("serial-{device_id}")),
                not_before: now - Duration::seconds(1),
                expires_at: now + Duration::hours(1),
                revoked_at: None,
                active: true,
            }],
            services: vec![ServiceSpec {
                tenant_id,
                device_id,
                service_id,
                service_type: "echo".into(),
                display_name: "EC-014 lost-reply echo".into(),
                capabilities: serde_json::json!({"operations":["echo:invoke"]}),
                version: 1,
                active: true,
            }],
            grants: vec![GrantSpec {
                tenant_id,
                principal_id: user_id,
                device_id,
                service_id,
                permissions: PermissionSet {
                    operations: BTreeSet::from(["echo:invoke".into()]),
                },
                constraints: serde_json::json!({"max_bytes":4096}),
                expires_at: Some(now + Duration::hours(1)),
                active: true,
            }],
        },
        tenant_id,
        user_id,
        device_id,
        service_id,
    )
}

async fn run_scenario(catalog: RedisCatalog, upstream_url: String, namespace: String) {
    catalog
        .activate_deployment_incarnation()
        .await
        .expect("activate EC-014 lost-reply incarnation");
    let (fixture, tenant_id, _user_id, device_id, _service_id) = fixture_values();
    catalog
        .seed_fixture(&fixture)
        .await
        .expect("seed EC-014 lost-reply fixture");

    let epoch_key = format!("tunnel-catalog:{namespace}:coord:epoch:{tenant_id}:{device_id}");
    let generation_key = format!("tunnel-catalog:{namespace}:meta:catalog_generation");
    let owner_key =
        format!("tunnel-catalog:{namespace}:coord:owner:{INCARNATION}:{tenant_id}:{device_id}");
    let observer_client =
        redis::Client::open(upstream_url.as_str()).expect("open baseline observer");
    let mut observer = observer_client
        .get_multiplexed_async_connection()
        .await
        .expect("connect baseline observer");
    let epoch_before: String = observer
        .get(&epoch_key)
        .await
        .expect("read baseline owner epoch");
    let generation_before: String = observer
        .get(&generation_key)
        .await
        .expect("read baseline catalog generation");

    let proxy = LoopbackProxy::start(&upstream_url).await;
    let control = proxy.control.clone();
    let proxied = RedisCatalog::connect_for_recovery(&proxy.url, &namespace, INCARNATION)
        .await
        .expect("connect proxied catalog");
    control.arm_selected_mutation();
    let request = OwnerClaimRequest {
        deployment_incarnation: INCARNATION.into(),
        tenant_id,
        device_id,
        node_id: "lost-reply-node".into(),
        boot_id: "lost-reply-boot".into(),
        session_id: "lost-reply-session".into(),
        lease_expires_at: Utc::now() + Duration::seconds(10),
    };
    let outcome = timeout(StdDuration::from_secs(5), proxied.claim_owner(&request)).await;
    control.wait_selected_mutation().await;
    assert_typed_unknown(outcome, "owner claim");
    // Keep the failed catalog handle and proxy listener alive briefly. If the
    // Redis driver had a background retry/reconnect path, a second selected
    // EVAL would be counted here rather than being hidden by immediate drop.
    timeout(
        StdDuration::from_secs(1),
        tokio::time::sleep(StdDuration::from_millis(250)),
    )
    .await
    .expect("bounded post-error retry observation");
    assert_eq!(control.selected_count(), 1, "no post-error EVAL replay");
    drop(proxied);
    proxy.shutdown().await;
    assert_eq!(control.selected_count(), 1, "selected EVAL must run once");

    let observer_client = redis::Client::open(upstream_url.as_str()).expect("open commit observer");
    let mut observer = observer_client
        .get_multiplexed_async_connection()
        .await
        .expect("connect commit observer");
    let epoch_after: String = observer
        .get(&epoch_key)
        .await
        .expect("read committed owner epoch");
    let generation_after: String = observer
        .get(&generation_key)
        .await
        .expect("read committed catalog generation");
    let owner_node: Option<String> = observer
        .hget(&owner_key, "node_id")
        .await
        .expect("read committed owner node");
    let owner_epoch: Option<String> = observer
        .hget(&owner_key, "owner_epoch")
        .await
        .expect("read committed owner hash epoch");
    assert_eq!(owner_node.as_deref(), Some("lost-reply-node"));
    assert_eq!(owner_epoch.as_deref(), Some(epoch_after.as_str()));
    // The typed unknown outcome is reconciled only by a fresh authoritative
    // read: the committed claim is visible with the exact requested token.
    let reconciled = catalog
        .current_owner(tenant_id, device_id, Utc::now())
        .await
        .expect("authoritative owner read after the lost reply")
        .expect("the lost-reply claim committed and is readable");
    assert_eq!(reconciled.token.node_id, request.node_id);
    assert_eq!(reconciled.token.boot_id, request.boot_id);
    assert_eq!(reconciled.token.session_id, request.session_id);
    assert_eq!(
        reconciled.token.epoch.to_string(),
        epoch_after,
        "the read returns the epoch the lost-reply write committed"
    );
    assert_eq!(
        epoch_after.parse::<u64>().expect("parse committed epoch"),
        epoch_before.parse::<u64>().expect("parse baseline epoch") + 1
    );
    assert_eq!(
        generation_after
            .parse::<u64>()
            .expect("parse committed generation"),
        generation_before
            .parse::<u64>()
            .expect("parse baseline generation")
            + 1
    );
}

/// A lost reply after dispatch is the typed unknown outcome, never a generic
/// database error, a timeout, or a success.
fn assert_typed_unknown<T>(
    outcome: Result<Result<T, CatalogError>, tokio::time::error::Elapsed>,
    what: &str,
) {
    match outcome {
        Ok(Ok(_)) => panic!("lost reply was incorrectly reported as a successful {what}"),
        Ok(Err(CatalogError::WriteOutcomeUnknown(cause))) => {
            assert!(
                matches!(
                    cause,
                    UnknownWriteCause::ConnectionLost | UnknownWriteCause::ReplyTimeout
                ),
                "unexpected unknown-write cause {cause:?}"
            );
        }
        Ok(Err(error)) => {
            panic!("lost {what} reply must be the typed unknown outcome, got: {error}")
        }
        Err(_) => panic!("the catalog must report the lost {what} reply within its own bound"),
    }
}

#[derive(Clone, Copy)]
enum RenewalFault {
    SingleLoss,
    GroupLoss,
    GroupMalformed,
}

/// EC-020: a committed owner *renewal* whose reply is lost is the typed
/// unknown outcome; the catalog never replays it, and the next authoritative
/// read shows the lease the lost write actually committed.
async fn run_renew_scenario(
    catalog: RedisCatalog,
    upstream_url: String,
    namespace: String,
    fault: RenewalFault,
    transport: RedisTransport,
) {
    catalog
        .activate_deployment_incarnation()
        .await
        .expect("activate EC-020 lost-reply incarnation");
    let (fixture, tenant_id, _user_id, device_id, _service_id) = fixture_values();
    catalog
        .seed_fixture(&fixture)
        .await
        .expect("seed EC-020 lost-reply fixture");
    let claim = catalog
        .claim_owner(&OwnerClaimRequest {
            deployment_incarnation: INCARNATION.into(),
            tenant_id,
            device_id,
            node_id: "lost-renew-node".into(),
            boot_id: "lost-renew-boot".into(),
            session_id: "lost-renew-session".into(),
            lease_expires_at: Utc::now() + Duration::seconds(5),
        })
        .await
        .expect("direct owner claim before the lost renewal");

    let proxy = LoopbackProxy::start(&upstream_url).await;
    let control = proxy.control.clone();
    let proxied = RedisCatalog::connect_for_recovery(&proxy.url, &namespace, INCARNATION)
        .await
        .expect("connect proxied catalog");
    proxied
        .use_transport(transport)
        .await
        .expect("change the lanes");
    control.malformed.store(
        matches!(fault, RenewalFault::GroupMalformed),
        Ordering::Release,
    );
    control.arm_selected_mutation();
    let renewed_lease = Utc::now() + Duration::seconds(25);
    let rows = match fault {
        RenewalFault::SingleLoss => 1,
        RenewalFault::GroupLoss | RenewalFault::GroupMalformed => 32,
    };
    // Queue an entire group on the current-thread runtime before yielding.
    // One live token extends the lease, the others cannot. No result is
    // trustworthy after the shared reply goes missing.
    let mut renewals = JoinSet::new();
    for index in 0..rows {
        let mut token = claim.token.clone();
        let mut lease = renewed_lease;
        if index != 0 {
            token.session_id = format!("replaced-session-{index}");
            lease += Duration::seconds(1);
        }
        let client = proxied.clone();
        renewals.spawn(async move {
            timeout(PROXY_IO_DEADLINE, client.renew_owner(&token, lease)).await
        });
    }
    for _ in 0..rows {
        let outcome = renewals.join_next().await.unwrap().unwrap();
        match fault {
            RenewalFault::GroupMalformed => assert!(
                matches!(
                    outcome,
                    Ok(Err(CatalogError::WriteOutcomeUnknown(
                        UnknownWriteCause::InvalidReply
                    )))
                ),
                "unexpected outcome {outcome:?}"
            ),
            _ => assert_typed_unknown(outcome, "owner renewal"),
        }
    }
    control.wait_selected_mutation().await;
    timeout(
        StdDuration::from_secs(1),
        tokio::time::sleep(StdDuration::from_millis(250)),
    )
    .await
    .expect("bounded post-error retry observation");
    assert_eq!(control.selected_count(), 1, "no post-error renewal replay");
    drop(proxied);
    proxy.shutdown().await;
    assert_eq!(
        control.selected_count(),
        1,
        "selected renewal EVAL must run once"
    );

    let reconciled = catalog
        .current_owner(tenant_id, device_id, Utc::now())
        .await
        .expect("authoritative owner read after the lost renewal reply")
        .expect("the owner survives the lost renewal reply");
    assert_eq!(
        reconciled.token, claim.token,
        "the exact owner token is unchanged by the lost reply"
    );
    assert!(
        reconciled.lease_expires_at > claim.lease_expires_at,
        "the lost-reply renewal committed: {} is not after {}",
        reconciled.lease_expires_at,
        claim.lease_expires_at
    );
    assert_eq!(
        reconciled.lease_expires_at.timestamp_micros(),
        renewed_lease.timestamp_micros(),
        "the read returns exactly the lease the lost write committed"
    );
    assert!(
        catalog
            .release_owner(&claim.token)
            .await
            .expect("release the reconciled owner"),
        "the reconciled token remains releasable"
    );
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn m7_ec020_committed_owner_renew_withheld_reply_is_typed_unknown_and_reconciles() {
    check_withheld_renewal(RenewalFault::SingleLoss).await;
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn one_lost_group_reply_requires_readback_for_every_renewal_without_replay() {
    check_withheld_renewal(RenewalFault::GroupLoss).await;
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn one_malformed_group_reply_cannot_confirm_or_reject_any_renewal() {
    check_withheld_renewal(RenewalFault::GroupMalformed).await;
}

async fn check_withheld_renewal(fault: RenewalFault) {
    for transport in [RedisTransport::Off, RedisTransport::Maintenance] {
        check_withheld_renewal_over(fault, transport).await;
    }
}

async fn check_withheld_renewal_over(fault: RenewalFault, transport: RedisTransport) {
    let upstream_url = std::env::var("TUNNEL_CATALOG_REDIS_URL")
        .expect("EC-020 lost-reply test requires TUNNEL_CATALOG_REDIS_URL");
    let namespace = format!("test-ec020-lost-renew-{}", Uuid::new_v4());
    let cleanup_catalog =
        RedisCatalog::connect_for_recovery(&upstream_url, &namespace, INCARNATION)
            .await
            .expect("connect cleanup catalog");
    let scenario_catalog = cleanup_catalog.clone();
    let scenario_upstream = upstream_url.clone();
    let scenario_namespace = namespace.clone();
    let mut scenario = tokio::spawn(async move {
        run_renew_scenario(
            scenario_catalog,
            scenario_upstream,
            scenario_namespace,
            fault,
            transport,
        )
        .await;
    });
    let primary = match timeout(StdDuration::from_secs(30), &mut scenario).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(join_error)) if join_error.is_panic() => {
            Err(format!("scenario panicked: {join_error}"))
        }
        Ok(Err(join_error)) => Err(format!("scenario did not complete: {join_error}")),
        Err(_) => {
            scenario.abort();
            let _ = scenario.await;
            Err("scenario deadline exceeded after 30 seconds".into())
        }
    };
    let cleanup = match timeout(
        StdDuration::from_secs(5),
        cleanup_catalog.cleanup_fixture_namespace(),
    )
    .await
    {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(format!("cleanup failed: {error}")),
        Err(_) => Err("cleanup deadline exceeded after 5 seconds".into()),
    };
    match (primary, cleanup) {
        (Ok(()), Ok(())) => {}
        (primary, cleanup) => {
            panic!(
                "EC-020 lost-renewal scenario failed ({transport:?}): primary={primary:?}; cleanup={cleanup:?}"
            )
        }
    }
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn m7_ec014_committed_owner_write_withheld_reply_is_bounded_unknown_once() {
    let upstream_url = std::env::var("TUNNEL_CATALOG_REDIS_URL")
        .expect("EC-014 lost-reply test requires TUNNEL_CATALOG_REDIS_URL");
    let namespace = format!("test-ec014-lost-reply-{}", Uuid::new_v4());
    let cleanup_catalog =
        RedisCatalog::connect_for_recovery(&upstream_url, &namespace, INCARNATION)
            .await
            .expect("connect cleanup catalog");
    let scenario_catalog = cleanup_catalog.clone();
    let scenario_upstream = upstream_url.clone();
    let scenario_namespace = namespace.clone();
    let mut scenario = tokio::spawn(async move {
        run_scenario(scenario_catalog, scenario_upstream, scenario_namespace).await;
    });

    let primary = match timeout(StdDuration::from_secs(30), &mut scenario).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(join_error)) if join_error.is_panic() => {
            Err(format!("scenario panicked: {join_error}"))
        }
        Ok(Err(join_error)) => Err(format!("scenario did not complete: {join_error}")),
        Err(_) => {
            scenario.abort();
            let _ = scenario.await;
            Err("scenario deadline exceeded after 30 seconds".into())
        }
    };
    let cleanup = match timeout(
        StdDuration::from_secs(5),
        cleanup_catalog.cleanup_fixture_namespace(),
    )
    .await
    {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(format!("cleanup failed: {error}")),
        Err(_) => Err("cleanup deadline exceeded after 5 seconds".into()),
    };
    match (primary, cleanup) {
        (Ok(()), Ok(())) => {}
        (primary, cleanup) => {
            panic!("EC-014 lost-reply scenario failed: primary={primary:?}; cleanup={cleanup:?}")
        }
    }
}

/// M6-C56: a committed successor credential whose reply is lost is the typed
/// unknown outcome.  The caller reconciles the assigned SPKI/credential UUID
/// through the existing bounded `resolve_device` reader, and the proxy proves
/// that the rotation EVAL was not replayed.
async fn run_credential_rotation_scenario(
    catalog: RedisCatalog,
    upstream_url: String,
    namespace: String,
) {
    catalog
        .activate_deployment_incarnation()
        .await
        .expect("activate M6-C56 lost-reply incarnation");
    let (fixture, tenant_id, user_id, device_id, _service_id) = fixture_values();
    let previous = fixture
        .credentials
        .first()
        .cloned()
        .expect("M6-C56 lost-reply predecessor");
    catalog
        .seed_fixture(&fixture)
        .await
        .expect("seed M6-C56 lost-reply fixture");

    let replacement = CredentialRecord {
        tenant_id,
        device_id,
        credential_id: Uuid::new_v4(),
        spki_fingerprint: format!("{:064x}", Uuid::new_v4().as_u128()),
        serial: Some("m6c56-lost-reply-successor".into()),
        not_before: Utc::now() - Duration::seconds(1),
        expires_at: previous.expires_at + Duration::hours(1),
        revoked_at: None,
        active: true,
    };
    let overlap_until = Utc::now() + Duration::minutes(10);

    let proxy = LoopbackProxy::start(&upstream_url).await;
    let control = proxy.control.clone();
    let proxied = RedisCatalog::connect_for_recovery(&proxy.url, &namespace, INCARNATION)
        .await
        .expect("connect proxied M6-C56 catalog");
    control.arm_selected_mutation();
    let outcome = timeout(
        StdDuration::from_secs(5),
        proxied.add_credential(user_id, previous.credential_id, &replacement, overlap_until),
    )
    .await;
    control.wait_selected_mutation().await;
    assert_typed_unknown(outcome, "credential rotation");
    timeout(
        StdDuration::from_secs(1),
        tokio::time::sleep(StdDuration::from_millis(250)),
    )
    .await
    .expect("bounded post-error rotation retry observation");
    assert_eq!(
        control.selected_count(),
        1,
        "no post-error credential rotation replay"
    );
    drop(proxied);
    proxy.shutdown().await;
    assert_eq!(
        control.selected_count(),
        1,
        "selected credential rotation EVAL must run once"
    );

    let candidate_key = format!(
        "tunnel-catalog:{}:credential:{}:{}:{}",
        namespace, tenant_id, device_id, replacement.credential_id
    );
    let observer_client =
        redis::Client::open(upstream_url.as_str()).expect("open M6-C56 lost-reply observer");
    let mut observer = observer_client
        .get_multiplexed_async_connection()
        .await
        .expect("connect M6-C56 lost-reply observer");
    let candidate_exists: bool = observer
        .exists::<_, bool>(&candidate_key)
        .await
        .expect("read committed successor");
    assert!(candidate_exists, "lost-reply successor must be durable");

    let reconciled = catalog
        .resolve_device(&replacement.spki_fingerprint, Utc::now())
        .await
        .expect("reconcile successor after lost reply")
        .expect("successor must resolve after lost reply");
    assert_eq!(reconciled.credential_id, replacement.credential_id);
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn m6c56_committed_rotation_withheld_reply_is_typed_unknown_and_reconciles() {
    let upstream_url = std::env::var("TUNNEL_CATALOG_REDIS_URL")
        .expect("M6-C56 lost-reply test requires TUNNEL_CATALOG_REDIS_URL");
    let namespace = format!("test-m6c56-lost-reply-{}", Uuid::new_v4());
    let cleanup_catalog =
        RedisCatalog::connect_for_recovery(&upstream_url, &namespace, INCARNATION)
            .await
            .expect("connect M6-C56 lost-reply cleanup catalog");
    let scenario_catalog = cleanup_catalog.clone();
    let scenario_upstream = upstream_url.clone();
    let scenario_namespace = namespace.clone();
    let mut scenario = tokio::spawn(async move {
        run_credential_rotation_scenario(scenario_catalog, scenario_upstream, scenario_namespace)
            .await;
    });

    let primary = match timeout(StdDuration::from_secs(30), &mut scenario).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(join_error)) if join_error.is_panic() => {
            Err(format!("scenario panicked: {join_error}"))
        }
        Ok(Err(join_error)) => Err(format!("scenario did not complete: {join_error}")),
        Err(_) => {
            scenario.abort();
            let _ = scenario.await;
            Err("scenario deadline exceeded after 30 seconds".into())
        }
    };
    let cleanup = match timeout(
        StdDuration::from_secs(5),
        cleanup_catalog.cleanup_fixture_namespace(),
    )
    .await
    {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(format!("cleanup failed: {error}")),
        Err(_) => Err("cleanup deadline exceeded after 5 seconds".into()),
    };
    match (primary, cleanup) {
        (Ok(()), Ok(())) => {}
        (primary, cleanup) => {
            panic!("M6-C56 lost-rotation scenario failed: primary={primary:?}; cleanup={cleanup:?}")
        }
    }
}

/// M7-C189: a signed membership publish whose reply is lost after it was
/// dispatched is the typed unknown outcome, because it may have committed --
/// and here it did.  The catalog used to report it as a definite
/// `Database` failure, so a control plane that trusted that and re-signed the
/// same version with a fresh issue time was refused as a same-version
/// conflict on every retry (the chaos gate's re-signer, M7-C188).
async fn run_membership_publish_scenario(
    catalog: RedisCatalog,
    upstream_url: String,
    namespace: String,
) {
    let node_id = "relay-c189";
    let committed = format!(r#"{{"node_id":"{node_id}","issued":"first"}}"#).into_bytes();
    let proxy = LoopbackProxy::start(&upstream_url).await;
    let control = proxy.control.clone();
    let proxied = RedisMembershipPublisher::connect(&proxy.url, &namespace)
        .await
        .expect("connect proxied membership publisher");
    control.arm_selected_mutation();
    let outcome = timeout(
        StdDuration::from_secs(5),
        proxied.publish_signed_membership_for_node(
            node_id,
            &SignedMembershipRecord {
                version: 2,
                bytes: committed.clone(),
            },
        ),
    )
    .await;
    control.wait_selected_mutation().await;
    assert_typed_unknown(outcome, "membership publish");
    drop(proxied);
    proxy.shutdown().await;
    assert_eq!(
        control.selected_count(),
        1,
        "the membership publish EVAL must run exactly once"
    );

    // The lost-reply publish committed: the unknown outcome was the truth.
    let records = catalog
        .read_signed_memberships()
        .await
        .expect("authoritative directory read after the lost publish reply");
    assert_eq!(records.len(), 1, "exactly the lost-reply record is present");
    assert_eq!(records[0].version, 2);
    assert_eq!(records[0].bytes, committed);

    // Why the outcome must not read as a definite failure: re-signing the
    // same version is refused, and only a strictly newer version succeeds.
    let direct = RedisMembershipPublisher::connect(&upstream_url, &namespace)
        .await
        .expect("connect direct membership publisher");
    let resigned = format!(r#"{{"node_id":"{node_id}","issued":"second"}}"#).into_bytes();
    match direct
        .publish_signed_membership_for_node(
            node_id,
            &SignedMembershipRecord {
                version: 2,
                bytes: resigned.clone(),
            },
        )
        .await
    {
        Err(CatalogError::Conflict(_)) => {}
        other => panic!("a same-version re-sign must be a conflict, got {other:?}"),
    }
    direct
        .publish_signed_membership_for_node(
            node_id,
            &SignedMembershipRecord {
                version: 3,
                bytes: resigned,
            },
        )
        .await
        .expect("a strictly newer version replaces the committed record");
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn m7_c189_membership_publish_withheld_reply_is_typed_unknown_and_committed() {
    let upstream_url = std::env::var("TUNNEL_CATALOG_REDIS_URL")
        .expect("M7-C189 lost-reply test requires TUNNEL_CATALOG_REDIS_URL");
    let namespace = format!("test-c189-lost-publish-{}", Uuid::new_v4());
    let cleanup_catalog = RedisCatalog::connect(&upstream_url, &namespace)
        .await
        .expect("connect cleanup catalog");
    let scenario_catalog = cleanup_catalog.clone();
    let scenario_upstream = upstream_url.clone();
    let scenario_namespace = namespace.clone();
    let mut scenario = tokio::spawn(async move {
        run_membership_publish_scenario(scenario_catalog, scenario_upstream, scenario_namespace)
            .await;
    });
    let primary = match timeout(StdDuration::from_secs(30), &mut scenario).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(join_error)) if join_error.is_panic() => {
            Err(format!("scenario panicked: {join_error}"))
        }
        Ok(Err(join_error)) => Err(format!("scenario did not complete: {join_error}")),
        Err(_) => {
            scenario.abort();
            let _ = scenario.await;
            Err("scenario deadline exceeded after 30 seconds".into())
        }
    };
    let cleanup = match timeout(
        StdDuration::from_secs(5),
        cleanup_catalog.cleanup_fixture_namespace(),
    )
    .await
    {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(format!("cleanup failed: {error}")),
        Err(_) => Err("cleanup deadline exceeded after 5 seconds".into()),
    };
    match (primary, cleanup) {
        (Ok(()), Ok(())) => {}
        (primary, cleanup) => {
            panic!(
                "M7-C189 lost membership publish scenario failed: primary={primary:?}; \
                 cleanup={cleanup:?}"
            )
        }
    }
}

/// The connection breaks with batches of owner claims on their way and more
/// of them waiting (M6-C892).  Redis has run some and not others, and no
/// caller can tell: each hears that its outcome is unknown.  Each settles
/// that as the relay does, by reading the owner and releasing its own exact
/// token.  After that every device joins again, once.
#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_batch_of_claims_with_lost_replies_is_unknown_to_every_caller() {
    const DEVICES: usize = 100;
    // In the middle of the second batch, while the others wait.
    const RUN: usize = 8;
    // A device's claims go over one of a few connections, by its identifier.
    // These all share one, however many there are, up to sixteen.
    const ALIKE: u128 = 720_720;
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL").expect("lost batch Redis URL");
    let namespace = format!("test-lost-batch-{}", Uuid::new_v4().simple());
    let catalog = RedisCatalog::connect_for_recovery(&url, &namespace, INCARNATION)
        .await
        .expect("connect the direct catalog");
    catalog.activate_deployment_incarnation().await.unwrap();
    let (mut fixture, tenant_id, _, first, _) = fixture_values();
    for _ in 1..DEVICES {
        let mut device = fixture.devices[0].clone();
        let id = Uuid::new_v4().as_u128();
        device.device_id = Uuid::from_u128(id - id % ALIKE + first.as_u128() % ALIKE);
        fixture.devices.push(device);
    }
    catalog.seed_fixture(&fixture).await.unwrap();
    let devices: Vec<_> = fixture.devices.iter().map(|it| it.device_id).collect();
    let request = |device_id, session: &str| OwnerClaimRequest {
        deployment_incarnation: INCARNATION.into(),
        tenant_id,
        device_id,
        node_id: "lost-batch-node".into(),
        boot_id: "lost-batch-boot".into(),
        session_id: format!("{session}-{device_id}"),
        lease_expires_at: Utc::now() + Duration::seconds(20),
    };
    // Redis knows the script from here on, so claims go by hash.
    let warm = catalog.claim_owner(&request(first, "warm")).await.unwrap();
    assert!(catalog.release_owner(&warm.token).await.unwrap());

    let proxy = LoopbackProxy::start(&url).await;
    let control = proxy.control.clone();
    let proxied = RedisCatalog::connect_for_recovery(&proxy.url, &namespace, INCARNATION)
        .await
        .expect("connect proxied catalog");
    control.cut_after_hashed.store(RUN, Ordering::Release);
    control.arm_selected_mutation();
    let mut claims = JoinSet::new();
    for device in &devices {
        let (proxied, request) = (proxied.clone(), request(*device, "lost"));
        claims.spawn(async move {
            let outcome = timeout(PROXY_IO_DEADLINE, proxied.claim_owner(&request)).await;
            (request.device_id, outcome)
        });
    }
    // A claim that still waited for its turn was never sent, and says so.
    let mut unsent = Vec::new();
    while let Some(outcome) = claims.join_next().await {
        match outcome.unwrap() {
            (device, Ok(Err(CatalogError::Database(_)))) => unsent.push(device),
            (_, outcome) => assert_typed_unknown(outcome, "owner claim"),
        }
    }
    assert!(unsent.len() < devices.len() - RUN);
    control.wait_selected_mutation().await;
    drop(proxied);
    proxy.shutdown().await;
    assert_eq!(control.selected_count(), RUN, "none is sent twice");

    let mut committed = 0;
    for device in &devices {
        let owner = catalog
            .current_owner(tenant_id, *device, Utc::now())
            .await
            .unwrap();
        if let Some(owner) = owner {
            assert!(!unsent.contains(device), "it was called unsent");
            assert_eq!(owner.token.session_id, format!("lost-{device}"));
            assert_eq!(owner.token.epoch, if *device == first { 2 } else { 1 });
            assert!(catalog.release_owner(&owner.token).await.unwrap());
            committed += 1;
        }
    }
    assert_eq!(committed, RUN, "exactly those that Redis ran");
    for device in &devices {
        let again = request(*device, "again");
        let claim = catalog
            .claim_owner(&again)
            .await
            .expect("nothing in its way");
        assert_eq!(claim.token.session_id, again.session_id);
        let second = catalog.claim_owner(&request(*device, "double")).await;
        assert!(matches!(second, Err(CatalogError::OwnerBusy)), "{second:?}");
    }
    catalog.cleanup_fixture_namespace().await.unwrap();
}
