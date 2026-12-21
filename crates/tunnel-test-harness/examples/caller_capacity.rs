//! Measure the caller and a loopback TLS listener without a tunnel.
//! This is a control for scripts/http-load.py. No exit or group rate exists.
//! Run from the repository with --smoke or --measure. See docs/http-load.md.

use axum::{
    Router,
    body::Body,
    extract::{Path, Request, State},
    http::{Method, StatusCode, Version},
    response::Response,
    routing::any,
};
use bytes::Bytes;
use futures_util::{StreamExt, stream};
use serde::Deserialize;
use serde_json::json;
use std::{
    convert::Infallible,
    env,
    net::Ipv4Addr,
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{io::AsyncWriteExt, net::TcpListener, process::Command, time::timeout};
use tokio_util::sync::CancellationToken;
use tunnel_test_harness::FixturePki;
use uuid::Uuid;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
const STARTS: usize = 2950;
const CONCURRENCY: usize = 12;
const MIB: usize = 1 << 20;
const CHUNK: usize = 64 * 1024;
const SERVICE: &str = "11111111-1111-4111-8111-111111111111";
const EXIT: &str = "22222222-2222-4222-8222-222222222222";

// Keep this byte-for-byte equivalent to scripts/http-load-origin.cjs's
// localPayload. The first 256 bytes retain the fill value; every later
// complete little-endian word depends on its offset so a repeated block fails
// the caller's incremental response check.
fn local_payload(size: usize, fill: u8) -> Vec<u8> {
    let mut body = vec![fill; size];
    let seed = u32::from(fill).wrapping_mul(0x0101_0101);
    for offset in (256..size.saturating_sub(3)).step_by(4) {
        let word = (offset as u32 / 4).wrapping_mul(0x9e37_79b1) ^ seed;
        body[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
    }
    body
}

// A separate bit for each possible request, including 64 warm-up slots.
// HTTP/2 can deliver the requests out of index order.
struct Receipts {
    warm: AtomicU64,
    seen: Vec<AtomicU64>,
    limit: usize,
}

impl Receipts {
    fn new(limit: usize) -> Self {
        Self {
            warm: AtomicU64::new(0),
            seen: (0..limit.div_ceil(64)).map(|_| AtomicU64::new(0)).collect(),
            limit,
        }
    }

    fn insert(&self, phase: usize, index: usize) -> bool {
        let word = match phase {
            50 if index < 64 => &self.warm,
            0 if index < self.limit => &self.seen[index / 64],
            _ => return false,
        };
        let bit = 1_u64 << (index % 64);
        word.fetch_or(bit, Ordering::Relaxed) & bit == 0
    }

    fn complete(&self, count: usize) -> bool {
        count > 0
            && count <= self.limit
            && self.warm.load(Ordering::Relaxed) == u64::MAX
            && self.seen.iter().enumerate().all(|(i, word)| {
                let bits = count.saturating_sub(i * 64).min(64);
                word.load(Ordering::Relaxed)
                    == u64::MAX.checked_shr((64 - bits) as u32).unwrap_or(0)
            })
    }
}

struct Fixture {
    authorization: String,
    receipts: Receipts,
    rejected: AtomicBool,
    upload: Bytes,
    reply: Bytes,
}

impl Fixture {
    fn new(token: &str, upload: bool, limit: usize) -> Self {
        Self {
            authorization: format!("Bearer {token}"),
            receipts: Receipts::new(limit),
            rejected: AtomicBool::new(false),
            upload: Bytes::from(local_payload(if upload { MIB } else { 0 }, b'x')),
            reply: Bytes::from(local_payload(if upload { 256 } else { 4 * MIB }, b'z')),
        }
    }
}

async fn respond(
    State(fixture): State<Arc<Fixture>>,
    Path((phase, index)): Path<(usize, usize)>,
    request: Request,
) -> std::result::Result<Response, StatusCode> {
    let reject = || {
        fixture.rejected.store(true, Ordering::Relaxed);
        StatusCode::BAD_REQUEST
    };
    let up = fixture.upload.len();
    let down = fixture.reply.len();
    let method = if up == 0 { Method::GET } else { Method::POST };
    let headers = request.headers();
    if request.version() != Version::HTTP_2
        || request.method() != method
        || request.uri().query() != Some(format!("upload={up}&download={down}").as_str())
        || headers
            .get("authorization")
            .is_none_or(|v| v != fixture.authorization.as_str())
        || headers.get("x-exit-node-id").is_none_or(|v| v != EXIT)
        || headers.get("x-service-id").is_none_or(|v| v != SERVICE)
        || headers
            .get("content-length")
            .map_or(up != 0, |v| v != up.to_string().as_str())
    {
        return Err(reject());
    }

    let mut data = request.into_body().into_data_stream();
    let mut got = 0;
    while let Some(chunk) = data.next().await {
        let chunk = chunk.map_err(|_| reject())?;
        if chunk.len() > up - got || chunk[..] != fixture.upload[got..got + chunk.len()] {
            return Err(reject());
        }
        got += chunk.len();
    }
    if got != up || !fixture.receipts.insert(phase, index) {
        return Err(reject());
    }

    let receipt = Bytes::from(format!("a:{phase}:{index}\n"));
    let length = receipt.len() + down;
    let reply = fixture.reply.clone();
    let chunks = std::iter::once(receipt).chain(
        (0..down)
            .step_by(CHUNK)
            .map(move |i| reply.slice(i..(i + CHUNK).min(down))),
    );
    Response::builder()
        .header("content-length", length)
        .header("content-type", "application/octet-stream")
        .body(Body::from_stream(stream::iter(
            chunks.map(Ok::<_, Infallible>),
        )))
        .map_err(|_| reject())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Measurement {
    count: usize,
    elapsed_ms: f64,
    caller_cpu_ms: f64,
    p95_ms: f64,
    host_busy_percent: Option<f64>,
}

// A failed step has no rate. Only closed labels and counters may be
// reported, even if the subprocess prints unexpected text to its pipe.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FailedStep<'a> {
    failure: &'a str,
    warmup: bool,
    warmup_post_unknown: bool,
    attempted: u32,
    ok: u32,
    unknown_posts: u32,
    min_offset: Option<u32>,
    unconfirmed: u32,
}

fn caller_failure(output: &[u8]) -> String {
    let Ok(f) = serde_json::from_slice::<FailedStep<'_>>(output) else {
        return "caller setup or process failed, check Node and TLS support".into();
    };
    let code = match f.failure {
        "TIMEOUT" | "INCOMPLETE" | "CONNECTION_RESET" | "CONNECTION" | "LOCAL_PORT"
        | "H2_REFUSED" | "H2_RESET" | "H2_CALM" | "H2_CANCEL" | "H2_INTERNAL" | "H2_GOAWAY"
        | "H2_SESSION" | "INVALID_BODY" | "SHORT_BODY" | "EXTRA_BODY" | "INVALID_PREFIX"
        | "WRONG_EXIT" | "AUTH" | "HTTP_4XX" | "UNEXPECTED_STATUS" | "OVERSIZE_ERROR"
        | "WORKER_FAILURE" | "REQUEST_ERRORS" | "ACCOUNTING" => f.failure,
        _ => "UNKNOWN",
    };
    format!(
        "caller failure={code} warmup={} warmup_post_unknown={} attempted={} ok={} unknown_posts={} min_offset={} unconfirmed={}",
        f.warmup,
        f.warmup_post_unknown,
        f.attempted,
        f.ok,
        f.unknown_posts,
        f.min_offset
            .map_or_else(|| "none".into(), |n| n.to_string()),
        f.unconfirmed,
    )
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn cpu_ms() -> Option<f64> {
    use rustix::time::{ClockId, clock_gettime};
    let t = clock_gettime(ClockId::ProcessCPUTime);
    Some(t.tv_sec as f64 * 1000.0 + t.tv_nsec as f64 / 1_000_000.0)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn cpu_ms() -> Option<f64> {
    None
}

// No credentials in argv, reports, inherited debug settings or files.
// The Rust process owns the listener and always tears down the caller.
async fn caller(config: serde_json::Value) -> Result<Measurement> {
    let mut cmd = Command::new("node");
    for name in [
        "SSLKEYLOGFILE",
        "NODE_OPTIONS",
        "NODE_DEBUG",
        "NODE_DEBUG_NATIVE",
        "NODE_EXTRA_CA_CERTS",
        "NODE_TLS_REJECT_UNAUTHORIZED",
        "NODE_USE_ENV_PROXY",
        "NODE_V8_COVERAGE",
        "OPENSSL_CONF",
    ] {
        cmd.env_remove(name);
    }
    let mut child = cmd
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts"))
        .args(["http-load.cjs", "--caller-control"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let mut input = child.stdin.take().ok_or("no caller pipe")?;
    input.write_all(&serde_json::to_vec(&config)?).await?;
    drop(input);
    let output = child.wait_with_output().await?;
    if !output.status.success() {
        return Err(caller_failure(&output.stdout).into());
    }
    serde_json::from_slice(&output.stdout).map_err(|_| "invalid caller measurement".into())
}

async fn trial(round: usize, upload: bool, workers: usize, seconds: usize) -> Result<()> {
    let pki = FixturePki::new()?;
    let leaf = pki.issue_server_with_loopback_ip("caller-control")?;
    let tls = tunnel_transport::load_consumer_server_config_from_pem(
        leaf.certificate_pem.as_bytes(),
        leaf.private_key_pem.as_bytes(),
        None,
    )?;
    let token = (0..12)
        .map(|_| Uuid::new_v4().simple().to_string())
        .collect::<String>();
    let state = Arc::new(Fixture::new(&token, upload, seconds * STARTS));
    let router = Router::new()
        .route("/load/{phase}/{index}", any(respond))
        .with_state(state.clone());
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let port = listener.local_addr()?.port();
    let cancel = CancellationToken::new();
    let server = tokio::spawn(tunnel_transport::serve(
        listener,
        router,
        tls,
        cancel.clone(),
    ));
    let profile = if upload { "upload" } else { "download" };
    let config = json!({
        "target": "local", "selector": "a", "service": SERVICE, "id": EXIT, "port": port,
        "metricsPort": port, "ca": pki.server_ca.certificate_pem, "bearer": token,
        "profile": profile, "connection": "h2", "generatorWorkers": workers, "concurrency": CONCURRENCY,
        "phase": 0, "h2WindowKiB": 5120, "warmup": 64, "requests": 0, "seconds": seconds, "rate": STARTS
    });

    let start = cpu_ms();
    let result = timeout(Duration::from_secs(60), caller(config)).await;
    cancel.cancel();
    timeout(Duration::from_secs(10), server).await???;
    let cpu = start.zip(cpu_ms()).map(|(a, b)| b - a);
    let stage = format!("round={round} profile={profile} workers={workers}");
    let m = result
        .map_err(|_| format!("{stage} caller exceeded 60 seconds"))?
        .map_err(|error| format!("{stage} {error}"))?;
    if state.rejected.load(Ordering::Relaxed)
        || !state.receipts.complete(m.count)
        || m.elapsed_ms < seconds as f64 * 1000.0
        || m.caller_cpu_ms <= 0.0
        || m.p95_ms <= 0.0
    {
        return Err(format!("{stage} incomplete or mismatched direct measurement").into());
    }
    let count = m.count as f64;
    // Whitelist scalar results. No raw data, URLs or credentials.
    println!(
        "{}",
        json!({
            "control": "direct-loopback", "round": round, "profile": profile, "workers": workers,
            "seconds": seconds, "ok": m.count, "elapsedMs": m.elapsed_ms, "totalRps": count * 1000.0 / m.elapsed_ms,
            "p95Ms": m.p95_ms, "callerCpuMsPerCall": m.caller_cpu_ms/count,
            "listenerCpuMsPerCall": cpu.map(|time|time/count), "hostBusyPercent": m.host_busy_percent
        })
    );
    Ok(())
}

const CASES: [(bool, usize); 4] = [(true, 3), (true, 6), (false, 3), (false, 6)];

#[tokio::main]
async fn main() -> Result<()> {
    tunnel_transport::install_process_crypto_provider()
        .map_err(|_| "TLS provider already installed")?;
    let mut args = env::args().skip(1);
    match (args.next().as_deref(), args.next()) {
        (Some("--smoke"), None) => {
            trial(1, true, 3, 2).await?;
            trial(1, false, 6, 2).await?;
        }
        (Some("--measure"), None) => {
            for round in 0..4 {
                // Balance position and immediate predecessor across all four rounds.
                for offset in [0, 1, 3, 2] {
                    let (upload, workers) = CASES[(round + offset) % 4];
                    trial(round + 1, upload, workers, 16).await?;
                }
            }
        }
        _ => return Err("choose --smoke or --measure".into()),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    #[test]
    fn child_errors_only_expose_known_labels_and_counts() {
        let mut failure = json!({
            "failure": "INVALID_BODY", "warmup": false, "attempted": 4, "ok": 3,
            "warmupPostUnknown": false, "unknownPosts": 0, "minOffset": 256, "unconfirmed": 0,
        });
        let message = caller_failure(&serde_json::to_vec(&failure).unwrap());
        assert!(message.contains("INVALID_BODY"));
        assert!(message.contains("attempted=4 ok=3"));
        assert!(message.contains("min_offset=256"));
        failure["failure"] = json!("untrusted child output");
        let message = caller_failure(&serde_json::to_vec(&failure).unwrap());
        assert!(message.contains("UNKNOWN"));
        assert!(!message.contains("untrusted"));
        failure["extra"] = json!("untrusted child output");
        for output in [
            &serde_json::to_vec(&failure).unwrap()[..],
            b"untrusted child output",
        ] {
            let message = caller_failure(output);
            assert!(message.contains("setup or process failed"));
            assert!(!message.contains("untrusted"));
        }
    }

    #[test]
    fn require_warmups_and_exact_receipt_prefix_even_across_words() {
        let set = Receipts::new(130);
        for index in 0..64 {
            assert!(set.insert(0, index));
        }
        assert!(!set.complete(64));
        for index in 0..64 {
            assert!(set.insert(50, index));
        }
        assert!(set.complete(64));
        assert!(!set.complete(63));
        assert!(!set.complete(65));
        assert!(!set.insert(0, 63));
        assert!(!set.insert(50, 64));
        assert!(!set.insert(1, 0));
        assert!(set.insert(0, 65));
        assert!(!set.complete(65));
        assert!(!set.complete(66));
        assert!(set.insert(0, 64));
        assert!(set.complete(66));
        assert!(!set.insert(0, 130));
        assert!(!set.complete(0));
    }

    fn request(body: Vec<u8>) -> Request {
        Request::builder()
            .method(Method::POST)
            .uri("/load/0/0?upload=1048576&download=256")
            .version(Version::HTTP_2)
            .header("x-service-id", SERVICE)
            .header("x-exit-node-id", EXIT)
            .header("authorization", "Bearer test")
            .header("content-length", MIB)
            .body(Body::from(body))
            .unwrap()
    }

    fn download_request() -> Request {
        Request::builder()
            .method(Method::GET)
            .uri("/load/0/0?upload=0&download=4194304")
            .version(Version::HTTP_2)
            .header("x-service-id", SERVICE)
            .header("x-exit-node-id", EXIT)
            .header("authorization", "Bearer test")
            .body(Body::empty())
            .unwrap()
    }

    #[test]
    fn local_payload_matches_node_boundary_vectors_and_standard_sizes() {
        assert!(local_payload(0, 0x7a).is_empty());
        assert_eq!(local_payload(255, 0x7a), vec![0x7a; 255]);

        let boundary = local_payload(264, 0x7a);
        assert_eq!(
            &boundary[252..260],
            &[0x7a, 0x7a, 0x7a, 0x7a, 0x3a, 0x16, 0xa4, 0xf7]
        );
        assert_eq!(&boundary[260..], &[0x8b, 0x9f, 0x6f, 0x56]);

        let medium = local_payload(65536, 0x78);
        assert_eq!(
            &medium[252..260],
            &[0x78, 0x78, 0x78, 0x78, 0x38, 0x14, 0xa6, 0xf5]
        );
        assert_eq!(
            &medium[65528..],
            &[0xe6, 0x34, 0x85, 0xd9, 0x37, 0xbe, 0x4c, 0x38]
        );

        let upload = local_payload(MIB, 0x78);
        assert_eq!(upload.len(), MIB);
        assert_eq!(
            &upload[MIB - 8..],
            &[0xe6, 0x74, 0x2d, 0xd2, 0x37, 0xfe, 0xf4, 0x30]
        );

        let download = local_payload(4 * MIB, 0x7a);
        assert_eq!(download.len(), 4 * MIB);
        assert_eq!(
            &download[252..260],
            &[0x7a, 0x7a, 0x7a, 0x7a, 0x3a, 0x16, 0xa4, 0xf7]
        );
        assert_eq!(
            &download[4 * MIB - 8..],
            &[0xe4, 0x76, 0xdb, 0x24, 0x35, 0xfc, 0xa2, 0x86]
        );
    }

    #[tokio::test]
    async fn only_one_matching_upload_gets_a_receipt() {
        let f = Arc::new(Fixture::new("test", true, 1));
        let submit = |r| respond(State(f.clone()), Path((0, 0)), r);
        let response = submit(request(local_payload(MIB, b'x'))).await.unwrap();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let expected_reply = local_payload(256, b'z');
        assert_eq!(&bytes[..6], b"a:0:0\n");
        assert_eq!(&bytes[6..], expected_reply.as_slice());
        assert!(!f.rejected.load(Ordering::Relaxed));
        assert!(submit(request(local_payload(MIB, b'x'))).await.is_err());
        assert!(f.rejected.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn reply_receipt_precedes_the_four_mib_local_payload() {
        let f = Arc::new(Fixture::new("test", false, 1));
        let response = respond(State(f), Path((0, 0)), download_request())
            .await
            .unwrap();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let receipt = b"a:0:0\n";
        let expected_reply = local_payload(4 * MIB, b'z');
        assert_eq!(&bytes[..receipt.len()], receipt);
        assert_eq!(&bytes[receipt.len()..], expected_reply.as_slice());
    }

    #[tokio::test]
    async fn bad_uploads_do_not_claim_an_index() {
        let f = Arc::new(Fixture::new("test", true, 1));
        let mut missing = request(local_payload(MIB, b'x'));
        missing.headers_mut().remove("authorization");
        for r in [
            missing,
            request(local_payload(MIB - 1, b'x')),
            request(local_payload(MIB + 1, b'x')),
            request(local_payload(MIB, b'y')),
        ] {
            assert!(respond(State(f.clone()), Path((0, 0)), r).await.is_err());
        }
        assert!(f.receipts.insert(0, 0));
        assert!(f.rejected.load(Ordering::Relaxed));
    }
}
