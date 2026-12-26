//! Exercise the actual HTTP/1 driver and count accepted sockets at the origin.
use super::*;
use bytes::Bytes;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    task::JoinSet,
};

/// More than the exit reads ahead of its caller, and little enough for the
/// socket.
const LARGE: usize = 200_000;

struct Fixture {
    origin: String,
    requests: Arc<AtomicUsize>,
    _server: AbortOnDropHandle<()>,
}

impl Fixture {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&requests);
        let server = tokio::spawn(async move {
            let mut clients = JoinSet::new();
            for id in 1..=128 {
                let (socket, _) = listener.accept().await.unwrap();
                clients.spawn(handle(socket, id, Arc::clone(&count)));
            }
        });
        Self {
            origin,
            requests,
            _server: AbortOnDropHandle::new(server),
        }
    }

    fn export(&self, forward_authorization: bool) -> HttpExport {
        HttpProxyConfig {
            upstream: self.origin.clone(),
            forward_authorization,
            ..Default::default()
        }
        .export()
        .unwrap()
    }
}

async fn handle(socket: TcpStream, id: u8, count: Arc<AtomicUsize>) {
    let mut reader = BufReader::new(socket);
    loop {
        let mut request = String::new();
        while !request.ends_with("\r\n\r\n") {
            if request.len() > 8192
                || !matches!(reader.read_line(&mut request).await, Ok(n) if n > 0)
            {
                return;
            }
        }
        count.fetch_add(1, Ordering::Relaxed);
        assert!(!request.contains("http_pool_scope"));
        assert!(
            !request
                .to_ascii_lowercase()
                .contains("tunnel-principal-binding:")
        );
        let socket = reader.get_mut();
        let path = request.split_whitespace().nth(1).unwrap();
        let response = match path {
            "/reset" => return,
            "/close" => "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\n",
            "/partial" | "/broken" => "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n",
            "/says-5" => {
                "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nKeep-Alive: timeout=5, max=9\r\n\r\n"
            }
            "/large" => {
                "HTTP/1.1 200 OK\r\nContent-Length: 200001\r\nKeep-Alive: timeout=5\r\n\r\n"
            }
            "/says-1" => "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nKeep-Alive: timeout=1\r\n\r\n",
            _ => "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n",
        };
        let mut bytes = response.as_bytes().to_vec();
        if path == "/large" {
            bytes.resize(bytes.len() + LARGE, b'x');
        }
        bytes.push(id);
        if socket.write_all(&bytes).await.is_err() || matches!(path, "/close" | "/broken") {
            return;
        }
    }
}

fn get(path: &'static str, scope: Option<u8>) -> Request<ChannelBody> {
    let mut req = Request::get(path)
        .body(ChannelBody::full(Bytes::new()))
        .unwrap();
    if let Some(value) = scope {
        req.extensions_mut().insert(HttpPoolScope::for_test(value));
    }
    req
}

async fn call(export: &HttpExport, request: Request<ChannelBody>) -> Response<HttpBody> {
    tokio::time::timeout(Duration::from_secs(3), export.handler.call(request))
        .await
        .unwrap()
        .unwrap()
}

async fn socket(export: &HttpExport, request: Request<ChannelBody>) -> u8 {
    let bytes = call(export, request)
        .await
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(bytes.len(), 1);
    bytes[0]
}

#[tokio::test]
async fn reuses_only_for_same_scope_export_and_origin() {
    let server = Fixture::start().await;
    let first = server.export(false);
    let second = server.export(false);
    let a = socket(&first, get("/first", Some(1))).await;
    let b = socket(&first, get("/second", Some(2))).await;
    assert_ne!(a, b);
    assert_ne!(a, socket(&second, get("/", Some(1))).await);
    assert_eq!(a, socket(&first, get("/other", Some(1))).await);
    assert_eq!(b, socket(&first, get("/other", Some(2))).await);
    assert_ne!(
        socket(&first, get("/", None)).await,
        socket(&first, get("/", None)).await
    );
    assert_ne!(a, socket(&first, get("/", None)).await);
    assert_eq!(server.requests.load(Ordering::Relaxed), 8);
}

#[tokio::test]
async fn credential_translation_and_connection_close_stay_single_use() {
    let server = Fixture::start().await;
    let auth = server.export(true);
    for id in 1..=3 {
        let mut req = get("/", Some(1));
        req.headers_mut().insert(
            WORKLOAD_AUTHORIZATION,
            HeaderValue::from_static("Bearer synthetic"),
        );
        assert_eq!(socket(&auth, req).await, id);
    }
    let plain = server.export(false);
    for id in 4..=6 {
        assert_eq!(socket(&plain, get("/close", Some(1))).await, id);
    }
}

#[tokio::test]
async fn an_incomplete_cancelled_or_failed_response_never_reenters_the_pool() {
    let server = Fixture::start().await;
    let export = server.export(false);
    let mut partial = call(&export, get("/partial", Some(1))).await.into_body();
    let frame = partial.frame().await.unwrap().unwrap().into_data().unwrap();
    assert_eq!(frame[0], 1);
    assert_eq!(socket(&export, get("/", Some(1))).await, 2);
    drop(partial);
    let broken = call(&export, get("/broken", Some(1))).await;
    assert!(broken.into_body().collect().await.is_err());
    let token = CancellationToken::new();
    let mut req = get("/", Some(1));
    req.extensions_mut()
        .insert(HandlerCancellation(token.clone()));
    let response = call(&export, req).await;
    token.cancel();
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes()[0],
        3
    );
    assert_eq!(socket(&export, get("/", Some(1))).await, 4);
}

#[tokio::test]
async fn early_response_retires_incomplete_upload_and_a_new_request_dials() {
    let server = Fixture::start().await;
    let export = server.export(false);
    let abandoned = CancellationToken::new();
    let (tx, body) = ChannelBody::channel(1, Some(4), Some(abandoned.clone()));
    tx.send(Bytes::from_static(b"a")).await.unwrap();
    let mut request = get("/respond-early", Some(1));
    *request.method_mut() = http::Method::POST;
    *request.body_mut() = body;
    assert_eq!(socket(&export, request).await, 1);
    // Closing the lease releases the upload, even without another call.
    tokio::time::timeout(Duration::from_secs(1), abandoned.cancelled())
        .await
        .expect("origin driver is still reading an incomplete upload");
    assert_eq!(socket(&export, get("/", Some(1))).await, 2);
}

#[tokio::test]
async fn bound_is_shared_across_callers_and_the_age_limit_survives_refreshes() {
    let server = Fixture::start().await;
    let export = server.export(false);
    // The first 64 distinct callers fill the idle budget. The connection that
    // waited longest makes room for the next one.
    for id in 1..=65 {
        assert_eq!(socket(&export, get("/", Some(id))).await, id);
    }
    for id in [65, 2, 64] {
        assert_eq!(socket(&export, get("/", Some(id))).await, id);
    }
    assert_eq!(socket(&export, get("/", Some(1))).await, 66);
    // Keep the first connection under its idle timeout, but pass 60s
    // in total. Pause only for virtual jumps, never during socket I/O.
    for _ in 0..61 {
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::time::resume();
        socket(&export, get("/", Some(1))).await;
    }
    assert_ne!(socket(&export, get("/", Some(1))).await, 66);
}

#[test]
fn a_service_says_how_long_and_the_setting_only_shortens_it() {
    let keeps = |setting: Option<u8>, lines: &[&str]| {
        let mut headers = HeaderMap::new();
        for line in lines {
            headers.append("keep-alive", HeaderValue::from_str(line).unwrap());
        }
        idle::keep_for(setting, &headers).as_secs()
    };
    for (line, seconds) in [
        ("timeout=5", 4),
        ("timeout=1", 0),
        ("timeout=2", 1),
        ("max=100, TimeOut = 15", 14),
        ("timeout=61", 60),
        ("timeout=75", 60),
        ("timeout=86400", 60),
        // Nothing that can be used.
        ("", 2),
        ("timeout", 2),
        ("timeout=", 2),
        ("timeout=0", 2),
        ("timeout=-5", 2),
        ("timeout=+5", 2),
        ("timeout=5.5", 2),
        ("timeout=\"5\"", 2),
        ("timeout=5s", 2),
        ("timeout=86401", 2),
        ("timeout=99999999999999999999", 2),
        ("timeout=5, timeout=50", 2),
        ("timeout=5; max=9", 2),
        ("xtimeout=9", 2),
    ] {
        assert_eq!(keeps(None, &[line]), seconds, "{line}");
    }
    assert_eq!(keeps(None, &[]), 2);
    assert_eq!(keeps(None, &["timeout=5", "timeout=5"]), 2);
    assert_eq!(keeps(Some(30), &[]), 30);
    assert_eq!(keeps(Some(30), &["timeout=5"]), 4);
    assert_eq!(keeps(Some(3), &["timeout=5"]), 3);
    assert_eq!(keeps(Some(30), &["timeout=x"]), 30);
    assert_eq!(keeps(Some(0), &["timeout=5"]), 0);
}

#[tokio::test]
async fn a_connection_is_kept_as_long_as_the_service_or_the_owner_says() {
    let server = Fixture::start().await;
    let later = async |seconds| {
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(seconds)).await;
        tokio::time::resume();
    };
    let kept = async |setting, path, seconds| {
        let export = HttpProxyConfig {
            upstream: server.origin.clone(),
            keep_idle_seconds: setting,
            ..Default::default()
        }
        .export()
        .unwrap();
        let first = socket(&export, get(path, Some(1))).await;
        later(seconds).await;
        first == socket(&export, get(path, Some(1))).await
    };
    assert!(kept(None, "/", 1).await);
    assert!(!kept(None, "/", 2).await);
    assert!(kept(None, "/says-5", 3).await);
    assert!(!kept(None, "/says-5", 4).await);
    assert!(!kept(None, "/says-1", 0).await);
    assert!(kept(Some(30), "/", 29).await);
    assert!(!kept(Some(30), "/", 30).await);
    assert!(!kept(Some(30), "/says-5", 4).await);
    assert!(!kept(Some(0), "/", 0).await);
    assert!(
        HttpProxyConfig {
            upstream: server.origin.clone(),
            keep_idle_seconds: Some(61),
            ..Default::default()
        }
        .validate()
        .is_err()
    );
}

/// The service's time runs from its last byte. A caller who takes seconds to
/// read what has long arrived must not make the exit think that it is early.
#[tokio::test]
async fn a_slow_reader_does_not_lengthen_the_time() {
    let server = Fixture::start().await;
    let export = server.export(false);
    let pass = async |seconds| {
        // Let the socket and its driver finish what they can.
        tokio::time::sleep(Duration::from_millis(50)).await;
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(seconds)).await;
        tokio::time::resume();
    };
    let read = async |before, after| {
        let response = call(&export, get("/large", Some(1))).await;
        let mut body = response.into_body();
        let mut bytes = body
            .frame()
            .await
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap()
            .to_vec();
        pass(before).await;
        bytes.extend_from_slice(&body.collect().await.unwrap().to_bytes());
        assert_eq!(bytes.len(), LARGE + 1);
        pass(after).await;
        bytes[LARGE]
    };
    // Kept for 4 seconds after the last byte: read at once, or in between.
    let first = read(0, 3).await;
    assert_eq!(read(1, 2).await, first);
    assert_eq!(read(2, 2).await, first);
    // The last answer was read 2 seconds late and then rested 2 more.
    let second = read(5, 0).await;
    assert_ne!(second, first);
    // This one took longer to read than the service waits.
    assert_ne!(read(0, 0).await, second);
}

#[tokio::test]
async fn failure_after_handoff_on_a_reused_socket_never_replays() {
    let server = Fixture::start().await;
    let export = server.export(false);
    assert_eq!(socket(&export, get("/", Some(1))).await, 1);
    let mut req = get("/reset", Some(1));
    *req.method_mut() = http::Method::POST;
    assert!(export.handler.call(req).await.is_err());
    assert_eq!(server.requests.load(Ordering::Relaxed), 2);
    assert_eq!(socket(&export, get("/", Some(1))).await, 2);
}

#[tokio::test]
async fn idle_sockets_are_expired_and_a_changed_dns_answer_cannot_reuse_one() {
    let server = Fixture::start().await;
    let export = server.export(false);
    let first = socket(&export, get("/", Some(1))).await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::time::resume();
    assert_ne!(first, socket(&export, get("/", Some(1))).await);

    let other = Fixture::start().await;
    let config = HttpProxyConfig {
        upstream: other.origin.clone(),
        ..Default::default()
    };
    let origins = destination::pool(&config).unwrap();
    let approved = destination::approve(&config, &origins[0], Instant::now() + CONNECT_TIMEOUT)
        .await
        .unwrap();
    let proxy = Proxy {
        config: HttpProxyConfig {
            upstream: server.origin.clone(),
            ..Default::default()
        },
        origins: destination::pool(&HttpProxyConfig {
            upstream: server.origin.clone(),
            ..Default::default()
        })
        .unwrap(),
        copied: policies(1, 1).unwrap(),
        answer_within: RESPONSE_HEAD_TIMEOUT,
        next_candidate: AtomicUsize::new(0),
        idle: Arc::new(idle::Pool::default()),
    };
    let req = get("/", Some(1));
    let res = serve_request(&proxy, req).await.unwrap();
    res.into_body().collect().await.unwrap();
    let key = idle::Key {
        scope: HttpPoolScope::for_test(1),
        candidate: 0,
    };
    assert!(proxy.idle.take(key, &approved).is_none());
    assert_eq!(other.requests.load(Ordering::Relaxed), 0);
}
