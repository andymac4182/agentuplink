//! A disposable HTTP/1.1 terminator and file broker for the stock CLI tests.
//! Inspect only the first head of a connection. Device sockets must upgrade
//! immediately. The rest of the connection is an opaque byte stream.

#[cfg(unix)]
use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::{AsyncRead, AsyncReadExt};

pub(super) struct DeviceGateway {
    pub(super) initial: String,
    pub(super) replacement: String,
    refreshed: AtomicBool,
    accepted_replacement: AtomicBool,
}

impl DeviceGateway {
    #[cfg(unix)]
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            initial: Uuid::new_v4().to_string(),
            replacement: Uuid::new_v4().to_string(),
            refreshed: AtomicBool::new(false),
            accepted_replacement: AtomicBool::new(false),
        })
    }

    #[cfg(unix)]
    pub(super) fn install(&self, profile: &Path, address: SocketAddr) {
        let path = profile.with_file_name("gateway.json");
        Self::publish(&path, address, &self.initial);
        let config = fs::read_to_string(profile).unwrap();
        let setting = toml_string(&path.canonicalize().unwrap());
        fs::write(
            profile,
            format!("gateway_credential_file = {setting}\n{config}"),
        )
        .unwrap();
    }

    #[cfg(unix)]
    pub(super) fn refresh(&self, profile: &Path, address: SocketAddr) {
        Self::publish(
            &profile.with_file_name("gateway.json"),
            address,
            &self.replacement,
        );
        self.refreshed.store(true, Ordering::Release);
    }

    #[cfg(unix)]
    fn publish(path: &Path, address: SocketAddr, id: &str) {
        use std::os::unix::fs::OpenOptionsExt;
        let staged = path.with_extension("next");
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&staged)
            .unwrap();
        serde_json::to_writer(
            file,
            &serde_json::json!({
                "origin": format!("wss://{address}"),
                "value": format!("Bearer {id}"),
                "expires_at_unix_seconds": chrono::Utc::now().timestamp() + 90,
            }),
        )
        .unwrap();
        fs::rename(staged, path).unwrap();
    }

    #[cfg(unix)]
    pub(super) fn accepted_replacement(&self) -> bool {
        self.accepted_replacement.load(Ordering::Acquire)
    }

    pub(super) async fn request_head(&self, tls: &mut (impl AsyncRead + Unpin)) -> Option<Vec<u8>> {
        let mut head = Vec::with_capacity(1024);
        while !head.ends_with(b"\r\n\r\n") {
            if head.len() >= 32 * 1024 {
                return None;
            }
            head.push(tls.read_u8().await.ok()?);
        }
        let text = std::str::from_utf8(&head).ok()?;
        let mut lines = text.trim_end_matches("\r\n").split("\r\n");
        let request = lines.next()?;
        let mut forwarded = vec![request];
        let mut credential = None;
        let mut tickets = 0;
        for line in lines {
            let (name, value) = line.split_once(':')?;
            if name.eq_ignore_ascii_case(tunnel_exit_node::GATEWAY_CREDENTIAL_HEADER) {
                if credential.replace(value.trim()).is_some() {
                    return None;
                }
                continue;
            }
            if name.eq_ignore_ascii_case("authorization") {
                tickets += 1;
            }
            forwarded.push(line);
        }
        let data = match request {
            "GET /v1/tunnel/control HTTP/1.1" => false,
            "GET /v1/tunnel/data HTTP/1.1" => true,
            // Consumer requests and health probes do not use the device broker.
            _ => return credential.is_none().then_some(head),
        };
        let refreshed = self.refreshed.load(Ordering::Acquire);
        let id = if refreshed {
            &self.replacement
        } else {
            &self.initial
        };
        if credential?.strip_prefix("Bearer ")? != id || tickets != usize::from(data) {
            return None;
        }
        if refreshed && data {
            self.accepted_replacement.store(true, Ordering::Release);
        }
        Some(format!("{}\r\n\r\n", forwarded.join("\r\n")).into_bytes())
    }
}

#[cfg(unix)]
#[tokio::test]
async fn device_header_is_required_once_and_only_the_attachment_ticket_reaches_data() {
    let gateway = DeviceGateway::new();
    let head = "GET /v1/tunnel/data HTTP/1.1\r\nAuthorization: Bearer ticket\r\n";
    let header = format!(
        "X-Agent-Uplink-Gateway-Credential: Bearer {}\r\n",
        gateway.initial
    );
    let data = format!("{head}{header}\r\n");
    let forwarded = gateway.request_head(&mut data.as_bytes()).await.unwrap();
    assert!(forwarded == format!("{head}\r\n").as_bytes());
    for input in [
        format!("{head}\r\n"),
        format!("{head}{header}{header}\r\n"),
        data.replace("Authorization: Bearer ticket\r\n", ""),
        data.replace("/data", "/control"),
        data.replace("/v1/tunnel/data", "/livez"),
        data.replace(&gateway.initial, &gateway.replacement),
    ] {
        assert!(gateway.request_head(&mut input.as_bytes()).await.is_none());
    }
    let head = "GET /livez HTTP/1.1\r\nHost: relay.example\r\n\r\n";
    assert_eq!(
        gateway.request_head(&mut head.as_bytes()).await.unwrap(),
        head.as_bytes()
    );
}
