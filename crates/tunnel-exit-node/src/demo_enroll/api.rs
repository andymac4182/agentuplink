#![cfg(unix)]

//! Bounded, direct HTTPS client for the guest enrollment service.
//!
//! The enrollment service is intentionally a very small protocol: a one-time
//! invitation is claimed, a locally-created CSR is submitted, and the
//! operator-approved certificate is collected.  This module opens a direct
//! TLS connection for each request.  It does not consult proxy environment
//! variables, follow redirects, retain cookies, or log request/response data.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::header;
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;
use uuid::Uuid;

const MAX_JSON_BYTES: usize = 1 << 20;
const MAX_CSR_BYTES: usize = 3_072;
const MAX_CERTIFICATE_BYTES: usize = 256 << 10;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_POLL: Duration = Duration::from_secs(300);
const POLL_INTERVAL: Duration = Duration::from_secs(1);

const SERVER_SUFFIX: &str = ".agentuplink.dev";
const EDGE_SUFFIX: &str = ".cloudfront.net";
const CLAIM_PATH: &str = "/api/enroll/claim";
const SUBMIT_PATH: &str = "/api/enroll/submit";
const COLLECT_PATH: &str = "/api/enroll/collect";

const ERR_SERVER: &str = "enrollment server must be a canonical HTTPS Agent Uplink host";
const ERR_TLS: &str = "enrollment HTTPS setup failed";
const ERR_ENDPOINT: &str = "invalid enrollment endpoint";
const ERR_REQUEST: &str = "could not encode the enrollment request";
const ERR_REQUEST_TOO_LARGE: &str = "the enrollment request is too large";
const ERR_REACH: &str = "the enrollment service could not be reached";
const ERR_TIMEOUT: &str = "the enrollment request timed out";
const ERR_RESPONSE: &str = "the enrollment service returned an invalid response";
const ERR_RESPONSE_TOO_LARGE: &str = "the enrollment service response is too large";
const ERR_STATUS: &str = "the enrollment service refused the request";
const ERR_CLAIM: &str = "the enrollment service returned an invalid claim";
const ERR_EXPIRED: &str = "the enrollment claim has already expired";
const ERR_CSR: &str = "the local credential request is invalid";
const ERR_SUBMIT: &str = "the enrollment service did not accept the credential request";
const ERR_PHASE: &str = "the enrollment service returned an invalid phase";
const ERR_COLLECTION: &str = "enrollment collection did not complete";
const ERR_CERTIFICATE: &str = "the enrollment service returned no usable certificate chain";

/// The direct enrollment HTTPS client.
#[derive(Clone)]
pub(super) struct Api {
    host: String,
    tls: Arc<ClientConfig>,
}

/// The server-issued values needed by the submit and collect steps.
///
/// The pickup secret and expiry are deliberately private.  Callers can use a
/// claim only through [`Api::submit`] and [`Api::collect`], which keeps the
/// secret out of profile and diagnostic structures.
#[derive(Clone)]
pub(super) struct Claim {
    pub(super) device: String,
    pub(super) service: String,
    pub(super) group: Option<String>,
    pub(super) edge: String,
    claim: String,
    expires_at: i64,
}

impl Api {
    /// Construct a client for one canonical `https://*.agentuplink.dev` host.
    ///
    /// The URL is reduced to a hostname before any socket is opened.  In
    /// particular, an explicit port, path, query, fragment, credentials,
    /// redirect target, or proxy setting cannot alter the destination.
    pub(super) fn new(server: &str) -> Result<Self, &'static str> {
        let host = canonical_server_host(server)?;
        let tls = client_config()?;
        Ok(Self { host, tls })
    }

    /// Claim a one-time invitation and validate the complete server response.
    pub(super) async fn claim(&self, invitation: &str) -> Result<Claim, &'static str> {
        let normalized = normalize_invitation(invitation)?;
        let compact = normalized.replace('-', "");
        let request = ClaimRequest {
            invitation: &compact,
        };
        let body = self
            .post_json(CLAIM_PATH, &request, request_deadline())
            .await?;
        let response: ClaimResponse = serde_json::from_slice(&body).map_err(|_| ERR_RESPONSE)?;
        Claim::from_response(response)
    }

    /// Submit a local CSR for a previously claimed invitation.
    pub(super) async fn submit(&self, claim: &Claim, csr: &str) -> Result<(), &'static str> {
        if !valid_csr(csr) {
            return Err(ERR_CSR);
        }
        let request = SubmitRequest {
            claim: &claim.claim,
            csr,
        };
        let body = self
            .post_json(SUBMIT_PATH, &request, request_deadline())
            .await?;
        let response: SubmitResponse = serde_json::from_slice(&body).map_err(|_| ERR_RESPONSE)?;
        if response.ok { Ok(()) } else { Err(ERR_SUBMIT) }
    }

    /// Poll until the operator-approved certificate is available.
    ///
    /// Every individual request is limited to [`REQUEST_TIMEOUT`] and the
    /// absolute collection deadline, whichever is sooner.  Thus a slow TLS
    /// handshake or response body cannot extend the five-minute poll window.
    pub(super) async fn collect(&self, claim: &Claim) -> Result<String, &'static str> {
        let deadline = poll_deadline(claim.expires_at)?;
        loop {
            let request = CollectRequest {
                claim: &claim.claim,
            };
            let body = self.post_json(COLLECT_PATH, &request, deadline).await?;
            let response: CollectResponse =
                serde_json::from_slice(&body).map_err(|_| ERR_RESPONSE)?;
            match response.phase.as_str() {
                "pending" | "issuing" => {
                    let remaining = remaining_until(deadline)?;
                    tokio::time::sleep(POLL_INTERVAL.min(remaining)).await;
                }
                "denied" | "expired" | "uncertain" => return Err(ERR_COLLECTION),
                "active" => {
                    let certificate = response.certificate.ok_or(ERR_CERTIFICATE)?;
                    if certificate.len() > MAX_CERTIFICATE_BYTES
                        || !certificate.contains("-----BEGIN CERTIFICATE-----")
                    {
                        return Err(ERR_CERTIFICATE);
                    }
                    return Ok(certificate);
                }
                _ => return Err(ERR_PHASE),
            }
        }
    }

    async fn post_json<T: Serialize>(
        &self,
        endpoint: &'static str,
        payload: &T,
        deadline: Instant,
    ) -> Result<Vec<u8>, &'static str> {
        if !matches!(endpoint, CLAIM_PATH | SUBMIT_PATH | COLLECT_PATH) {
            return Err(ERR_ENDPOINT);
        }
        let body = serde_json::to_vec(payload).map_err(|_| ERR_REQUEST)?;
        if body.len() > MAX_JSON_BYTES {
            return Err(ERR_REQUEST_TOO_LARGE);
        }
        let timeout_duration = REQUEST_TIMEOUT.min(remaining_until(deadline)?);
        tokio::time::timeout(timeout_duration, self.post_json_inner(endpoint, body))
            .await
            .map_err(|_| ERR_TIMEOUT)?
    }

    async fn post_json_inner(
        &self,
        endpoint: &'static str,
        body: Vec<u8>,
    ) -> Result<Vec<u8>, &'static str> {
        let tcp = TcpStream::connect((self.host.as_str(), 443))
            .await
            .map_err(|_| ERR_REACH)?;
        tcp.set_nodelay(true).map_err(|_| ERR_REACH)?;
        let server_name = ServerName::try_from(self.host.clone()).map_err(|_| ERR_TLS)?;
        let tls = TlsConnector::from(Arc::clone(&self.tls))
            .connect(server_name, tcp)
            .await
            .map_err(|_| ERR_REACH)?;
        let (mut sender, connection) = http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|_| ERR_REACH)?;
        let mut driver = HttpDriver::spawn(connection);

        let request = Request::builder()
            .method(Method::POST)
            .uri(endpoint)
            .header(header::HOST, self.host.as_str())
            .header(header::ACCEPT, "application/json")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CONTENT_LENGTH, body.len().to_string())
            .header(header::CONNECTION, "close")
            .body(Full::<Bytes>::from(Bytes::from(body)));
        let request = match request {
            Ok(request) => request,
            Err(_) => {
                driver.shutdown().await;
                return Err(ERR_REQUEST);
            }
        };

        let response = match sender.send_request(request).await {
            Ok(response) => response,
            Err(_) => {
                driver.shutdown().await;
                return Err(ERR_REACH);
            }
        };
        if !response.status().is_success() {
            driver.shutdown().await;
            return Err(ERR_STATUS);
        }
        if let Some(length) = response.headers().get(header::CONTENT_LENGTH) {
            let length = match length
                .to_str()
                .ok()
                .and_then(|value| value.parse::<usize>().ok())
            {
                Some(length) => length,
                None => {
                    driver.shutdown().await;
                    return Err(ERR_RESPONSE);
                }
            };
            if length > MAX_JSON_BYTES {
                driver.shutdown().await;
                return Err(ERR_RESPONSE_TOO_LARGE);
            }
        }

        let result = read_json_body(response.into_body()).await;
        driver.shutdown().await;
        result
    }
}

impl Claim {
    fn from_response(response: ClaimResponse) -> Result<Self, &'static str> {
        if !valid_uuid(&response.device) || !valid_uuid(&response.service) {
            return Err(ERR_CLAIM);
        }
        let group = match response.group {
            None => None,
            Some(group) if valid_uuid(&group) => Some(group),
            Some(_) => return Err(ERR_CLAIM),
        };
        if !valid_edge(&response.edge)
            || !valid_claim_secret(&response.claim)
            || response.expires_at <= unix_now()
        {
            return Err(ERR_CLAIM);
        }
        Ok(Self {
            device: response.device,
            service: response.service,
            group,
            edge: response.edge,
            claim: response.claim,
            expires_at: response.expires_at,
        })
    }
}

#[derive(Serialize)]
struct ClaimRequest<'a> {
    invitation: &'a str,
}

#[derive(Serialize)]
struct SubmitRequest<'a> {
    claim: &'a str,
    csr: &'a str,
}

#[derive(Serialize)]
struct CollectRequest<'a> {
    claim: &'a str,
}

#[derive(Deserialize)]
struct ClaimResponse {
    device: String,
    service: String,
    #[serde(default)]
    group: Option<String>,
    edge: String,
    claim: String,
    expires_at: i64,
}

#[derive(Deserialize)]
struct SubmitResponse {
    ok: bool,
}

#[derive(Deserialize)]
struct CollectResponse {
    phase: String,
    certificate: Option<String>,
}

fn request_deadline() -> Instant {
    Instant::now() + REQUEST_TIMEOUT
}

fn poll_deadline(expires_at: i64) -> Result<Instant, &'static str> {
    let remaining = expires_at.saturating_sub(unix_now());
    if remaining <= 0 {
        return Err(ERR_EXPIRED);
    }
    let seconds = (remaining as u64).min(MAX_POLL.as_secs());
    Instant::now()
        .checked_add(Duration::from_secs(seconds))
        .ok_or(ERR_TIMEOUT)
}

fn remaining_until(deadline: Instant) -> Result<Duration, &'static str> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        Err(ERR_TIMEOUT)
    } else {
        Ok(remaining)
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_secs()).ok())
        .unwrap_or(i64::MAX)
}

fn client_config() -> Result<Arc<ClientConfig>, &'static str> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|_| ERR_TLS)?
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    config.enable_early_data = false;
    Ok(Arc::new(config))
}

fn canonical_server_host(server: &str) -> Result<String, &'static str> {
    if server.len() > 253 || !server.starts_with("https://") {
        return Err(ERR_SERVER);
    }
    let host = &server["https://".len()..];
    if host.is_empty()
        || host != host.to_ascii_lowercase()
        || !host.ends_with(SERVER_SUFFIX)
        || host.strip_suffix(SERVER_SUFFIX).is_none_or(str::is_empty)
        || !valid_hostname(host)
    {
        return Err(ERR_SERVER);
    }
    Ok(host.to_owned())
}

fn valid_hostname(host: &str) -> bool {
    !host.is_empty() && host.len() <= 253 && host.split('.').all(valid_host_label)
}

fn valid_host_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && is_lower_ascii_alnum(bytes[0])
        && is_lower_ascii_alnum(bytes[bytes.len() - 1])
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}

fn is_lower_ascii_alnum(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit()
}

/// Validate the single-label CloudFront edge returned by enrollment.
pub(super) fn valid_edge(host: &str) -> bool {
    let Some(prefix) = host.strip_suffix(EDGE_SUFFIX) else {
        return false;
    };
    host == host.to_ascii_lowercase()
        && prefix.len() >= 3
        && prefix.len() <= 63
        && !prefix.contains('.')
        && valid_host_label(prefix)
}

/// Validate a canonical lower-case RFC 4122 version-4 UUID.
pub(super) fn valid_uuid(value: &str) -> bool {
    let Ok(uuid) = Uuid::parse_str(value) else {
        return false;
    };
    if uuid.to_string() != value {
        return false;
    }
    let bytes = uuid.as_bytes();
    bytes[6] >> 4 == 4 && bytes[8] & 0xc0 == 0x80
}

fn normalize_invitation(value: &str) -> Result<String, &'static str> {
    let candidate = value.trim();
    let bytes = candidate.as_bytes();
    let dashed = bytes.len() == 29
        && bytes.iter().enumerate().all(|(index, byte)| {
            if matches!(index, 4 | 9 | 14 | 19 | 24) {
                *byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        });
    let compact = bytes.len() == 24 && bytes.iter().all(u8::is_ascii_hexdigit);
    if !dashed && !compact {
        return Err("invitation must contain 24 hexadecimal characters");
    }
    let mut normalized = String::with_capacity(29);
    let mut hex = 0;
    for byte in bytes {
        if *byte == b'-' {
            continue;
        }
        if hex != 0 && hex % 4 == 0 {
            normalized.push('-');
        }
        normalized.push(byte.to_ascii_uppercase() as char);
        hex += 1;
    }
    Ok(normalized)
}

fn valid_claim_secret(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_csr(csr: &str) -> bool {
    csr.len() <= MAX_CSR_BYTES
        && csr.contains("-----BEGIN CERTIFICATE REQUEST-----")
        && !csr.contains("PRIVATE KEY")
}

async fn read_json_body(mut body: Incoming) -> Result<Vec<u8>, &'static str> {
    let mut bytes = Vec::with_capacity(MAX_JSON_BYTES.min(4 * 1024));
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| ERR_RESPONSE)?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if bytes.len().saturating_add(data.len()) > MAX_JSON_BYTES {
            return Err(ERR_RESPONSE_TOO_LARGE);
        }
        bytes.extend_from_slice(&data);
    }
    Ok(bytes)
}

struct HttpDriver {
    task: Option<JoinHandle<Result<(), hyper::Error>>>,
}

impl HttpDriver {
    fn spawn<I>(connection: hyper::client::conn::http1::Connection<I, Full<Bytes>>) -> Self
    where
        I: hyper::rt::Read + hyper::rt::Write + Send + Unpin + 'static,
    {
        Self {
            task: Some(tokio::spawn(connection)),
        }
    }

    async fn shutdown(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
    }
}

impl Drop for HttpDriver {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEVICE: &str = "550e8400-e29b-41d4-a716-446655440000";
    const SERVICE: &str = "6ba7b810-9dad-41d1-80b4-00c04fd430c8";

    #[test]
    fn server_host_requires_canonical_https_agent_uplink_name() {
        assert_eq!(
            canonical_server_host("https://relay.agentuplink.dev"),
            Ok("relay.agentuplink.dev".to_owned())
        );
        for value in [
            "http://relay.agentuplink.dev",
            "https://AGENT.agentuplink.dev",
            "https://agentuplink.dev",
            "https://relay.agentuplink.dev:443",
            "https://relay.agentuplink.dev/",
            "https://relay.agentuplink.dev/api",
            "https://relay.agentuplink.dev?x=1",
            "https://user@relay.agentuplink.dev",
            "https://relay.agentuplink.dev.",
            "https://relay.agentuplink.dev#fragment",
        ] {
            assert_eq!(canonical_server_host(value), Err(ERR_SERVER), "{value}");
        }
    }

    #[test]
    fn invitation_normalization_matches_guest_script() {
        assert_eq!(
            normalize_invitation("  aB01-2345-6789-abcd-EF01-2345  ").unwrap(),
            "AB01-2345-6789-ABCD-EF01-2345"
        );
        assert_eq!(
            normalize_invitation("ab0123456789abcdef012345").unwrap(),
            "AB01-2345-6789-ABCD-EF01-2345"
        );
        for value in [
            "ab01-2345-6789-abcd-ef01",
            "ab01_2345_6789_abcd_ef01_2345",
            "ab0123456789abcdef01234g",
            "ab0123456789abcdef0123456",
        ] {
            assert_eq!(
                normalize_invitation(value),
                Err("invitation must contain 24 hexadecimal characters")
            );
        }
    }

    #[test]
    fn response_validators_require_v4_and_single_label_edge() {
        assert!(valid_uuid(DEVICE));
        assert!(valid_uuid(SERVICE));
        assert!(!valid_uuid("550e8400-e29b-11d4-a716-446655440000"));
        assert!(!valid_uuid("550E8400-E29B-41D4-A716-446655440000"));
        assert!(valid_edge("abc.cloudfront.net"));
        assert!(!valid_edge("ab.cloudfront.net"));
        assert!(!valid_edge("abc.eu.cloudfront.net"));
        assert!(!valid_edge("ABC.cloudfront.net"));
        assert!(!valid_edge("abc.cloudfront.net."));
    }

    #[test]
    fn serde_rejects_duplicate_known_claim_fields() {
        let json = format!(
            r#"{{"device":"{DEVICE}","device":"{DEVICE}","service":"{SERVICE}","edge":"abc.cloudfront.net","claim":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","expires_at":{}}}"#,
            unix_now() + 60
        );
        assert!(serde_json::from_str::<ClaimResponse>(&json).is_err());
    }

    #[test]
    fn claim_validation_preserves_optional_group_and_rejects_bad_secret() {
        let valid = ClaimResponse {
            device: DEVICE.to_owned(),
            service: SERVICE.to_owned(),
            group: None,
            edge: "abc.cloudfront.net".to_owned(),
            claim: "a".repeat(64),
            expires_at: unix_now() + 60,
        };
        let claim = Claim::from_response(valid).unwrap();
        assert_eq!(claim.device, DEVICE);
        assert!(claim.group.is_none());

        let invalid = ClaimResponse {
            device: DEVICE.to_owned(),
            service: SERVICE.to_owned(),
            group: None,
            edge: "abc.cloudfront.net".to_owned(),
            claim: "A".repeat(64),
            expires_at: unix_now() + 60,
        };
        assert!(matches!(Claim::from_response(invalid), Err(ERR_CLAIM)));
    }

    #[test]
    fn csr_validation_excludes_private_key_material() {
        assert!(valid_csr("-----BEGIN CERTIFICATE REQUEST-----\nrequest"));
        assert!(!valid_csr(
            "-----BEGIN CERTIFICATE REQUEST-----\nPRIVATE KEY"
        ));
        assert!(!valid_csr("-----BEGIN CERTIFICATE-----\ncertificate"));
        assert!(!valid_csr(&"x".repeat(MAX_CSR_BYTES + 1)));
    }
}
