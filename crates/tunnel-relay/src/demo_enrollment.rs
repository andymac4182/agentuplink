//! Single-request enrollment helper for the HTTP-only demo.
//!
//! A separate unprivileged OS account runs this command on a private, serial
//! Unix socket. It never runs in the public relay or opens a network listener.
//! Receipt files are an operator journal, never a source of relay permissions.
//! After an uncertain catalog write, the same approved ID cannot be reissued.

use super::{
    demo_catalog::{self, Scope},
    demo_certificate,
};
use chrono::Utc;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::AsFd,
        unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};
use uuid::Uuid;
use zeroize::Zeroizing;

const MAX_LIVE: usize = 16;
const MAX_DECISIONS: usize = 512;
const REQUEST_LIMIT: u64 = 8192;
const FAILED: &str = "demo enrollment unavailable";
type Result<T> = std::result::Result<T, &'static str>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    tenant: Uuid,
    owner: Uuid,
    service: Uuid,
    group: Uuid,
    relay_config: PathBuf,
    ca_certificate: PathBuf,
    ca_key: PathBuf,
    /// Defaults to ML-DSA-65; classical P-256 is an explicit CloudFront-only
    /// compatibility exception.
    #[serde(default)]
    issuance_profile: demo_certificate::IssuanceProfile,
    token_key: PathBuf,
    receipts: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "lowercase")]
enum Request {
    Inventory {},
    Inspect {
        device: Uuid,
        csr: String,
    },
    Approve {
        device: Uuid,
        name: String,
        grouped: bool,
        csr: String,
        fingerprint: String,
        deadline: i64,
    },
    Revoke {
        device: Uuid,
    },
    Token {
        device: Option<Uuid>,
        group: Option<Uuid>,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    device: Uuid,
    tenant: Uuid,
    owner: Uuid,
    service: Uuid,
    group: Option<Uuid>,
    name: String,
    fingerprint: String,
    expires_at: i64,
}

fn private_file(path: &Path) -> Result<Zeroizing<String>> {
    let metadata = fs::symlink_metadata(path).map_err(|_| FAILED)?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 || metadata.len() > 16384 {
        return Err(FAILED);
    }
    Ok(Zeroizing::new(
        fs::read_to_string(path).map_err(|_| FAILED)?,
    ))
}

fn create_record(path: &Path, bytes: &[u8]) -> Result<()> {
    let write = || -> io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        File::open(path.parent().ok_or(io::ErrorKind::NotFound)?)?.sync_all()
    };
    write().map_err(|_| FAILED)
}

impl Settings {
    fn scope(&self) -> Scope {
        Scope {
            tenant: self.tenant,
            owner: self.owner,
            service: self.service,
            group: self.group,
        }
    }

    fn file(&self, device: Uuid, extension: &str) -> PathBuf {
        self.receipts.join(format!("{device}.{extension}"))
    }

    // Only call this with the canonical uppercase hash computed from a
    // verified CSR. Keep the binding even after revocation or expiry.
    fn binding(&self, fingerprint: &str) -> Result<PathBuf> {
        if fingerprint.len() != 64
            || !fingerprint
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_lowercase())
        {
            return Err(FAILED);
        }
        Ok(self.receipts.join(format!("{fingerprint}.bound")))
    }

    fn read(&self, device: Uuid) -> Result<Decision> {
        let data = fs::read(self.file(device, "json")).map_err(|_| FAILED)?;
        let d: Decision = serde_json::from_slice(&data).map_err(|_| FAILED)?;
        if d.device != device
            || d.tenant != self.tenant
            || d.owner != self.owner
            || d.service != self.service
            || d.group.is_some_and(|group| group != self.group)
        {
            return Err(FAILED);
        }
        Ok(d)
    }

    fn inventory(&self, now: i64) -> Result<(usize, Vec<(Decision, bool)>)> {
        let mut count = 0;
        let mut live = Vec::new();
        for item in fs::read_dir(&self.receipts).map_err(|_| FAILED)? {
            let path = item.map_err(|_| FAILED)?.path();
            if path.extension().is_none_or(|ext| ext != "json") {
                continue;
            }
            count += 1;
            if count > MAX_DECISIONS {
                return Err(FAILED);
            }
            let device = path
                .file_stem()
                .and_then(|s| s.to_str())
                .and_then(|s| s.parse().ok())
                .ok_or(FAILED)?;
            let d = self.read(device)?;
            if d.expires_at <= now
                || self
                    .file(device, "revoked")
                    .try_exists()
                    .map_err(|_| FAILED)?
            {
                continue;
            }
            let active = self
                .file(device, "registered")
                .try_exists()
                .map_err(|_| FAILED)?;
            live.push((d, active));
        }
        Ok((count, live))
    }

    // This issuer can mint only a short test request for the isolated demo
    // principal. The token goes over the private socket, never to the browser.
    fn token(&self, device: Option<Uuid>, group: Option<Uuid>, now: i64) -> Result<Value> {
        let (_, live) = self.inventory(now)?;
        if !live.iter().any(|(d, registered)| {
            *registered
                && match (device, group) {
                    (Some(id), None) => id == d.device,
                    (None, Some(g)) => g == self.group && d.group == Some(g),
                    _ => false,
                }
        }) {
            return Err(FAILED);
        }
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("demo-enrollment-test-1".into());
        let key = private_file(&self.token_key)?;
        let claims = json!({
            "iss":"https://issuer.demo.invalid/", "sub":"demo-enrollment-tester",
            "aud":"agent-tunnel", "scope":"http:invoke", "iat":now, "exp":now+45
        });
        let token = jsonwebtoken::encode(
            &header,
            &claims,
            &EncodingKey::from_rsa_pem(key.as_bytes()).map_err(|_| FAILED)?,
        )
        .map_err(|_| FAILED)?;
        Ok(json!({"token":token}))
    }

    async fn process(&self, request: Request, now: i64) -> Result<Value> {
        if matches!(&request, Request::Inspect { .. } | Request::Approve { .. }) {
            let edge = demo_catalog::uses_cloudfront(&self.relay_config)?;
            if edge
                != (self.issuance_profile
                    == demo_certificate::IssuanceProfile::CloudFrontClassicalP256)
            {
                return Err(FAILED);
            }
        }
        match request {
            Request::Inventory {} => {
                let (_, live) = self.inventory(now)?;
                let clients: Vec<_> = live.into_iter().map(|(d, active)| json!({
                    "name":d.name,"device":d.device,"grouped":d.group.is_some(),
                    "phase":if active { "active" } else { "uncertain" },"expires_at":d.expires_at
                })).collect();
                Ok(json!({"clients":clients}))
            }
            Request::Inspect { device, csr } => {
                let fingerprint =
                    demo_certificate::inspect_for_profile(device, &csr, self.issuance_profile)?;
                if self
                    .binding(&fingerprint)?
                    .try_exists()
                    .map_err(|_| FAILED)?
                {
                    return Err(FAILED);
                }
                Ok(json!({"fingerprint":fingerprint}))
            }
            Request::Approve {
                device,
                name,
                grouped,
                csr,
                fingerprint,
                deadline,
            } => {
                if name.trim().is_empty()
                    || name.len() > 32
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b" _-".contains(&b))
                    || deadline <= now
                    || deadline > now + 600
                    || device.get_version_num() != 4
                {
                    return Err(FAILED);
                }
                let (count, live) = self.inventory(now)?;
                if count >= MAX_DECISIONS
                    || live.len() >= MAX_LIVE
                    || self.file(device, "json").try_exists().map_err(|_| FAILED)?
                {
                    return Err(FAILED);
                }
                let issuer = fs::read_to_string(&self.ca_certificate).map_err(|_| FAILED)?;
                let secret = private_file(&self.ca_key)?;
                let (certificate, expires_at) = demo_certificate::issue_with_profile(
                    device,
                    &csr,
                    &fingerprint,
                    &issuer,
                    &secret,
                    self.issuance_profile,
                    now,
                )?;
                drop(secret);
                // Both invitations could have passed inspection before
                // either decision. Reserve the verified SPKI exactly once
                // before any catalog write or certificate delivery.
                create_record(&self.binding(&fingerprint)?, device.as_bytes())?;
                let receipt = Decision {
                    device,
                    name,
                    tenant: self.tenant,
                    owner: self.owner,
                    service: self.service,
                    group: grouped.then_some(self.group),
                    fingerprint,
                    expires_at,
                };
                create_record(
                    &self.file(device, "json"),
                    &serde_json::to_vec(&receipt).map_err(|_| FAILED)?,
                )?;
                demo_catalog::register(
                    &self.relay_config,
                    &self.scope(),
                    device,
                    grouped,
                    &certificate,
                    expires_at,
                )
                .await?;
                create_record(&self.file(device, "registered"), b"")?;
                Ok(json!({"certificate":certificate,"expires_at":expires_at}))
            }
            Request::Revoke { device } => {
                self.read(device)?;
                if !self
                    .file(device, "revoked")
                    .try_exists()
                    .map_err(|_| FAILED)?
                {
                    demo_catalog::revoke(&self.relay_config, &self.scope(), device).await?;
                    create_record(&self.file(device, "revoked"), b"")?;
                }
                Ok(json!({"ok":true}))
            }
            Request::Token { device, group } => self.token(device, group, now),
        }
    }
}

// Accept only a private socket supplied by the service manager. An invocation
// on a terminal, shell pipeline or redirected log must never emit a token.
fn socket(stream: impl AsFd) -> io::Result<File> {
    let handle = File::from(stream.as_fd().try_clone_to_owned()?);
    if !handle.metadata()?.file_type().is_socket() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(handle)
}

pub(super) async fn run(path: &Path) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let mut input = socket(io::stdin())?.take(REQUEST_LIMIT + 1);
    let mut output = socket(io::stdout())?;
    let settings: Settings = serde_json::from_slice(&fs::read(path)?).map_err(|_| FAILED)?;
    let mut data = Vec::new();
    input.read_to_end(&mut data)?;
    if data.len() as u64 > REQUEST_LIMIT {
        return Err(FAILED.into());
    }
    let request = serde_json::from_slice(&data).map_err(|_| FAILED)?;
    let answer = settings
        .process(request, Utc::now().timestamp())
        .await
        .map_err(|_| FAILED)?;
    serde_json::to_writer(&mut output, &answer)?;
    Ok(())
}
