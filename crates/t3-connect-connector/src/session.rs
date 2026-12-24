//! Keeping one Agent Uplink session open.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use t3_connect_tunnel::{
    ConnectorConfiguration, ConnectorToken, bridge_config, certificate_pem, device_key_pem, profile,
};
use tokio_util::sync::CancellationToken;
use tunnel_exit_node::http_forward::{HttpExport, HttpHandlers};
use tunnel_exit_node::{
    ConnectConfig, ConnectOptions, ConnectionConfig, CredentialConfig, DeviceAuth, LocalExport,
    LocalExportKind, credentials::PinnedCredentials,
};

use crate::enroll::{EnrollError, enroll};
use crate::handler;
use crate::log::Log;
use crate::metrics;
use crate::state::ConnectorState;

const BACKOFF_BASE: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(30);
/// A session this old resets the backoff.
const STABLE_SESSION: Duration = Duration::from_secs(30);
const STOP_BUDGET: Duration = Duration::from_secs(4);

#[derive(Clone, Debug)]
pub struct ConnectorOptions {
    pub token: ConnectorToken,
    pub metrics: SocketAddr,
    /// PEM trusted in place of the public CAs.
    pub ca_file: Option<PathBuf>,
    /// PEM trusted besides them.  As in Node, a file that cannot be read is
    /// only worth a warning.
    pub extra_ca_file: Option<PathBuf>,
    /// An HTTP proxy, `http://host:port`, to reach the server through.
    pub proxy: Option<String>,
}

/// The public CAs as one PEM bundle.
fn public_ca_pem() -> String {
    let mut bundle = String::new();
    for root in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
        bundle.push_str(&certificate_pem(root.as_ref()));
    }
    bundle
}

/// Run until `stop`.  Every failure after the arguments are read is retried,
/// as T3 Code expects of a connector it supervises.
///
/// # Errors
/// A CA file that cannot be read, or a metrics address that cannot be bound.
pub async fn run(
    options: ConnectorOptions,
    state: ConnectorState,
    log: Log,
    stop: CancellationToken,
) -> Result<(), String> {
    let mut ca_pem = match &options.ca_file {
        Some(path) => tokio::fs::read(path)
            .await
            .map_err(|error| format!("read {}: {error}", path.display()))?,
        None => public_ca_pem().into_bytes(),
    };
    if let Some(path) = &options.extra_ca_file {
        match tokio::fs::read(path).await {
            Ok(extra) => {
                ca_pem.push(b'\n');
                ca_pem.extend(extra);
            }
            Err(error) => log.error(&format!("read {}: {error}", path.display())),
        }
    }
    let tls =
        tunnel_identity::load_server_auth_client_config_from_pem_with_alpn(&ca_pem, &[b"http/1.1"])
            .map_err(|error| format!("trusted CAs: {error}"))?;
    let connector_id = uuid::Uuid::new_v4().to_string();
    let metrics = metrics::serve(
        options.metrics,
        state.clone(),
        connector_id.clone(),
        stop.clone(),
    )
    .await
    .map_err(|error| format!("metrics listener: {error}"))?;
    log.info(&format!("Starting metrics server on {metrics}/metrics"));
    log.info(&format!(
        "Starting tunnel tunnelID={} connectorID={connector_id}",
        options.token.tunnel_id
    ));

    let mut backoff = BACKOFF_BASE;
    while !stop.is_cancelled() {
        let started = Instant::now();
        let session = one_session(&options, &ca_pem, tls.clone(), &state, &log, &stop).await;
        if state.connected() {
            state.set_connected(false);
            log.unregistered();
        }
        if stop.is_cancelled() {
            break;
        }
        match session {
            Ok(()) => log.warn("Connection terminated"),
            Err(SessionError::Rejected) => log.rejected(),
            Err(SessionError::Failed(detail)) => {
                log.error(&format!(
                    "Unable to establish connection with the server error=\"{detail}\" connIndex=0"
                ));
            }
        }
        if started.elapsed() >= STABLE_SESSION {
            backoff = BACKOFF_BASE;
        }
        log.info(&format!(
            "Retrying connection in up to {}s connIndex=0",
            backoff.as_secs()
        ));
        tokio::select! {
            () = stop.cancelled() => {}
            () = tokio::time::sleep(jittered(backoff)) => {}
        }
        backoff = (backoff * 2).min(BACKOFF_MAX);
    }
    Ok(())
}

/// Between half and the whole of `delay`, so connectors that lost one server
/// together do not return together.
fn jittered(delay: Duration) -> Duration {
    let random = uuid::Uuid::new_v4().as_bytes()[0];
    delay / 2 + (delay / 2).mul_f64(f64::from(random) / 255.0)
}

enum SessionError {
    Rejected,
    Failed(String),
}

impl From<EnrollError> for SessionError {
    fn from(error: EnrollError) -> Self {
        match error {
            EnrollError::Rejected => Self::Rejected,
            EnrollError::Unavailable(detail) => Self::Failed(detail),
        }
    }
}

fn failed(error: impl std::fmt::Display) -> SessionError {
    SessionError::Failed(error.to_string().replace(['"', '\n', '\r'], " "))
}

async fn one_session(
    options: &ConnectorOptions,
    ca_pem: &[u8],
    tls: Arc<rustls::ClientConfig>,
    state: &ConnectorState,
    log: &Log,
    stop: &CancellationToken,
) -> Result<(), SessionError> {
    let ConnectorOptions { token, proxy, .. } = options;
    let connection = ConnectionConfig {
        device_auth: DeviceAuth::KeyProof,
        proxy: proxy.clone(),
        ..ConnectionConfig::default()
    };
    let through = connection.proxy_address().map_err(failed)?;
    let configuration = tokio::select! {
        () = stop.cancelled() => return Ok(()),
        configuration = enroll(token, tls, through) => configuration?,
    };
    state.configure(&configuration.hostname, configuration.origin);
    let mut options =
        ConnectOptions::new(client_config(token, ca_pem, &configuration, connection)?);
    options.cancellation = stop.child_token();
    let export = HttpExport {
        profile: Arc::new(profile().map_err(|_| failed("tunnel profile"))?),
        config: bridge_config().map_err(|_| failed("tunnel limits"))?,
        handler: {
            let state = state.clone();
            let log = log.clone();
            Arc::new(move |request| handler::handle(state.clone(), log.clone(), request))
        },
    };
    let handlers = HttpHandlers::new().with_export(configuration.service_id.to_string(), export);
    let mut connection = tunnel_exit_node::connect_with_http_handlers(options, handlers)
        .await
        .map_err(failed)?;
    let session = connection.wait_ready().await.map_err(failed)?;
    state.set_connected(true);
    log.registered(&session.session_id);

    let mut readiness = connection.readiness();
    loop {
        if matches!(
            &*readiness.borrow_and_update(),
            tunnel_exit_node::Readiness::Closed { .. }
        ) {
            return Ok(());
        }
        tokio::select! {
            () = stop.cancelled() => {
                let _ = tokio::time::timeout(STOP_BUDGET, connection.stop()).await;
                return Ok(());
            }
            changed = readiness.changed() => if changed.is_err() { return Ok(()) },
        }
    }
}

fn client_config(
    token: &ConnectorToken,
    ca_pem: &[u8],
    configuration: &ConnectorConfiguration,
    connection: ConnectionConfig,
) -> Result<ConnectConfig, SessionError> {
    let key = device_key_pem(&token.secret);
    let pinned = PinnedCredentials::from_pem(
        configuration.certificate_pem.as_bytes(),
        key.as_bytes(),
        ca_pem,
    )
    .map_err(failed)?;
    let config = ConnectConfig {
        device_id: configuration.device_id.to_string(),
        relay_url: configuration.control_url.clone(),
        credentials: CredentialConfig {
            pinned: Some(pinned),
            ..CredentialConfig::default()
        },
        exports: [(
            configuration.service_id.to_string(),
            LocalExport {
                kind: LocalExportKind::HttpForward,
                device_canary: None,
                mcp: None,
                acp: None,
                cua: None,
                fs: None,
                proxy: None,
            },
        )]
        .into_iter()
        .collect(),
        connection,
        ..ConnectConfig::default()
    };
    config.validate().map_err(failed)?;
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use t3_connect_tunnel::PROFILE_ID;

    #[test]
    fn the_public_ca_bundle_is_one_the_device_library_accepts() {
        let bundle = public_ca_pem();
        // `PinnedCredentials` refuses more than 256 KiB.
        assert!(bundle.len() < 256 * 1024, "{} bytes", bundle.len());
        tunnel_identity::load_server_auth_client_config_from_pem_with_alpn(
            bundle.as_bytes(),
            &[b"http/1.1"],
        )
        .expect("public CAs");
    }

    #[test]
    fn the_profile_identifier_is_one_a_relay_accepts() {
        assert!(PROFILE_ID.len() <= 64);
        assert!(
            PROFILE_ID
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        );
    }
}
