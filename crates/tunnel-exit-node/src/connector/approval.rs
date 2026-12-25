//! Asking a person to let this device join, and leaving again.

use std::{path::PathBuf, time::Duration};

use http::StatusCode;
use serde::Deserialize;
use serde_json::json;
use tokio::time::Instant;
use tunnel_connector::{
    ConnectorToken, JOIN_RESULT_PATH, JOINS_PATH, JoinAnswer, JoinRequest, LoopbackOrigin,
};
use uuid::Uuid;

use super::{
    Observer,
    join::{self, JoinError},
    key, through, trusted,
};

/// The relay says how often to ask.  Never more often than this.
const SHORTEST_INTERVAL: Duration = Duration::from_secs(1);

/// What a device asks for.
#[derive(Clone, Debug)]
pub struct Request {
    /// The tenant's address, `https://home.example.com`.
    pub server: String,
    pub name: String,
    pub origin: LoopbackOrigin,
    /// `owner`, `members` or `service`.
    pub access: String,
    pub webhooks: Option<String>,
    /// Where the device's key is kept.
    pub state_dir: PathBuf,
    pub extra_ca_file: Option<PathBuf>,
    pub proxy: Option<String>,
}

/// What the person has to see before they answer.
#[derive(Clone, Debug, Deserialize)]
pub struct Asked {
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: String,
    device_code: String,
    expires_in: u64,
    interval: u64,
    /// Of this device's own key, made here and not taken from the relay.
    #[serde(skip)]
    pub fingerprint: String,
}

/// Ask a person, show them what to compare, and wait for their answer: an
/// encoded connector token and the host name the service has.
///
/// # Errors
/// What the person or the relay refused, or what cannot be used here.
pub async fn ask(
    request: Request,
    observer: &dyn Observer,
    show: impl FnOnce(&Asked),
) -> Result<(String, String), String> {
    let device = Uuid::new_v4();
    let directory = request.state_dir.clone();
    let key = tokio::task::spawn_blocking(move || key::load_or_create(&directory, device))
        .await
        .map_err(|error| error.to_string())??;
    let fingerprint = tunnel_connector::DeviceRequest::verify(device, &key.request)
        .map_err(|_| "this device's key cannot be used")?
        .fingerprint;
    let (_, tls) = trusted(request.extra_ca_file.as_deref(), observer).await?;
    let proxy = through(request.proxy.as_ref())?;
    let post = async |path: &str, body: Vec<u8>| {
        let asked = http::Request::post(path);
        join::send(&request.server, asked, body, tls.clone(), proxy.clone()).await
    };
    let body = serde_json::to_vec(&JoinRequest {
        device_id: device,
        csr: key.request.clone(),
        name: request.name.clone(),
        origin: request.origin,
        access: request.access.clone(),
        webhooks: request.webhooks.clone(),
    })
    .map_err(|error| error.to_string())?;
    let (status, answer) = post(JOINS_PATH, body)
        .await
        .map_err(|error| error.to_string())?;
    if status != StatusCode::OK {
        return Err(refusal(status, &answer));
    }
    let mut asked: Asked = serde_json::from_slice(&answer)
        .map_err(|_| format!("{} is not an Agent Uplink server", request.server))?;
    asked.fingerprint = fingerprint;
    show(&asked);

    let until = Instant::now() + Duration::from_secs(asked.expires_in);
    let interval = Duration::from_secs(asked.interval).max(SHORTEST_INTERVAL);
    let question = json!({ "device_code": asked.device_code }).to_string();
    while Instant::now() < until {
        tokio::time::sleep(interval).await;
        let answer = match post(JOIN_RESULT_PATH, question.clone().into_bytes()).await {
            Ok((StatusCode::OK, answer)) => answer,
            // The person may still answer when the relay is back.
            Ok(_) | Err(_) => continue,
        };
        match serde_json::from_slice(&answer) {
            Ok(JoinAnswer::Pending) => {}
            Ok(JoinAnswer::Approved { token, hostname }) => return Ok((token, hostname)),
            Ok(JoinAnswer::Denied) => return Err("the request was refused".into()),
            Ok(JoinAnswer::Refused { problem }) => return Err(problem),
            Ok(JoinAnswer::Expired) => break,
            Err(_) => return Err("the relay's answer cannot be read".into()),
        }
    }
    Err("nobody answered in time; run the command again".into())
}

fn refusal(status: StatusCode, answer: &[u8]) -> String {
    #[derive(Deserialize)]
    struct Problem {
        error: String,
    }
    match serde_json::from_slice::<Problem>(answer) {
        Ok(Problem { error }) if error == "slow_down" => {
            "too many attempts; wait five minutes".into()
        }
        Ok(Problem { error }) if status == StatusCode::BAD_REQUEST => error,
        _ if status.is_server_error() => {
            format!("the server cannot answer now ({status}); try again in a minute")
        }
        _ => format!("this server does not let devices join ({status})"),
    }
}

/// End the device that a token is for, and its address with it.  One that
/// has ended already is no error.
///
/// # Errors
/// A relay that does not answer.
pub async fn leave(
    token: &str,
    extra_ca_file: Option<PathBuf>,
    proxy: Option<String>,
    observer: &dyn Observer,
) -> Result<(), String> {
    let token = ConnectorToken::decode(token).map_err(|_| "the saved token is damaged")?;
    let (_, tls) = trusted(extra_ca_file.as_deref(), observer).await?;
    match join::leave(&token, tls, through(proxy.as_ref())?).await {
        Ok(()) | Err(JoinError::Rejected(_)) => Ok(()),
        Err(error) => Err(error.to_string()),
    }
}
