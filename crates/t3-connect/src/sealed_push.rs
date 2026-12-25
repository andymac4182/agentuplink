//! Alerts that a machine encrypted for one phone, passed on to the server
//! that can push to T3 Code's app (docs/encrypted-push.md).
//!
//! Nothing here can read one, nothing is kept, and neither an alert nor the
//! phone's address is ever logged.  The machine keeps what was not taken and
//! sends it again.

use std::{
    path::Path,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::{Duration, Instant},
};

use bytes::Bytes;
use http::{Method, Request, header};
use serde::{Deserialize, Serialize, de::IgnoredAny};
use tokio::sync::Semaphore;
use tunnel_public::https::{FetchError, HttpsClient};

use crate::{
    app::App,
    contract::error::ApiError,
    records::{EnvironmentIdentity, EnvironmentOwner},
    settings::SealedPushSettings,
};

/// Of one request, whose alert always has the same length.
pub(crate) const MAX_BODY: usize = 4 * 1024;
const MAX_SEALED: usize = 2_900;
const ADDRESS: usize = 43;
/// A machine sends one to each phone, and a burst of its agents is one.
const PER_ENVIRONMENT_PER_MINUTE: u32 = 120;
const PER_TENANT_PER_MINUTE: u32 = 3_000;
/// Calls to a gateway that one tenant may have open.
const IN_FLIGHT: usize = 64;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SealedPush {
    address: String,
    sealed: String,
}

impl SealedPush {
    pub(crate) fn is_well_formed(&self) -> bool {
        let base64url = |text: &str| {
            text.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        };
        self.address.len() == ADDRESS
            && (1..=MAX_SEALED).contains(&self.sealed.len())
            && base64url(&self.address)
            && base64url(&self.sealed)
    }
}

pub(crate) struct Gateway {
    origin: String,
    client: HttpsClient,
    places: Semaphore,
    /// So that an outage is two lines in the log, not one for each alert.
    failing: AtomicBool,
}

impl Gateway {
    pub(crate) fn new(settings: &SealedPushSettings, secrets: &Path) -> Result<Self, String> {
        let ca = settings.ca_file.as_ref().map(|file| secrets.join(file));
        Ok(Self {
            origin: settings.gateway.clone(),
            client: HttpsClient::from_file(ca.as_deref())?,
            places: Semaphore::new(IN_FLIGHT),
            failing: AtomicBool::new(false),
        })
    }

    pub(crate) fn origin(&self) -> &str {
        &self.origin
    }

    /// Whether the gateway answers now.
    pub(crate) async fn check(&self) -> Result<(), String> {
        self.client
            .json::<IgnoredAny>(
                &format!("{}/health", self.origin),
                Request::builder().method(Method::GET),
                Bytes::new(),
            )
            .await
            .map(drop)
            .map_err(|error| reason(&error))
    }

    async fn send(&self, message: &SealedPush) -> Outcome {
        let Ok(_place) = self.places.try_acquire() else {
            return Outcome::Limited;
        };
        let Ok(body) = serde_json::to_vec(message) else {
            return Outcome::Unavailable;
        };
        let request = Request::builder()
            .method(Method::POST)
            .header(header::CONTENT_TYPE, "application/json");
        let url = format!("{}/v1/sealed-push/messages", self.origin);
        let began = Instant::now();
        let answer = self
            .client
            .json::<IgnoredAny>(&url, request, body.into())
            .await;
        observe(began.elapsed());
        let outcome = match &answer {
            Ok(_) => Outcome::Delivered,
            Err(FetchError::Status(410, _)) => Outcome::AddressGone,
            Err(FetchError::Status(429, _)) => Outcome::GatewayLimited,
            Err(_) => Outcome::Unavailable,
        };
        let failing = outcome == Outcome::Unavailable;
        if self.failing.swap(failing, Ordering::Relaxed) != failing {
            match &answer {
                Err(error) if failing => tracing::warn!(
                    "t3-connect: the push gateway {} does not take alerts: {}",
                    self.origin,
                    reason(error)
                ),
                _ => tracing::info!(
                    "t3-connect: the push gateway {} takes alerts again",
                    self.origin
                ),
            }
        }
        outcome
    }
}

/// Without anything the gateway wrote, which could be what it was sent.
fn reason(error: &FetchError) -> String {
    match error {
        FetchError::Status(status, _) => format!("answered {status}"),
        other => other.to_string(),
    }
}

/// Pass one alert on for a linked machine.  The gateway learns nothing of
/// the machine, its person or the tenant.
pub(crate) async fn forward(
    app: &App,
    gateway: &Gateway,
    owner: &EnvironmentOwner,
    message: &SealedPush,
) -> Result<(), ApiError> {
    let machine = EnvironmentIdentity {
        environment_id: &owner.environment_id,
        public_key: &owner.public_key,
    };
    let within = app
        .store
        .within_rate(
            "sealed-push",
            &machine.digest(),
            PER_ENVIRONMENT_PER_MINUTE,
            60,
        )
        .await?
        && app
            .store
            .within_rate("sealed-push-total", "", PER_TENANT_PER_MINUTE, 60)
            .await?;
    let outcome = if within {
        gateway.send(message).await
    } else {
        Outcome::Limited
    };
    OUTCOMES[outcome as usize].fetch_add(1, Ordering::Relaxed);
    match outcome {
        Outcome::Delivered => Ok(()),
        Outcome::AddressGone => Err(ApiError::SealedPushAddressGone),
        Outcome::Limited | Outcome::GatewayLimited => Err(ApiError::SealedPushRateLimited),
        Outcome::Unavailable => Err(ApiError::Upstream),
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Outcome {
    Delivered,
    AddressGone,
    /// By this relay.
    Limited,
    GatewayLimited,
    Unavailable,
}

const OUTCOME_NAMES: [&str; 5] = [
    "delivered",
    "address_gone",
    "rate_limited",
    "gateway_rate_limited",
    "gateway_unavailable",
];
const BOUNDS: [(u64, &str); 7] = [
    (50, "50"),
    (100, "100"),
    (250, "250"),
    (500, "500"),
    (1_000, "1000"),
    (2_500, "2500"),
    (8_000, "8000"),
];

// Of the whole process: a metric that named tenants would say who they are.
static OUTCOMES: [AtomicU64; OUTCOME_NAMES.len()] =
    [const { AtomicU64::new(0) }; OUTCOME_NAMES.len()];
static CALLS: [AtomicU64; BOUNDS.len() + 1] = [const { AtomicU64::new(0) }; BOUNDS.len() + 1];
static MILLISECONDS: AtomicU64 = AtomicU64::new(0);

fn observe(took: Duration) {
    let took = u64::try_from(took.as_millis()).unwrap_or(u64::MAX);
    let bucket = BOUNDS
        .iter()
        .position(|(bound, _)| took <= *bound)
        .unwrap_or(BOUNDS.len());
    CALLS[bucket].fetch_add(1, Ordering::Relaxed);
    MILLISECONDS.fetch_add(took, Ordering::Relaxed);
}

/// What became of encrypted alerts since the process began.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SealedPushMetrics {
    /// By a fixed word for what happened.
    pub outcomes: Vec<(&'static str, u64)>,
    /// Calls to gateways by the most milliseconds they took, cumulative and
    /// ending with `+Inf`.
    pub gateway_calls: Vec<(&'static str, u64)>,
    pub gateway_milliseconds: u64,
}

#[must_use]
pub fn sealed_push_metrics() -> SealedPushMetrics {
    let mut total = 0;
    let bounds = BOUNDS.iter().map(|(_, name)| *name).chain(["+Inf"]);
    SealedPushMetrics {
        outcomes: OUTCOME_NAMES
            .into_iter()
            .zip(OUTCOMES.iter().map(|count| count.load(Ordering::Relaxed)))
            .collect(),
        gateway_calls: bounds
            .zip(&CALLS)
            .map(|(bound, count)| {
                total += count.load(Ordering::Relaxed);
                (bound, total)
            })
            .collect(),
        gateway_milliseconds: MILLISECONDS.load(Ordering::Relaxed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_address_and_base64url_are_passed_on() {
        let message = |address: &str, sealed: &str| SealedPush {
            address: address.to_owned(),
            sealed: sealed.to_owned(),
        };
        let address = "a".repeat(ADDRESS);
        assert!(message(&address, &"x".repeat(2_868)).is_well_formed());
        assert!(!message(&address, "").is_well_formed());
        assert!(!message(&address, "a=").is_well_formed());
        assert!(!message(&address, &"x".repeat(MAX_SEALED + 1)).is_well_formed());
        assert!(!message("short", "x").is_well_formed());
        assert!(!message(&"/".repeat(ADDRESS), "x").is_well_formed());
        assert!(
            serde_json::from_str::<SealedPush>(r#"{"address":"a","sealed":"b","title":"c"}"#)
                .is_err()
        );
    }

    #[tokio::test]
    async fn a_tenant_with_too_many_calls_open_waits() {
        let settings = SealedPushSettings {
            gateway: "https://push.example.test".into(),
            ca_file: None,
        };
        let gateway = Gateway::new(&settings, Path::new("")).expect("gateway");
        gateway.places.forget_permits(IN_FLIGHT);
        let message = SealedPush {
            address: "a".repeat(ADDRESS),
            sealed: "x".into(),
        };
        assert!(gateway.send(&message).await == Outcome::Limited);
    }

    #[test]
    fn the_reason_repeats_nothing_the_gateway_wrote() {
        let error = FetchError::Status(400, "an-address".into());
        assert_eq!(reason(&error), "answered 400");
    }
}
