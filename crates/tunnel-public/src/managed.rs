//! Devices the operator manages.
//!
//! The operator's device management puts a one-time token on each device.  The
//! app shows it once with a proof of its own key, and from then on the key is
//! what counts: a copied, restored or unmanaged app has another one.  Every
//! route that leads to a host asks for it, whichever app the caller says it
//! is, because an app's name is public.

use std::{
    fmt::Write,
    sync::atomic::{AtomicU64, Ordering},
};

use chrono::{DateTime, SecondsFormat, Utc};

use crate::{
    digest::{base64url, sha256},
    grants::random_id,
    store::{EnrollOutcome, MAX_MANAGED_DEVICES, ManagedDevice, Store, StoreError},
    tenant::Tenant,
};

/// So that a token that got out is recognised.
const TOKEN_PREFIX: &str = "t3md_";
const MAX_NAME: usize = 128;
const DAY_SECONDS: i64 = 24 * 60 * 60;

/// Why a device is not one the tenant's operator manages.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// The operator lets only managed devices in, and this key is not one's.
    NotEnrolled,
    /// Never issued, replaced by a newer one, or its device was removed.
    TokenUnknown,
    TokenExpired,
    /// Another key has used it: the app was copied, restored or reinstalled.
    TokenUsed,
}

/// What an app is told about a token it showed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Enrollment {
    /// The tenant takes any device.
    NotRequired,
    Enrolled,
    Refused(Refusal),
}

/// What came of asking for a managed device.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Outcome {
    Enrolled,
    Known,
    TokenUnknown,
    TokenExpired,
    TokenUsed,
    NotEnrolled,
}

const OUTCOMES: [(Outcome, &str); 6] = [
    (Outcome::Enrolled, "enrolled"),
    (Outcome::Known, "known"),
    (Outcome::TokenUnknown, "token_unknown"),
    (Outcome::TokenExpired, "token_expired"),
    (Outcome::TokenUsed, "token_used"),
    (Outcome::NotEnrolled, "not_enrolled"),
];

static COUNTS: [AtomicU64; OUTCOMES.len()] = [const { AtomicU64::new(0) }; OUTCOMES.len()];

/// How often each outcome came about in this process, by a fixed label.
#[must_use]
pub fn outcomes() -> [(&'static str, u64); OUTCOMES.len()] {
    std::array::from_fn(|at| (OUTCOMES[at].1, COUNTS[at].load(Ordering::Relaxed)))
}

impl Outcome {
    fn count(self) {
        if let Some(at) = OUTCOMES.iter().position(|(known, _)| *known == self) {
            COUNTS[at].fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The refusal it is, if it is one.
    fn refusal(self) -> Option<Refusal> {
        match self {
            Self::Enrolled | Self::Known => None,
            Self::TokenUnknown => Some(Refusal::TokenUnknown),
            Self::TokenExpired => Some(Refusal::TokenExpired),
            Self::TokenUsed => Some(Refusal::TokenUsed),
            Self::NotEnrolled => Some(Refusal::NotEnrolled),
        }
    }
}

impl From<EnrollOutcome> for Outcome {
    fn from(outcome: EnrollOutcome) -> Self {
        match outcome {
            EnrollOutcome::Enrolled => Self::Enrolled,
            EnrollOutcome::Known => Self::Known,
            EnrollOutcome::Unknown => Self::TokenUnknown,
            EnrollOutcome::Expired => Self::TokenExpired,
            EnrollOutcome::Used => Self::TokenUsed,
        }
    }
}

fn digest_of(token: &str) -> String {
    base64url(&sha256(token.as_bytes()))
}

/// Whether a key may not reach what the tenant serves because no managed
/// device has it.  `is_web` for an app that says it is the web or desktop one.
///
/// # Errors
/// Redis.
pub async fn refusal(
    tenant: &Tenant,
    is_web: bool,
    thumbprint: &str,
) -> Result<Option<Refusal>, StoreError> {
    let Some(settings) = tenant.settings.managed_devices else {
        return Ok(None);
    };
    if !settings.required
        || (settings.allow_web_and_desktop && is_web)
        || tenant.store.is_managed_key(thumbprint).await?
    {
        return Ok(None);
    }
    Outcome::NotEnrolled.count();
    Ok(Some(Refusal::NotEnrolled))
}

/// Enroll a key with a token.
///
/// # Errors
/// Redis.
pub async fn enroll(
    tenant: &Tenant,
    token: &str,
    thumbprint: &str,
    account: &str,
) -> Result<Enrollment, StoreError> {
    if tenant.settings.managed_devices.is_none() {
        return Ok(Enrollment::NotRequired);
    }
    let digest = digest_of(token.trim());
    let now = Utc::now().timestamp();
    let (outcome, device) = tenant
        .store
        .enroll_managed_device(&digest, thumbprint, account, now)
        .await?;
    let mut outcome = Outcome::from(outcome);
    // A device keeps working while a newer token is on its way to it.
    if outcome.refusal().is_some() && tenant.store.is_managed_key(thumbprint).await? {
        outcome = Outcome::Known;
    }
    outcome.count();
    let label = &tenant.settings.label;
    let device = device.unwrap_or_default();
    if let Some(reason) = outcome.refusal() {
        tracing::warn!("public: {label}: device {device:?} is not enrolled: {reason:?}");
        return Ok(Enrollment::Refused(reason));
    }
    if outcome == Outcome::Enrolled {
        tracing::info!("public: {label}: device {device:?} is enrolled");
    }
    Ok(Enrollment::Enrolled)
}

/// A device's name as it is kept, fit for one CSV field.
fn name_of(name: &str) -> Result<&str, String> {
    let name = name.trim();
    let fits = (1..=MAX_NAME).contains(&name.chars().count())
        && !name.chars().any(|c| c.is_control() || matches!(c, ',' | '"'))
        // A spreadsheet would run it.
        && !name.starts_with(['=', '+', '-', '@']);
    if fits {
        Ok(name)
    } else {
        Err(format!(
            "{name:?} cannot name a device: use 1 to {MAX_NAME} characters without commas or quotes, not beginning with = + - or @"
        ))
    }
}

/// Issue one token per device, as CSV.
pub(crate) async fn issue(store: &Store, names: &[String], days: i64) -> Result<String, String> {
    let names = names
        .iter()
        .map(|name| name_of(name))
        .collect::<Result<Vec<_>, _>>()?;
    if names.is_empty() {
        return Err("there are no devices to issue tokens for".into());
    }
    // A second token would put out the first, which is printed too.
    let mut seen = std::collections::HashSet::new();
    if let Some(twice) = names.iter().find(|name| !seen.insert(name.to_lowercase())) {
        return Err(format!("{twice} is listed twice"));
    }
    let now = Utc::now().timestamp();
    let expires_at = now + days * DAY_SECONDS;
    let mut csv = String::from("device,token,expires");
    for name in names {
        let token = format!("{TOKEN_PREFIX}{}", random_id());
        let issued = store
            .issue_managed_token(name, &digest_of(&token), expires_at, now)
            .await
            .map_err(|error| {
                format!("{error}. No token was printed: run it again, which replaces those issued")
            })?;
        if !issued {
            return Err(format!(
                "there are {MAX_MANAGED_DEVICES} devices already. No token was printed: remove some and run it again"
            ));
        }
        let _ = write!(csv, "\n{name},{token},{}", at(expires_at));
    }
    Ok(csv)
}

fn at(seconds: i64) -> String {
    DateTime::from_timestamp(seconds, 0)
        .map(|time| time.to_rfc3339_opts(SecondsFormat::Millis, true))
        .unwrap_or_default()
}

fn describe(device: &ManagedDevice, now: i64) -> String {
    let key = device.key.as_ref().map_or_else(
        || "not enrolled".to_owned(),
        |key| format!("enrolled {} by {}", at(key.enrolled_at), key.account),
    );
    let token = match device.waits_until() {
        None => "token used".to_owned(),
        Some(until) if until <= now => format!("token expired {}", at(until)),
        Some(until) => format!("token waits until {}", at(until)),
    };
    format!("{}\t{key}\t{token}", device.name)
}

pub(crate) async fn list(store: &Store) -> Result<String, String> {
    let devices = store
        .managed_devices()
        .await
        .map_err(|error| error.to_string())?;
    if devices.is_empty() {
        return Ok("There are no managed devices yet.".into());
    }
    let now = Utc::now().timestamp();
    let lines: Vec<String> = devices.iter().map(|known| describe(known, now)).collect();
    Ok(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_one_field_of_a_csv() {
        assert_eq!(name_of(" C39X-Åsa's iPhone "), Ok("C39X-Åsa's iPhone"));
        let long = "x".repeat(MAX_NAME + 1);
        for wrong in ["", "  ", "a,b", "a\"b", "a\nb", "=1+1", "@x", &long] {
            assert!(name_of(wrong).is_err(), "{wrong:?}");
        }
    }

    #[test]
    fn every_outcome_has_a_place_and_only_two_let_a_device_in() {
        let refused = OUTCOMES.iter().filter(|(o, _)| o.refusal().is_some());
        assert_eq!(refused.count(), OUTCOMES.len() - 2);
        for (at, (outcome, _)) in OUTCOMES.iter().enumerate() {
            let place = OUTCOMES.iter().position(|(known, _)| known == outcome);
            assert_eq!(place, Some(at));
        }
    }
}
