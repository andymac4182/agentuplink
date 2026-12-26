//! The two tokens this server issues to itself: link challenges and DPoP
//! access tokens.  Both are signed with the mint key and told apart by type.

use crate::contract::{
    claims::{AccessToken, Confirmation, LinkChallenge, SCOPE_CONNECT, SCOPE_MOBILE, SCOPE_STATUS},
    error::ApiError,
    jwt::{ACCESS_TOKEN_TYP, Expected, LINK_CHALLENGE_TYP, SigningKey, verify},
    wire::{LinkCapabilities, MOBILE_CLIENT_ID, WEB_CLIENT_ID},
};
use chrono::{DateTime, Duration, Utc};
use uuid::Uuid;

pub(crate) const CHALLENGE_MINUTES: i64 = 5;
pub(crate) const ACCESS_TOKEN_SECONDS: i64 = if cfg!(feature = "short-limits") {
    60
} else {
    30 * 60
};

pub(crate) fn issue_challenge(
    key: &SigningKey,
    issuer: &str,
    user_id: &str,
    capabilities: LinkCapabilities,
    now: DateTime<Utc>,
) -> Result<(String, DateTime<Utc>), ApiError> {
    let expires_at = now + Duration::minutes(CHALLENGE_MINUTES);
    let claims = LinkChallenge {
        iss: issuer.to_owned(),
        aud: issuer.to_owned(),
        sub: user_id.to_owned(),
        jti: Uuid::new_v4().to_string(),
        iat: now.timestamp(),
        exp: expires_at.timestamp(),
        notifications_enabled: capabilities.notifications_enabled,
        live_activities_enabled: capabilities.live_activities_enabled,
        managed_tunnels_enabled: capabilities.managed_tunnels_enabled,
    };
    let token = key
        .sign(LINK_CHALLENGE_TYP, &claims)
        .map_err(|_| ApiError::Internal)?;
    Ok((token, expires_at))
}

/// A challenge this user was given for at least these capabilities.
pub(crate) fn verify_challenge(
    key: &SigningKey,
    issuer: &str,
    token: &str,
    user_id: &str,
    wanted: LinkCapabilities,
    now: DateTime<Utc>,
) -> Option<LinkChallenge> {
    let challenge: LinkChallenge = own(key, issuer, LINK_CHALLENGE_TYP, token, now)?;
    let granted = (challenge.notifications_enabled || !wanted.notifications_enabled)
        && (challenge.live_activities_enabled || !wanted.live_activities_enabled)
        && (challenge.managed_tunnels_enabled || !wanted.managed_tunnels_enabled);
    (challenge.sub == user_id && granted).then_some(challenge)
}

/// The scopes a public client may have, or `None` for an unknown client.
fn client_scopes(client_id: &str) -> Option<&'static [&'static str]> {
    match client_id {
        MOBILE_CLIENT_ID => Some(&[SCOPE_CONNECT, SCOPE_STATUS, SCOPE_MOBILE]),
        WEB_CLIENT_ID => Some(&[SCOPE_CONNECT, SCOPE_STATUS]),
        _ => None,
    }
}

/// The requested scopes, deduplicated, when the client may have them all.
pub(crate) fn grant_scope(client_id: &str, requested: &str) -> Option<String> {
    let allowed = client_scopes(client_id)?;
    let mut granted: Vec<&str> = Vec::new();
    for scope in requested.split(' ') {
        if !allowed.contains(&scope) {
            return None;
        }
        if !granted.contains(&scope) {
            granted.push(scope);
        }
    }
    (!granted.is_empty()).then(|| granted.join(" "))
}

pub(crate) fn issue_access_token(
    key: &SigningKey,
    issuer: &str,
    user_id: &str,
    client_id: &str,
    scope: &str,
    thumbprint: &str,
    now: DateTime<Utc>,
) -> Result<String, ApiError> {
    key.sign(
        ACCESS_TOKEN_TYP,
        &AccessToken {
            iss: issuer.to_owned(),
            aud: issuer.to_owned(),
            sub: user_id.to_owned(),
            jti: Uuid::new_v4().to_string(),
            iat: now.timestamp(),
            exp: now.timestamp() + ACCESS_TOKEN_SECONDS,
            client_id: client_id.to_owned(),
            scope: scope.to_owned(),
            cnf: Confirmation {
                jkt: thumbprint.to_owned(),
            },
        },
    )
    .map_err(|_| ApiError::Internal)
}

/// The claims of an access token this server issued.  The caller still has
/// to check the proof that goes with it.
pub(crate) fn verify_access_token(
    key: &SigningKey,
    issuer: &str,
    token: &str,
    now: DateTime<Utc>,
) -> Option<AccessToken> {
    let token: AccessToken = own(key, issuer, ACCESS_TOKEN_TYP, token, now)?;
    grant_scope(&token.client_id, &token.scope)?;
    Some(token)
}

fn own<T: serde::de::DeserializeOwned>(
    key: &SigningKey,
    issuer: &str,
    typ: &str,
    token: &str,
    now: DateTime<Utc>,
) -> Option<T> {
    verify(
        token,
        &Expected {
            key: key.public(),
            typ,
            issuer,
            audience: issuer,
            max_age_seconds: None,
            now_seconds: now.timestamp(),
        },
    )
    .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ISSUER: &str = "https://connect.test";

    fn key() -> SigningKey {
        SigningKey::from_pem(&SigningKey::generate_pem().unwrap()).unwrap()
    }

    fn capabilities(tunnels: bool) -> LinkCapabilities {
        LinkCapabilities {
            notifications_enabled: true,
            live_activities_enabled: false,
            managed_tunnels_enabled: tunnels,
        }
    }

    #[test]
    fn a_challenge_is_for_one_user_and_no_more_than_was_asked() {
        let (key, now) = (key(), Utc::now());
        let (token, _) = issue_challenge(&key, ISSUER, "ann", capabilities(false), now).unwrap();
        let check = |user, wanted, at| verify_challenge(&key, ISSUER, &token, user, wanted, at);
        assert!(check("ann", capabilities(false), now).is_some());
        assert!(check("ann", capabilities(true), now).is_none());
        assert!(check("bob", capabilities(false), now).is_none());
        assert!(check("ann", capabilities(false), now + Duration::minutes(7)).is_none());
    }

    #[test]
    fn an_access_token_is_not_a_challenge_and_scopes_follow_the_client() {
        let (key, now) = (key(), Utc::now());
        let scope = grant_scope(WEB_CLIENT_ID, "environment:connect environment:connect").unwrap();
        assert_eq!(scope, SCOPE_CONNECT);
        assert!(grant_scope(WEB_CLIENT_ID, "mobile:registration").is_none());
        assert!(grant_scope(MOBILE_CLIENT_ID, "mobile:registration").is_some());
        assert!(grant_scope("other", "environment:connect").is_none());
        assert!(grant_scope(WEB_CLIENT_ID, "").is_none());
        let token =
            issue_access_token(&key, ISSUER, "ann", WEB_CLIENT_ID, &scope, "jkt", now).unwrap();
        assert_eq!(
            verify_access_token(&key, ISSUER, &token, now).unwrap().sub,
            "ann"
        );
        assert!(verify_challenge(&key, ISSUER, &token, "ann", capabilities(false), now).is_none());
        assert!(verify_access_token(&key, ISSUER, &token, now + Duration::minutes(32)).is_none());
    }
}
