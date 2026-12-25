//! Sign-ins and the tokens that stand for them.
//!
//! A sign-in is one record in Redis.  Its tokens are not stored: each names
//! the record and carries a signature or a digest that only this relay can
//! make, so a copy of Redis holds no token, and deleting the record ends
//! them all.

use std::sync::Arc;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use t3_connect_core::{
    base64url,
    error::ApiError,
    jwt::{Expected, verify},
};
use t3_connect_store::{Change, Record, Store, StoreError};

use crate::keys::Keys;

pub(crate) const ACCESS_SECONDS: i64 = 60 * 60;
const IDLE_SECONDS: i64 = 30 * 24 * 60 * 60;
const DAY_SECONDS: i64 = 24 * 60 * 60;
/// How long the previous refresh token still works once the app has used the
/// tokens that replaced it: another of its windows may have asked with it.
const OVERLAP_SECONDS: i64 = 60;

/// RFC 9068.  ID tokens have the same key and another type.
const ACCESS_TYP: &str = "at+jwt";
const REFRESH_PREFIX: &str = "t3rt_";

/// What T3 Code's client reads of an access token, and what the relay does.
#[derive(Deserialize, Serialize)]
struct AccessClaims {
    iss: String,
    aud: String,
    sub: String,
    client_id: String,
    scope: String,
    iat: i64,
    exp: i64,
    jti: String,
    /// The sign-in.
    sid: String,
    /// The refresh token it came with.  Tokens of earlier versions lack it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    turn: Option<u32>,
}

/// One person signed in to one app.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct Grant {
    pub(crate) account: String,
    pub(crate) client_id: String,
    pub(crate) scope: String,
    /// When the person showed who they are.
    pub(crate) created_at: i64,
    /// Which refresh token is the current one, and since when.
    turn: u32,
    turned_at: i64,
    /// The app has used an access token of this turn, so it got the answer.
    /// Until then the refresh token before is the only one it may have.
    #[serde(default = "arrived")]
    arrived: bool,
}

/// Of a record written before this was kept.
fn arrived() -> bool {
    true
}

impl Grant {
    /// The turn a refresh token of `turn` leads to, or nothing if the token
    /// is too old.
    fn renew(&mut self, turn: i64, now: i64) -> Option<Renewal> {
        if turn == i64::from(self.turn) {
            self.turn += 1;
            self.turned_at = now;
            self.arrived = false;
            return Some(Renewal::Next);
        }
        let before = turn + 1 == i64::from(self.turn);
        let answer_lost = !self.arrived || now - self.turned_at <= OVERLAP_SECONDS;
        (before && answer_lost).then_some(Renewal::Again)
    }
}

#[derive(Debug, PartialEq)]
enum Renewal {
    Next,
    /// The tokens of the current turn once more.
    Again,
}

impl Record for Grant {
    const KIND: &'static str = "sign-in";
}

/// 244 random bits.
pub(crate) fn random_id() -> String {
    base64url(uuid::Uuid::new_v4().as_bytes()) + &base64url(uuid::Uuid::new_v4().as_bytes())
}

pub(crate) struct Grants {
    store: Store,
    keys: Arc<Keys>,
    issuer: String,
    longest: i64,
}

pub(crate) struct Issued {
    pub(crate) grant: Grant,
    pub(crate) access_token: String,
    pub(crate) refresh_token: String,
}

impl Grants {
    pub(crate) fn new(store: Store, keys: Arc<Keys>, issuer: String, session_days: u32) -> Self {
        Self {
            store,
            keys,
            issuer,
            longest: i64::from(session_days) * DAY_SECONDS,
        }
    }

    fn refresh_token(&self, id: &str, turn: i64) -> String {
        let body = format!("{id}.{turn}");
        let digest = base64url(&self.keys.derive("refresh-token", &body));
        format!("{REFRESH_PREFIX}{body}.{digest}")
    }

    /// The sign-in and the turn in a refresh token of this relay's.
    fn read_refresh_token<'a>(&self, token: &'a str) -> Option<(&'a str, i64)> {
        let mut parts = token.strip_prefix(REFRESH_PREFIX)?.split('.');
        let (id, turn) = (parts.next()?, parts.next()?.parse().ok()?);
        let ours = self.refresh_token(id, turn);
        verify_slices_are_equal(ours.as_bytes(), token.as_bytes()).ok()?;
        Some((id, turn))
    }

    fn read_access_token(&self, token: &str, now: i64) -> Option<AccessClaims> {
        verify(
            token,
            &Expected {
                key: self.keys.sign_in.public(),
                typ: ACCESS_TYP,
                issuer: &self.issuer,
                audience: &self.issuer,
                max_age_seconds: None,
                now_seconds: now,
            },
        )
        .ok()
    }

    fn issued(&self, id: &str, grant: Grant, now: i64) -> Result<Issued, ApiError> {
        let claims = AccessClaims {
            iss: self.issuer.clone(),
            aud: self.issuer.clone(),
            sub: grant.account.clone(),
            client_id: grant.client_id.clone(),
            scope: grant.scope.clone(),
            iat: now,
            exp: now + ACCESS_SECONDS,
            jti: random_id(),
            sid: id.to_owned(),
            turn: Some(grant.turn),
        };
        Ok(Issued {
            access_token: self
                .keys
                .sign_in
                .sign(ACCESS_TYP, &claims)
                .map_err(|_| ApiError::Internal)?,
            refresh_token: self.refresh_token(id, i64::from(grant.turn)),
            grant,
        })
    }

    /// How long the record lives from now, or nothing if the sign-in is over.
    fn left(&self, grant: &Grant, now: i64) -> i64 {
        (grant.created_at + self.longest - now).min(IDLE_SECONDS)
    }

    pub(crate) async fn create(
        &self,
        id: &str,
        account: String,
        client_id: String,
        scope: String,
        signed_in_at: i64,
    ) -> Result<Issued, ApiError> {
        let now = Utc::now().timestamp();
        let grant = Grant {
            account,
            client_id,
            scope,
            created_at: signed_in_at,
            turn: 0,
            turned_at: now,
            arrived: true,
        };
        self.store
            .save(id, &grant, Some(self.left(&grant, now)))
            .await?;
        self.issued(id, grant, now)
    }

    /// The sign-in behind an access token.
    pub(crate) async fn by_access_token(&self, token: &str) -> Result<Option<Grant>, StoreError> {
        let now = Utc::now().timestamp();
        let Some(claims) = self.read_access_token(token, now) else {
            return Ok(None);
        };
        let grant = self.store.read::<Grant>(&claims.sid).await?;
        let Some(grant) = grant.filter(|grant| self.left(grant, now) > 0) else {
            return Ok(None);
        };
        let first_use = |grant: &Grant| !grant.arrived && claims.turn == Some(grant.turn);
        if !first_use(&grant) {
            return Ok(Some(grant));
        }
        self.store
            .change(&claims.sid, |grant: &mut Grant| {
                if !first_use(grant) {
                    return (Change::Keep, grant.clone());
                }
                grant.arrived = true;
                (Change::Write(self.left(grant, now)), grant.clone())
            })
            .await
    }

    /// Trade a refresh token for new tokens.  The one before works until the
    /// app has used what replaced it, because an answer can be lost for as
    /// long as a phone is offline.  An older one ends the sign-in: two
    /// parties hold what only one should.
    pub(crate) async fn refresh(
        &self,
        token: &str,
        client_id: &str,
    ) -> Result<Option<Issued>, ApiError> {
        let Some((id, turn)) = self.read_refresh_token(token) else {
            return Ok(None);
        };
        let now = Utc::now().timestamp();
        let decided = self
            .store
            .change(id, |grant: &mut Grant| {
                let left = self.left(grant, now);
                if grant.client_id != client_id {
                    return (Change::Keep, None);
                }
                if left <= 0 {
                    return (Change::Delete, None);
                }
                match grant.renew(turn, now) {
                    Some(Renewal::Next) => (Change::Write(left), Some(grant.clone())),
                    Some(Renewal::Again) => (Change::Keep, Some(grant.clone())),
                    None => (Change::Delete, None),
                }
            })
            .await?;
        decided
            .flatten()
            .map(|grant| self.issued(id, grant, now))
            .transpose()
    }

    /// End the sign-in a token of either kind belongs to.
    pub(crate) async fn revoke(&self, token: &str) -> Result<(), StoreError> {
        if let Some((id, _)) = self.read_refresh_token(token) {
            return self.end(id).await;
        }
        match self.read_access_token(token, Utc::now().timestamp()) {
            Some(claims) => self.end(&claims.sid).await,
            None => Ok(()),
        }
    }

    pub(crate) async fn end(&self, id: &str) -> Result<(), StoreError> {
        self.store.forget::<Grant>(id).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: i64 = 60 * 60;

    fn grant() -> Grant {
        Grant {
            account: "ann".into(),
            client_id: "t3-mobile".into(),
            scope: "openid".into(),
            created_at: 0,
            turn: 0,
            turned_at: 0,
            arrived: true,
        }
    }

    #[test]
    fn a_refresh_token_works_until_its_replacement_is_used() {
        let mut grant = grant();
        assert_eq!(grant.renew(0, HOUR), Some(Renewal::Next));
        // The answer was lost, and the phone came back a day later.
        assert_eq!(grant.renew(0, 25 * HOUR), Some(Renewal::Again));

        grant.arrived = true;
        assert_eq!(grant.renew(0, HOUR + OVERLAP_SECONDS), Some(Renewal::Again));
        assert_eq!(grant.renew(0, HOUR + OVERLAP_SECONDS + 1), None);
    }

    #[test]
    fn a_refresh_token_two_turns_back_never_works() {
        let mut grant = grant();
        assert_eq!(grant.renew(0, HOUR), Some(Renewal::Next));
        assert_eq!(grant.renew(1, HOUR), Some(Renewal::Next));
        assert_eq!(grant.renew(0, HOUR), None);
    }

    #[test]
    fn a_record_of_an_earlier_version_keeps_the_minute() {
        let mut grant: Grant = serde_json::from_value(serde_json::json!({
            "account": "ann", "client_id": "t3-mobile", "scope": "openid",
            "created_at": 0, "turn": 1, "turned_at": 0,
        }))
        .expect("earlier record");
        assert_eq!(grant.renew(0, OVERLAP_SECONDS + 1), None);
    }
}
